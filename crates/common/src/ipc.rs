//! IPC-конверт (`cmd`/`resp`/`evt`), ответы/ошибки, структуры params/result методов
//! из `docs/formats.md` §9 и события. Без секретов в ответах и событиях
//! (исключение — `telegram.get_link`, где ссылка отдаётся только UI).

use std::fmt;

use serde::{Deserialize, Deserializer, Serialize};
use serde_json::Value;

use crate::dns::PoisonCheckResult;
use crate::error::{InstallError, IpcValidationError, SubscriptionError, TelegramError};
use crate::fragment::{FragmentDef, FragmentPriority};
use crate::incidents::IncidentSummaryView;
use crate::metrics::{
    CompareResult, DnsBenchEntry, MeasurementKind, MeasurementRunSummary, QualityScore,
};
use crate::network_profile::NetworkProfile;
use crate::optimize::{OptimizeProposal, OptimizeRecord};
use crate::passport::{PassportExportFormat, PassportHistoryEntry, PassportReport};
use crate::paths::{ENVELOPE_VERSION, IPC_MAX_MESSAGE_BYTES, IPC_PROTOCOL_VERSION};
use crate::probe::ProbeResult;
use crate::profile::StrategyProfile;
use crate::recipe::StrategyRecipe;
use crate::state::{CoreState, HealthSummary, Mode, QuicPolicy, ServiceRoute, ServiceRuntime};
use crate::subscription::{SubscriptionInput, SubscriptionView};
use crate::telegram::{TelegramBridgeState, TelegramSmartStatus};

/// Вид IPC-сообщения (`kind` в конверте).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum EnvelopeKind {
    /// Запрос клиента (`cmd`).
    Cmd,
    /// Ответ на запрос (`resp`).
    Resp,
    /// Событие сервера (`evt`).
    Evt,
}

/// Конверт IPC (`JSON-lines`, ≤ 1 МиБ).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Envelope {
    /// Версия конверта (1).
    #[serde(default)]
    pub v: u32,
    /// Идентификатор сообщения (непустая строка).
    #[serde(default)]
    pub id: String,
    /// Вид сообщения.
    pub kind: EnvelopeKind,
    /// Имя метода/события.
    #[serde(default)]
    pub method: String,
    /// Параметры/результат/данные события.
    #[serde(default)]
    pub params: Value,
}

impl Envelope {
    /// Создаёт запрос `cmd` с версией 1.
    pub fn command(id: impl Into<String>, method: impl Into<String>, params: Value) -> Self {
        Self {
            v: ENVELOPE_VERSION,
            id: id.into(),
            kind: EnvelopeKind::Cmd,
            method: method.into(),
            params,
        }
    }

    /// Создаёт событие `evt` с версией 1.
    pub fn event(id: impl Into<String>, method: impl Into<String>, params: Value) -> Self {
        Self {
            v: ENVELOPE_VERSION,
            id: id.into(),
            kind: EnvelopeKind::Evt,
            method: method.into(),
            params,
        }
    }

    /// Создаёт успешный ответ `resp` (`{"ok":true,"result":...}`).
    pub fn response_ok<T: Serialize>(
        id: impl Into<String>,
        method: impl Into<String>,
        result: &T,
    ) -> Result<Self, serde_json::Error> {
        let params = serde_json::to_value(ResponseOk::new(result))?;
        Ok(Self {
            v: ENVELOPE_VERSION,
            id: id.into(),
            kind: EnvelopeKind::Resp,
            method: method.into(),
            params,
        })
    }

    /// Создаёт ответ с ошибкой `resp` (`{"ok":false,"error":{...}}`).
    pub fn response_error(
        id: impl Into<String>,
        method: impl Into<String>,
        error: ResponseError,
    ) -> Result<Self, serde_json::Error> {
        let params = serde_json::to_value(error)?;
        Ok(Self {
            v: ENVELOPE_VERSION,
            id: id.into(),
            kind: EnvelopeKind::Resp,
            method: method.into(),
            params,
        })
    }

    /// Проверяет конверт (см. [`validate_envelope`]).
    pub fn validate(&self) -> Result<(), IpcValidationError> {
        validate_envelope(self)
    }

    /// Синоним [`Envelope::validate`] для вызовов по имени `validate_envelope`.
    pub fn validate_envelope(&self) -> Result<(), IpcValidationError> {
        validate_envelope(self)
    }
}

/// Проверяет конверт IPC: `v == 1`, непустой `id`, сериализованный размер ≤ 1 МиБ.
pub fn validate_envelope(envelope: &Envelope) -> Result<(), IpcValidationError> {
    if envelope.v != ENVELOPE_VERSION {
        return Err(IpcValidationError::UnsupportedVersion {
            version: envelope.v,
        });
    }
    if envelope.id.trim().is_empty() {
        return Err(IpcValidationError::EmptyId);
    }
    let encoded = serde_json::to_vec(envelope).map_err(|error| IpcValidationError::Serialize {
        reason: error.to_string(),
    })?;
    if encoded.len() > IPC_MAX_MESSAGE_BYTES {
        return Err(IpcValidationError::TooLarge {
            size: encoded.len(),
            limit: IPC_MAX_MESSAGE_BYTES,
        });
    }
    Ok(())
}

/// Коды ошибок IPC (`error.code`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ErrorCode {
    /// Некорректные параметры запроса.
    BadRequest,
    /// Неизвестный метод.
    UnknownMethod,
    /// Объект не найден.
    NotFound,
    /// Метод/этап/служба пока недоступны.
    NotAvailable,
    /// Конфликт (например, идёт транзакция).
    Conflict,
    /// Команда запрещена: клиент не прошёл проверку доверия (опасные методы).
    Forbidden,
    /// Ошибка движка/установки/Telegram-адаптера.
    EngineError,
    /// Ошибка подписки.
    SubscriptionError,
    /// Внутренняя ошибка.
    Internal,
}

impl ErrorCode {
    /// Стабильное snake_case-имя кода (совпадает с JSON).
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::BadRequest => "bad_request",
            Self::UnknownMethod => "unknown_method",
            Self::NotFound => "not_found",
            Self::NotAvailable => "not_available",
            Self::Conflict => "conflict",
            Self::Forbidden => "forbidden",
            Self::EngineError => "engine_error",
            Self::SubscriptionError => "subscription_error",
            Self::Internal => "internal",
        }
    }
}

impl fmt::Display for ErrorCode {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Тело ошибки IPC (`{"code":"...","message":"...","detail_code"?: "..."}`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ErrorBody {
    /// Общий код ошибки.
    pub code: ErrorCode,
    /// Безопасное сообщение (без секретов).
    pub message: String,
    /// Детальный код (`ErrorCode::EngineError{code}`/`SubscriptionError{code}` из формата).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub detail_code: Option<String>,
}

impl ErrorBody {
    /// Ошибка с общим кодом и сообщением.
    pub fn new(code: ErrorCode, message: impl Into<String>) -> Self {
        Self {
            code,
            message: message.into(),
            detail_code: None,
        }
    }

    /// Ошибка с детальным кодом (например, `hash_mismatch`, `http_status`).
    pub fn with_detail(
        code: ErrorCode,
        detail_code: impl Into<String>,
        message: impl Into<String>,
    ) -> Self {
        Self {
            code,
            message: message.into(),
            detail_code: Some(detail_code.into()),
        }
    }

    /// Преобразует [`SubscriptionError`] в безопасное тело ошибки IPC.
    pub fn from_subscription(error: &SubscriptionError) -> Self {
        Self::with_detail(
            ErrorCode::SubscriptionError,
            error.code(),
            error.to_string(),
        )
    }

    /// Преобразует [`TelegramError`] в безопасное тело ошибки IPC (`EngineError`).
    pub fn from_telegram(error: &TelegramError) -> Self {
        Self::with_detail(ErrorCode::EngineError, error.code(), error.to_string())
    }

    /// Преобразует [`InstallError`] в безопасное тело ошибки IPC (`EngineError`).
    pub fn from_install(error: &InstallError) -> Self {
        Self::with_detail(ErrorCode::EngineError, error.code(), error.to_string())
    }
}

/// Успешный ответ (`{"ok":true,"result":...}`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ResponseOk<T> {
    /// Всегда `true` для успешного ответа.
    pub ok: bool,
    /// Результат метода.
    pub result: T,
}

impl<T> ResponseOk<T> {
    /// Создаёт успешный ответ.
    pub fn new(result: T) -> Self {
        Self { ok: true, result }
    }
}

/// Ответ с ошибкой (`{"ok":false,"error":{...}}`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ResponseError {
    /// Всегда `false` для ответа с ошибкой.
    pub ok: bool,
    /// Описание ошибки.
    pub error: ErrorBody,
}

impl ResponseError {
    /// Создаёт ответ с ошибкой.
    pub fn new(error: ErrorBody) -> Self {
        Self { ok: false, error }
    }
}

/// Клиент IPC в `hello`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum ClientKind {
    /// UI-процесс.
    Ui,
    /// CLI `perehod-ctl`.
    Ctl,
}

/// Пустые параметры `{}` для методов без параметров.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct EmptyParams {}

/// Параметры `hello`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HelloParams {
    /// Тип клиента.
    pub client: ClientKind,
    /// Версия клиента.
    pub version: String,
}

/// Результат `hello`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HelloResult {
    /// Версия демона.
    pub daemon_version: String,
    /// Версия протокола (1).
    pub protocol: u32,
    /// Признак работы службы.
    pub service: bool,
}

impl HelloResult {
    /// Создаёт ответ с текущей версией протокола.
    pub fn new(daemon_version: impl Into<String>, service: bool) -> Self {
        Self {
            daemon_version: daemon_version.into(),
            protocol: IPC_PROTOCOL_VERSION,
            service,
        }
    }
}

/// Тема подписки в `subscribe`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SubscribeTopic {
    /// События `state`.
    State,
    /// События `service_status`.
    ServiceStatus,
    /// События `probe_result`.
    ProbeResult,
    /// События `log`.
    Log,
    /// События `toast`.
    Toast,
    /// События `metrics.progress`/`metrics.result`/`metrics.error` (M6.1).
    Metrics,
    /// События `optimize.state` (M6.1).
    Optimize,
    /// События `dns.state` (M6.2, DNS-щит).
    Dns,
    /// События `passport.progress`/`passport.result`/`passport.error` (M6.2).
    Passport,
    /// События `ipv6.state` (M6.2, IPv6-политика).
    Ipv6,
}

/// Параметры `subscribe`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SubscribeParams {
    /// Темы событий.
    pub topics: Vec<SubscribeTopic>,
}

/// Универсальный результат `{"ok": true}`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OkResult {
    /// Признак успеха.
    pub ok: bool,
}

impl OkResult {
    /// Успешный результат.
    pub fn ok() -> Self {
        Self { ok: true }
    }
}

/// Параметры `set_mode`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SetModeParams {
    /// Новый режим пользователя.
    pub mode: Mode,
}

/// Результат `set_mode`/`pause` (`{"state": CoreState}`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StateResult {
    /// Новое runtime-состояние ядра.
    pub state: CoreState,
}

/// Параметры `set_service`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SetServiceParams {
    /// Идентификатор сервиса.
    pub id: String,
    /// Включить/выключить сервис (необязательно).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub enabled: Option<bool>,
    /// Новый маршрут сервиса (необязательно).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub route: Option<ServiceRoute>,
}

/// Срез состояния сервиса для `get_state`/`set_service`.
///
/// `runtime` встраивается плоско: `{"id":"youtube","enabled":true,"route":"auto","runtime":"dpi","strategy_id":"general"}`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ServiceStateView {
    /// Идентификатор сервиса.
    pub id: String,
    /// Включён ли сервис.
    pub enabled: bool,
    /// Настроенный маршрут.
    pub route: ServiceRoute,
    /// Текущее runtime-состояние (плоско).
    #[serde(flatten)]
    pub runtime: ServiceRuntime,
}

/// Результат `set_service` (`{"service": ...}`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SetServiceResult {
    /// Обновлённое состояние сервиса.
    pub service: ServiceStateView,
}

/// Параметры `pick_strategy`.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct PickStrategyParams {
    /// Подмножество id сервисов (если не задано — все активные).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub services: Option<Vec<String>>,
}

/// Результат `pick_strategy`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PickStrategyResult {
    /// Идентификатор задачи подбора.
    pub job_id: String,
}

/// Состояние задачи автоподбора стратегии (`PickProgress.state`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PickProgressState {
    /// Подбор выполняется.
    #[default]
    Running,
    /// Подбор успешно завершён (стратегия выбрана).
    Done,
    /// Подбор отменён пользователем/сменой режима.
    Cancelled,
    /// Подбор завершился без выбранной стратегии (провал/ошибка/пропуск).
    Failed,
}

/// Прогресс автоподбора стратегии для `get_state`/событий (без секретов).
#[derive(Debug, Clone, PartialEq, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct PickProgress {
    /// Идентификатор задачи подбора (`PickStrategyResult.job_id`).
    pub job_id: String,
    /// Текущее состояние задачи.
    pub state: PickProgressState,
    /// Идентификатор проверяемого кандидата (если уже начат).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub candidate_id: Option<String>,
    /// Номер кандидата (с 1; 0 — до старта первого).
    pub candidate_index: usize,
    /// Всего кандидатов к перебору.
    pub candidate_total: usize,
    /// Номер прогона (с 1; 0 — до старта прогонов).
    pub run: u8,
    /// Всего прогонов у кандидата.
    pub runs_total: u8,
    /// Идентификатор сервиса текущей пробы (если выполняется проба).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub service_id: Option<String>,
    /// Имя текущей пробы (если выполняется проба).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub probe_name: Option<String>,
    /// Время старта подбора (RFC3339 UTC).
    pub started_at: String,
    /// Время завершения подбора (RFC3339 UTC), если завершён.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub finished_at: Option<String>,
    /// Краткий итог/причина (без секретов).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub message: Option<String>,
    /// Старый score оценённого кандидата (0..1), если уже посчитан (M6.1, аддитивно).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub score: Option<f64>,
    /// Оценка качества v2 (`score_v2`, 0..1) кандидата/победителя (M6.1, аддитивно).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub score_v2: Option<f64>,
}

/// Параметры `cancel_pick` (`{}`).
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct PickCancelParams {}

/// Результат `cancel_pick`: был ли отменён активный подбор.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PickCancelResult {
    /// `true` — активный подбор был запрошен к отмене; `false` — активного подбора нет.
    pub cancelled: bool,
}

/// Параметры `strategy.fragments` (`{}`).
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct StrategyFragmentsParams {}

/// Представление фрагмента правил для IPC/UI/CLI (без внутренних фильтров).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FragmentView {
    /// Идентификатор фрагмента (`assets/seed/fragments/<id>.json`).
    pub id: String,
    /// Русский заголовок.
    pub title: String,
    /// Русское описание правила.
    pub description: String,
    /// Приоритет фрагмента в композиции.
    pub priority: FragmentPriority,
    /// Теги (`youtube`, `discord`, `general`, `quic`, …).
    #[serde(default)]
    pub tags: Vec<String>,
    /// Сервисы, к которым применим фрагмент (id сервисов + `general`).
    #[serde(default)]
    pub for_services: Vec<String>,
    /// Происхождение: источник/профиль/версия движка.
    pub provenance: String,
}

impl FragmentView {
    /// Строит представление из полного определения фрагмента.
    pub fn from_def(fragment: &FragmentDef) -> Self {
        Self {
            id: fragment.id.clone(),
            title: fragment.title.clone(),
            description: fragment.description.clone(),
            priority: fragment.priority,
            tags: fragment.tags.clone(),
            for_services: fragment.for_services.clone(),
            provenance: fragment.provenance.clone(),
        }
    }
}

/// Результат `strategy.fragments` (`{"fragments": [...]}`).
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct StrategyFragmentsResult {
    /// Библиотека фрагментов в порядке загрузки.
    #[serde(default)]
    pub fragments: Vec<FragmentView>,
}

/// Параметры `strategy.preview` (`{"recipe": StrategyRecipe}`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StrategyPreviewParams {
    /// Рецепт композиции для предпросмотра.
    pub recipe: StrategyRecipe,
}

/// Результат `strategy.preview`: собранный профиль, provenance, argv и оценка.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct StrategyPreviewResult {
    /// Идентификатор собранного профиля (`profile.id`, обычно `composed-<hash8>`).
    pub profile_id: String,
    /// Собранный и провалидированный профиль стратегии.
    pub profile: StrategyProfile,
    /// Реально использованные фрагменты (provenance).
    #[serde(default)]
    pub fragment_ids: Vec<String>,
    /// Предупреждения композиции (конфликты/неприменимость/пустые сервисы).
    #[serde(default)]
    pub warnings: Vec<String>,
    /// Аргументы `winws2` для предпросмотра.
    #[serde(default)]
    pub argv: Vec<String>,
    /// Лучший известный `score_v2` из истории для этого профиля (если есть).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub best_score_v2: Option<f64>,
}

/// Параметры `strategy.recompose` (`{"targets": [...]}`).
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct StrategyRecomposeParams {
    /// Целевые сервисы (если не заданы — все активные не-protected).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub targets: Option<Vec<String>>,
}

/// Результат `strategy.recompose` (`{"job_id": ...}`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StrategyRecomposeResult {
    /// Идентификатор фоновой задачи пересборки (прогресс — в `get_state.pick`).
    pub job_id: String,
}

/// Состав активной составной стратегии для `get_state` (без секретов).
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct StrategyCompositionView {
    /// Идентификатор активной стратегии (`composed-…`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub strategy_id: Option<String>,
    /// Использованные фрагменты в детерминированном порядке.
    #[serde(default)]
    pub fragments: Vec<String>,
    /// Идентификатор рецепта (`best_recipe_id`/`recipe.id`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub recipe_id: Option<String>,
    /// Предупреждения композиции (если известны).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub warnings: Vec<String>,
}

/// Параметры `probe_service`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProbeServiceParams {
    /// Идентификатор сервиса.
    pub id: String,
}

/// Параметры `diagnose` (`service` или `url`, ровно одно поле).
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct DiagnoseParams {
    /// Идентификатор сервиса из seed (`youtube`, `discord`, …).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub service: Option<String>,
    /// Произвольный URL (`http://` или `https://`).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub url: Option<String>,
}

/// Результат `diagnose` — полный отчёт диагностики.
pub type DiagnoseResult = crate::diagnose::DiagnosisReport;

/// Результат `probe_service`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ProbeServiceResult {
    /// Результат пробы.
    pub result: ProbeResult,
}

/// Вид пользовательской записи «Мои сайты и приложения».
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CustomSiteKind {
    /// Сайт.
    #[default]
    Site,
    /// Приложение.
    App,
}

/// Пользовательская запись «Мои сайты и приложения».
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CustomSiteView {
    /// Стабильный идентификатор записи (`custom-<n>`).
    pub id: String,
    /// Отображаемое название.
    pub name: String,
    /// Вид записи (сайт/приложение).
    #[serde(default)]
    pub kind: CustomSiteKind,
    /// Нормализованные домены (нижний регистр, без схемы/пути/`www.`).
    #[serde(default)]
    pub domains: Vec<String>,
    /// Включена ли запись (домены попадают в hostlist только у включённых).
    #[serde(default)]
    pub enabled: bool,
}

/// Параметры `custom_sites.list` (`{}`).
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct CustomSitesParams {}

/// Параметры `custom_sites.add`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CustomSiteAddParams {
    /// Название записи (1–80 символов после trim).
    pub name: String,
    /// Вид записи (по умолчанию — сайт).
    #[serde(default)]
    pub kind: CustomSiteKind,
    /// Свободный текст с доменами/URL (через запятую, пробел, перенос строки, `;`).
    pub domains: String,
    /// Включить ли запись сразу (по умолчанию `true`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub enabled: Option<bool>,
}

/// Параметры `custom_sites.remove` и `custom_sites.probe`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CustomSiteParams {
    /// Идентификатор записи.
    pub id: String,
}

/// Параметры `custom_sites.set_enabled`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CustomSiteSetEnabledParams {
    /// Идентификатор записи.
    pub id: String,
    /// Новое состояние включённости.
    pub enabled: bool,
}

/// Результат `custom_sites.list` и `custom_sites.remove`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CustomSitesListResult {
    /// Все записи в порядке хранения.
    pub sites: Vec<CustomSiteView>,
}

/// Результат `custom_sites.add` и `custom_sites.set_enabled`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CustomSiteResult {
    /// Добавленная/изменённая запись.
    pub site: CustomSiteView,
    /// Полный список записей после изменения.
    pub sites: Vec<CustomSiteView>,
}

/// Параметры `custom_sites.update` (частичное обновление: все поля, кроме `id`,
/// опциональны; переданное поле валидируется и заменяется, отсутствующее — остаётся).
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct CustomSiteUpdateParams {
    /// Идентификатор изменяемой записи.
    pub id: String,
    /// Новое название записи (алиас `label` принимается для совместимости).
    #[serde(default, alias = "label", skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
    /// Новый вид записи.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub kind: Option<CustomSiteKind>,
    /// Новый список доменов свободным текстом (как в `custom_sites.add`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub domains: Option<String>,
    /// Новое состояние включённости.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub enabled: Option<bool>,
}

/// Результат `custom_sites.export`: JSON для импорта и человекочитаемый текст.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CustomSiteExportResult {
    /// Pretty JSON вида `{"schema_version":1,"sites":[CustomSiteView...]}` (без секретов).
    pub json: String,
    /// Текст по строке на запись `Название: domain1, domain2` (импортируется обратно).
    pub text: String,
    /// Количество экспортированных записей.
    pub count: u32,
}

/// Параметры `custom_sites.import`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CustomSiteImportParams {
    /// JSON (`{"schema_version":1,"sites":[...]}` / `{"sites":[...]}`) или текст.
    pub data: String,
}

/// Пропущенная при импорте запись с причиной.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CustomSiteImportSkip {
    /// Краткое описание записи (имя, строка или домен, ≤ 120 символов).
    pub entry: String,
    /// Причина пропуска по-русски.
    pub reason: String,
}

/// Результат `custom_sites.import`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CustomSiteImportResult {
    /// Сколько записей добавлено.
    pub added: u32,
    /// Сколько записей пропущено.
    pub skipped: u32,
    /// Причины пропуска (в порядке исходных записей).
    #[serde(default)]
    pub reasons: Vec<CustomSiteImportSkip>,
    /// Полный список записей после импорта.
    pub sites: Vec<CustomSiteView>,
}

/// Статический пресет для «Моих сайтов и приложений».
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CustomSitePreset {
    /// Идентификатор пресета (`rutracker`, `instagram-facebook`, …).
    pub id: String,
    /// Название для кнопки.
    pub name: String,
    /// Короткое описание.
    pub description: String,
    /// Вид записи (сайт/приложение).
    #[serde(default)]
    pub kind: CustomSiteKind,
    /// Нормализованные домены пресета.
    pub domains: Vec<String>,
    /// Предупреждение (например, о возможном IP-блоке), если есть.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub warning: Option<String>,
}

/// Результат `custom_sites.presets`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CustomSitePresetsResult {
    /// Доступные статические пресеты.
    pub presets: Vec<CustomSitePreset>,
}

/// Параметры `pause` (`minutes = 0` — снять паузу).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PauseParams {
    /// Длительность паузы в минутах.
    pub minutes: u32,
}

/// Запись последней пробы для `get_diagnostics`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ProbeRecord {
    /// Идентификатор сервиса.
    pub service_id: String,
    /// Имя пробы.
    pub probe: String,
    /// Результат.
    pub result: ProbeResult,
    /// Время выполнения (RFC3339 UTC), если известно.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub at: Option<String>,
}

/// Статус процесса движка для диагностики.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct EngineProcessStatus {
    /// Запущен ли процесс.
    pub running: bool,
    /// PID процесса.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub pid: Option<u32>,
    /// Версия установленного движка.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub version: Option<String>,
    /// Безопасная деталь/причина.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub detail: Option<String>,
}

/// Сводка статусов движков для `get_diagnostics`.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct EngineStatus {
    /// DPI-движок (winws2).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub dpi: Option<EngineProcessStatus>,
    /// Proxy-движок (sing-box).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub proxy: Option<EngineProcessStatus>,
    /// Telegram-мост (tg-ws-proxy).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub telegram: Option<EngineProcessStatus>,
}

/// Результат `get_diagnostics`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct DiagnosticsResult {
    /// Последние выполненные пробы.
    pub last_probes: Vec<ProbeRecord>,
    /// Статусы движков.
    pub engine_status: EngineStatus,
    /// Краткая сводка снапшота NetGuard (без секретов).
    pub netguard_snapshot_summary: Option<String>,
    /// Предупреждения preflight-проверки конфликтов (сторонние VPN/WinDivert; без секретов).
    #[serde(default)]
    pub preflight_warnings: Vec<String>,
    /// Последние 5 инцидентов «чёрного ящика» (сводки без хвоста лога/секретов; M6.2).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub incidents_recent: Vec<IncidentSummaryView>,
}

/// Результат `export_report`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ExportReportResult {
    /// Путь к собранному zip-отчёту (без секретов внутри).
    pub path: String,
}

/// Безопасная статистика клиента Telegram из `proxy.log` (только счётчики).
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct TelegramClientStats {
    /// Всего клиентских подключений.
    pub total: u64,
    /// Активных подключений сейчас.
    pub active: u64,
    /// Прямых WebSocket-соединений.
    pub ws: u64,
    /// H2-медиа соединений.
    pub h2: u64,
    /// H2-запросов.
    pub h2_req: u64,
    /// Соединений через Cloudflare-фолбэк.
    pub cf: u64,
    /// TCP-фолбэков.
    pub tcp_fb: u64,
    /// Ошибок рукопожатия/клиента.
    pub bad: u64,
    /// Ошибок прогрева/пула.
    pub err: u64,
    /// Отдано байт.
    pub up_bytes: u64,
    /// Принято байт.
    pub down_bytes: u64,
}

/// Статус Telegram для `get_state` (без ссылки/секрета).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TelegramStatusView {
    /// Состояние моста.
    pub state: TelegramBridgeState,
    /// Порт локального прокси.
    pub port: u16,
    /// Настроен ли секрет в DPAPI.
    pub secret_configured: bool,
    /// Последняя безопасная статистика клиента из `proxy.log` (если известна).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub client_stats: Option<TelegramClientStats>,
    /// Был ли клиент Telegram подключён (по безопасной статистике).
    #[serde(default)]
    pub client_seen: bool,
}

/// Результат `telegram.smart_status` и `telegram.health_check` (`{"status": ...}`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TelegramSmartStatusResult {
    /// Понятный статус Telegram Smart Mode (без секретов).
    pub status: TelegramSmartStatus,
}

/// Параметры `telegram.smart_status` (`{}`).
pub type TelegramSmartStatusParams = EmptyParams;
/// Параметры `telegram.health_check` (`{}`).
pub type TelegramHealthCheckParams = EmptyParams;

/// Параметры `telegram.set_cf_domain {domain?}`.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct TelegramSetCfDomainParams {
    /// Свой домен Cloudflare (без схемы/пути/порта); `None`/пустая строка — сброс.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub domain: Option<String>,
}

/// Результат `telegram.connect`/`disconnect`/`status` (`{"state": ...}`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TelegramStateResult {
    /// Состояние моста.
    pub state: TelegramBridgeState,
}

/// Результат `telegram.get_link` (единственный ответ с `tg://`-ссылкой).
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TelegramGetLinkResult {
    /// `tg://proxy?...&secret=dd<32hex>` (не логировать).
    pub link: String,
    /// Порт локального прокси.
    pub port: u16,
    /// Состояние моста.
    pub state: TelegramBridgeState,
}

impl fmt::Debug for TelegramGetLinkResult {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("TelegramGetLinkResult")
            .field("link", &"tg://proxy?••••")
            .field("port", &self.port)
            .field("state", &self.state)
            .finish()
    }
}

/// Метаданные подписки для `get_state` (без секретов).
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct SubscriptionStatusView {
    /// Настроена ли подписка.
    pub configured: bool,
    /// Отображаемое имя.
    pub display_name: Option<String>,
    /// Маскированный источник.
    pub masked_source: Option<String>,
    /// Время последнего обновления (RFC3339 UTC).
    pub updated_at: Option<String>,
    /// Число серверов в последней подписке.
    pub servers_count: usize,
}

/// Результат `get_state`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct GetStateResult {
    /// Runtime-состояние ядра.
    pub core_state: CoreState,
    /// Текущий режим.
    pub mode: Mode,
    /// Срез состояний сервисов.
    pub services: Vec<ServiceStateView>,
    /// Сводка здоровья.
    pub health: HealthSummary,
    /// Статус Telegram (без секрета/ссылки).
    pub telegram: TelegramStatusView,
    /// Метаданные подписки (без секретов).
    pub subscription: SubscriptionStatusView,
    /// Текущая политика QUIC (`config.quic_policy`).
    #[serde(default)]
    pub quic_policy: QuicPolicy,
    /// Прогресс текущего/последнего автоподбора (если был).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pick: Option<PickProgress>,
    /// Задача замеров `metrics.run` (текущая или последняя; M6.1, аддитивно).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub metrics_job: Option<MetricsJobView>,
    /// Сводка оптимизатора (M6.1, аддитивно; `None` — нет данных/записей).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub optimization: Option<GetStateOptimization>,
    /// Текущий сценарий-пресет (`config.scenario`; старые JSON → `auto`).
    #[serde(default = "crate::scenario::default_scenario_id")]
    pub scenario: String,
    /// Предыдущий сценарий перед «Напрямую» (если есть; аддитивно).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub previous_scenario: Option<String>,
    /// Состав активной составной стратегии (M6.2, аддитивно; `None` — seed/нет).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub strategy_composition: Option<StrategyCompositionView>,
    /// Краткий статус DNS-щита (M6.2, аддитивно; `None` — нет данных).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub dns_guard: Option<GetStateDnsGuard>,
    /// Задача «Интернет-паспорта» `passport.scan` (текущая/последняя; M6.2, аддитивно).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub passport_job: Option<PassportJobView>,
    /// Статус IPv6 и политики AAAA (M6.2, аддитивно; `None` — нет данных).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ipv6: Option<Ipv6StatusView>,
}

/// Статус IPv6 в сети и применённой политики (`ipv6.status`, `get_state.ipv6`,
/// события `ipv6.state`). Без секретов.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Ipv6StatusView {
    /// Есть ли глобальный IPv6-адрес (2000::/3, включая туннели/Teredo).
    #[serde(default)]
    pub global: bool,
    /// Работает ли IPv6 в сети: `None` — не проверялось/нет IPv6,
    /// `Some(false)` — глобальный адрес есть, но транспорт не проходит.
    #[serde(default)]
    pub working: Option<bool>,
    /// Выбранный режим политики (`auto`/`system`/`prefer_ipv4`).
    #[serde(default)]
    pub mode: crate::ipv6::Ipv6Mode,
    /// Эффективный режим после оценки сети (`system`/`prefer_ipv4`).
    #[serde(default)]
    pub effective_mode: crate::ipv6::Ipv6EffectiveMode,
    /// Эффективный список доменов AAAA-политики (для DNS-щита).
    #[serde(default)]
    pub prefer_ipv4_domains: Vec<String>,
    /// Включён ли DNS-щит (через него применяется AAAA-политика).
    #[serde(default)]
    pub dns_shield_enabled: bool,
    /// Подсказка (например, «включите DNS-щит для AAAA-политики»).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub hint: Option<String>,
}

/// Параметры `ipv6.set_policy { mode, domains? }`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Ipv6SetPolicyParams {
    /// Новый режим политики (`auto`/`system`/`prefer_ipv4`).
    pub mode: crate::ipv6::Ipv6Mode,
    /// Доп. домены для prefer_ipv4 (`None` — не менять текущие, `[]` — очистить).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub domains: Option<Vec<String>>,
}

/// Событие `ipv6.state`: изменение статуса IPv6/политики.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Ipv6StateEvent {
    /// Актуальный статус IPv6.
    pub status: Ipv6StatusView,
}

/// Краткий статус DNS-щита для `get_state.dns_guard` (без секретов).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GetStateDnsGuard {
    /// Активен ли DNS-щит.
    pub enabled: bool,
    /// Состояние (`off`/`starting`/`running`/`degraded`/`error`).
    pub state: DnsShieldState,
    /// Апстримы DoH (id из seed) в порядке приоритета.
    #[serde(default)]
    pub upstreams: Vec<String>,
    /// Результат последней проверки подмены (`None` — не проверялось).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub poison_spoofed: Option<bool>,
}

/// Состояние DNS-щита (`dns.status.state`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DnsShieldState {
    /// Выключен.
    #[default]
    Off,
    /// Запускается/применяет DNS.
    Starting,
    /// Работает через DoH.
    Running,
    /// Работает с fallback на системный резолвер (DoH недоступен).
    Degraded,
    /// Ошибка (не удалось включить/вернуть DNS и т.п.).
    Error,
}

impl DnsShieldState {
    /// Строковое имя состояния (совпадает с JSON).
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Off => "off",
            Self::Starting => "starting",
            Self::Running => "running",
            Self::Degraded => "degraded",
            Self::Error => "error",
        }
    }
}

/// Статус DNS-щита (`dns.status` и события `dns.state`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct DnsStatusView {
    /// Активен ли DNS-щит.
    pub enabled: bool,
    /// Состояние.
    pub state: DnsShieldState,
    /// Адрес локального резолвера (`127.0.0.1:53`), если запущен.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub listen_addr: Option<String>,
    /// Апстримы DoH (id из seed).
    pub upstreams: Vec<String>,
    /// Записей в кэше.
    pub cache_entries: u32,
    /// Попаданий в кэш.
    pub cache_hits: u64,
    /// Промахов кэша.
    pub cache_misses: u64,
    /// Домены AAAA-политики (prefer IPv4).
    pub prefer_ipv4_domains: Vec<String>,
    /// Последняя проверка подмены DNS (если была).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub poison: Option<PoisonCheckResult>,
    /// Последняя безопасная ошибка (по-русски), если есть.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub last_error: Option<String>,
    /// Эффективный IPv6-режим политики (`system`/`prefer_ipv4`; M6.2).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ipv6_mode: Option<crate::ipv6::Ipv6EffectiveMode>,
}

impl Default for DnsStatusView {
    fn default() -> Self {
        Self {
            enabled: false,
            state: DnsShieldState::Off,
            listen_addr: None,
            upstreams: Vec::new(),
            cache_entries: 0,
            cache_hits: 0,
            cache_misses: 0,
            prefer_ipv4_domains: Vec::new(),
            poison: None,
            last_error: None,
            ipv6_mode: None,
        }
    }
}

/// Параметры `dns.enable` (опционально переопределяют config).
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct DnsEnableParams {
    /// Апстримы DoH (id из seed; без пустого списка).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub upstreams: Option<Vec<String>>,
    /// Домены AAAA-политики (prefer IPv4).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub prefer_ipv4_domains: Option<Vec<String>>,
}

/// Параметры `dns.disable` (`{}`).
pub type DnsDisableParams = EmptyParams;
/// Параметры `dns.flush` (`{}`).
pub type DnsFlushParams = EmptyParams;
/// Параметры `dns.poison_check` (`{}`).
pub type DnsPoisonCheckParams = EmptyParams;
/// Параметры `dns.benchmark` (`{}`).
pub type DnsBenchmarkParams = EmptyParams;

/// Результат `dns.enable`/`dns.disable` (`{"status": ...}`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DnsStatusResult {
    /// Статус DNS-щита после операции.
    pub status: DnsStatusView,
}

/// Результат `dns.flush` (`{"cleared": bool}`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DnsFlushResult {
    /// Кэш был очищен (щит запущен).
    pub cleared: bool,
}

/// Результат `dns.poison_check` (`{"result": ...}`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DnsPoisonCheckResult {
    /// Результат проверки подмены.
    pub result: PoisonCheckResult,
}

/// Результат `dns.benchmark` (`{"entries": [...]}`).
#[derive(Debug, Clone, PartialEq, Default, Serialize, Deserialize)]
pub struct DnsBenchmarkResult {
    /// Записи DNS-бенчмарка (системный + DoH).
    #[serde(default)]
    pub entries: Vec<DnsBenchEntry>,
}

/// Событие `dns.state`: изменение статуса DNS-щита.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DnsStateEvent {
    /// Актуальный статус.
    pub status: DnsStatusView,
}

/// Сводка оптимизатора для `get_state.optimization` (без секретов).
#[derive(Debug, Clone, PartialEq, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct GetStateOptimization {
    /// Последняя/текущая запись оптимизации (если была).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub active_record: Option<OptimizeRecord>,
    /// Ожидающая подтверждения/применения запись (если есть).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pending: Option<OptimizeRecord>,
    /// Оценка качества последнего замера (0..10), если есть.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_quality: Option<QualityScore>,
}

/// Параметры `set_quic_policy`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SetQuicPolicyParams {
    /// Новая политика QUIC (`fake | block_udp443`).
    pub policy: QuicPolicy,
}

/// Результат `set_quic_policy`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SetQuicPolicyResult {
    /// Применённая политика QUIC.
    pub policy: QuicPolicy,
}

/// Параметры `proxy.import_subscription` (секрет передаётся только внутрь).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProxyImportSubscriptionParams {
    /// Входные данные подписки (URL/ключ/ссылки/JSON).
    pub secret: SubscriptionInput,
}

/// Параметры `proxy.refresh_subscription`.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct ProxyRefreshSubscriptionParams {
    /// Идентификатор подписки (если не задан — текущая).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub id: Option<String>,
}

/// Параметры `proxy.remove_subscription`.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct ProxyRemoveSubscriptionParams {
    /// Идентификатор подписки (если не задан — текущая).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub id: Option<String>,
}

/// Результат импорта/обновления подписки (`{"view": SubscriptionView}`).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ProxySubscriptionResult {
    /// Безопасное представление подписки.
    pub view: SubscriptionView,
}

/// Параметры `mobile.export_profile` (`{}`).
pub type MobileExportParams = EmptyParams;

/// Результат `mobile.export_profile`: готовый мобильный JSON-профиль sing-box.
///
/// `config_json` содержит секреты подписки (UUID/пароли/ключи) — не логировать,
/// не включать в отчёты; `Debug` скрывает содержимое конфига.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MobileExportResult {
    /// Готовый JSON-конфиг sing-box 1.14.11 (pretty, содержит секреты подписки).
    pub config_json: String,
    /// Имя файла экспорта (`perehod-mobile.json`).
    pub filename: String,
    /// Число серверов подписки в конфиге.
    pub servers_count: u32,
    /// Число proxy-доменов в итоговом конфиге (сервисы + «Мои сайты»).
    pub proxy_domains_count: u32,
}

impl fmt::Debug for MobileExportResult {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("MobileExportResult")
            .field(
                "config_json",
                &format!("<json: {} байт, скрыто>", self.config_json.len()),
            )
            .field("filename", &self.filename)
            .field("servers_count", &self.servers_count)
            .field("proxy_domains_count", &self.proxy_domains_count)
            .finish()
    }
}

/// Результат `updates.check`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct UpdatesCheckResult {
    /// Есть ли доступное обновление.
    pub available: bool,
    /// Версия обновления, если есть.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub version: Option<String>,
}

/// Параметры `stop_daemon`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StopDaemonParams {
    /// Подтверждение остановки (должно быть `true`).
    pub confirm: bool,
}

/// Параметры `network_profiles` (`{}`).
pub type NetworkProfilesParams = EmptyParams;

/// Параметры `network_rename_profile`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct NetworkRenameProfileParams {
    /// Идентификатор профиля сети (`np-<8 hex>`).
    pub id: String,
    /// Новое название профиля (1..=64 символа).
    pub label: String,
}

/// Результат `network_profiles`: список профилей и текущая сеть.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct NetworkProfilesResult {
    /// Все сохранённые профили сетей.
    pub profiles: Vec<NetworkProfile>,
    /// Идентификатор текущего профиля сети (если определён).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub current_id: Option<String>,
    /// Название текущего профиля сети (если определён).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub current_label: Option<String>,
}

/// Результат `network_rename_profile`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct NetworkRenameProfileResult {
    /// Переименованный профиль сети.
    pub profile: NetworkProfile,
}

/// Параметры `metrics.get_state` (`{}`).
pub type MetricsGetStateParams = EmptyParams;

/// Результат `metrics.get_state`: последний замер и оценка качества.
#[derive(Debug, Clone, PartialEq, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct MetricsGetStateResult {
    /// Последний сохранённый замер (из `latest.json`), если есть.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub latest: Option<MeasurementRunSummary>,
    /// Оценка качества последнего замера (сохранённая или вычисленная).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub quality: Option<QualityScore>,
}

/// Параметры `metrics.history`.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct MetricsHistoryParams {
    /// Фильтр по виду замера (если не задан — все виды).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub kind: Option<MeasurementKind>,
    /// Сколько последних запусков вернуть (1..=500, по умолчанию 50).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub limit: Option<u32>,
}

/// Результат `metrics.history`: запуски от свежих к старым.
#[derive(Debug, Clone, PartialEq, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct MetricsHistoryResult {
    /// Найденные запуски (свежие первыми).
    pub runs: Vec<MeasurementRunSummary>,
}

/// Параметры `metrics.compare`: идентификаторы двух запусков (`"latest"` допустим).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MetricsCompareParams {
    /// Первый (обычно «до») запуск: id или `"latest"`.
    pub a: String,
    /// Второй (обычно «после») запуск: id или `"latest"`.
    pub b: String,
}

/// Результат `metrics.compare` (`{delta, verdict, summary}`).
pub type MetricsCompareResult = CompareResult;

/// Максимальное число пользовательских целей в `metrics.run` (`targets`).
pub const MAX_METRICS_TARGETS: usize = 10;

/// Набор замера `metrics.run` (`suite`).
///
/// Имена в JSON — `snake_case` (`quick`, `full`, `ping`, `speed`, `dns`,
/// `route`, `ab`); неизвестный набор отклоняется с понятной русской ошибкой.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum MetricsSuite {
    /// Быстрая проверка: пинг (сокращённый) + DNS + маршрут (без скорости).
    #[default]
    Quick,
    /// Полный замер: пинг + скорость + DNS + маршрут.
    Full,
    /// Только пинг-серии.
    Ping,
    /// Только скорость и bufferbloat.
    Speed,
    /// Только DNS-бенчмарк.
    Dns,
    /// Только маршрут/PMTU/Wi‑Fi.
    Route,
    /// Сравнение с эталоном сети (быстрый набор без скорости).
    Ab,
}

impl MetricsSuite {
    /// Строковое имя набора (совпадает с JSON).
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Quick => "quick",
            Self::Full => "full",
            Self::Ping => "ping",
            Self::Speed => "speed",
            Self::Dns => "dns",
            Self::Route => "route",
            Self::Ab => "ab",
        }
    }

    /// Разбирает имя набора (`quick`/`full`/`ping`/`speed`/`dns`/`route`/`ab`).
    pub fn parse(value: &str) -> Option<Self> {
        match value {
            "quick" => Some(Self::Quick),
            "full" => Some(Self::Full),
            "ping" => Some(Self::Ping),
            "speed" => Some(Self::Speed),
            "dns" => Some(Self::Dns),
            "route" => Some(Self::Route),
            "ab" => Some(Self::Ab),
            _ => None,
        }
    }
}

impl fmt::Display for MetricsSuite {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl<'de> Deserialize<'de> for MetricsSuite {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        let raw = String::deserialize(deserializer)?;
        Self::parse(&raw).ok_or_else(|| {
            serde::de::Error::custom(format!(
                "неизвестный набор замеров «{raw}» (ожидается quick, full, ping, speed, dns, route или ab)"
            ))
        })
    }
}

/// Параметры `metrics.run`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MetricsRunParams {
    /// Набор замера.
    pub suite: MetricsSuite,
    /// Пользовательские цели: для `ping` — до [`MAX_METRICS_TARGETS`] строк
    /// (`host`, `host:port` или `http(s)://host/path`), для `route` — одна
    /// цель-хост; для остальных наборов непустой список отклоняется.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub targets: Option<Vec<String>>,
    /// Число замеров пинга на цель (1..=20; только для `ping`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub samples: Option<u32>,
}

/// Результат `metrics.run` (`{job_id}`); итог приходит событием `metrics.result`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MetricsRunResult {
    /// Идентификатор фоновой задачи замера.
    pub job_id: String,
}

/// Состояние задачи замера (`MetricsJobView.state`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum MetricsJobState {
    /// Замер выполняется.
    #[default]
    Running,
    /// Замер завершён, результат сохранён в хранилище.
    Done,
    /// Замер не удался (фатальная ошибка бэкенда/сохранения/потока).
    Failed,
}

/// Прогресс/итог задачи `metrics.run` для `get_state` (без секретов).
#[derive(Debug, Clone, PartialEq, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct MetricsJobView {
    /// Идентификатор задачи (`MetricsRunResult.job_id`).
    pub job_id: String,
    /// Текущее состояние задачи.
    pub state: MetricsJobState,
    /// Набор замера.
    pub suite: MetricsSuite,
    /// Текущий/последний этап (`ping`, `speed`, `dns`, `mtu`, `route`,
    /// `quality`, `done`, `error`).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub stage: Option<String>,
    /// Прогресс 0..=100.
    pub percent: u8,
    /// Время старта задачи (RFC3339 UTC).
    pub started_at: String,
    /// Время завершения задачи (RFC3339 UTC), если завершена.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub finished_at: Option<String>,
    /// Безопасный краткий итог/причина (без секретов).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub message: Option<String>,
}

/// Событие `metrics.progress`: прогресс задачи замера (не чаще ~4 Гц).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MetricsProgressEvent {
    /// Идентификатор задачи.
    pub job_id: String,
    /// Этап (`ping`, `speed`, `dns`, `mtu`, `route`, `quality`, `done`).
    pub stage: String,
    /// Прогресс 0..=100.
    pub percent: u8,
}

/// Событие `metrics.result`: завершённый и сохранённый замер.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct MetricsResultEvent {
    /// Сохранённый замер (с присвоенным `id`).
    pub run: MeasurementRunSummary,
}

/// Событие `metrics.error`: фатальная ошибка задачи замера (без секретов).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MetricsErrorEvent {
    /// Идентификатор задачи.
    pub job_id: String,
    /// Безопасное сообщение об ошибке по-русски.
    pub message: String,
}

/// Параметры `passport.scan`.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct PassportScanParams {
    /// Включить цели из «Моих сайтов» (по умолчанию выключено).
    #[serde(skip_serializing_if = "is_false")]
    pub include_custom: bool,
    /// Быстрый режим (сокращённый набор целей и таймауты).
    #[serde(skip_serializing_if = "is_false")]
    pub fast: bool,
}

fn is_false(value: &bool) -> bool {
    !*value
}

/// Результат `passport.scan` (`{job_id}`); итог приходит событием `passport.result`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PassportScanResult {
    /// Идентификатор фоновой задачи паспорта.
    pub job_id: String,
}

/// Состояние задачи `passport.scan` (`PassportJobView.state`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PassportJobState {
    /// Паспорт строится.
    #[default]
    Running,
    /// Паспорт готов и сохранён в кэше сети.
    Done,
    /// Ошибка выполнения (без секретов).
    Failed,
}

/// Прогресс/итог задачи `passport.scan` для `get_state.passport_job` (без секретов).
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct PassportJobView {
    /// Идентификатор задачи (`passport-<pid>-<n>`).
    pub job_id: String,
    /// Состояние задачи.
    pub state: PassportJobState,
    /// Быстрый режим.
    pub fast: bool,
    /// Включены ли цели из «Моих сайтов».
    pub include_custom: bool,
    /// Текущий/последний этап (`scan`/`classify`/`save`/`done`/`error`).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub stage: Option<String>,
    /// Сколько целей уже проверено.
    pub done: u32,
    /// Всего целей в паспорте.
    pub total: u32,
    /// Прогресс 0..=100.
    pub percent: u8,
    /// Время старта задачи (RFC3339 UTC).
    pub started_at: String,
    /// Время завершения задачи (RFC3339 UTC), если завершена.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub finished_at: Option<String>,
    /// Безопасный краткий итог/причина (без секретов).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub message: Option<String>,
}

/// Событие `passport.progress`: прогресс задачи паспорта (≤ 4 Гц).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PassportProgressEvent {
    /// Идентификатор задачи.
    pub job_id: String,
    /// Этап (`scan`/`classify`/`save`/`done`).
    pub stage: String,
    /// Сколько целей уже проверено.
    pub done: u32,
    /// Всего целей.
    pub total: u32,
    /// Прогресс 0..=100.
    pub percent: u8,
}

/// Событие `passport.result`: готовый отчёт паспорта.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PassportResultEvent {
    /// Готовый отчёт (сохранён в кэше текущей сети).
    pub report: PassportReport,
}

/// Событие `passport.error`: ошибка задачи паспорта (без секретов).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PassportErrorEvent {
    /// Идентификатор задачи.
    pub job_id: String,
    /// Безопасное сообщение об ошибке по-русски.
    pub message: String,
}

/// Параметры `passport.get` (`{}`).
pub type PassportGetParams = EmptyParams;

/// Результат `passport.get`: последний отчёт текущей сети и история (сводки).
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct PassportGetResult {
    /// Последний отчёт паспорта текущей сети (если есть).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub report: Option<PassportReport>,
    /// История паспортов текущей сети (сводки, свежие первыми).
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub history: Vec<PassportHistoryEntry>,
}

/// Параметры `passport.export`.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct PassportExportParams {
    /// Формат экспорта (`json` по умолчанию или `txt`).
    pub format: PassportExportFormat,
}

/// Результат `passport.export` (без секретов).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PassportExportResult {
    /// Формат экспорта.
    pub format: PassportExportFormat,
    /// Содержимое отчёта (JSON или читаемый текст).
    pub content: String,
    /// Безопасное имя файла (`passport-<ts>.json|txt`).
    pub filename: String,
}

/// Параметры `passport.invalidate` (`{}`).
pub type PassportInvalidateParams = EmptyParams;

/// Результат `passport.invalidate` (`{removed}`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PassportInvalidateResult {
    /// Был ли удалён кэш текущей сети.
    pub removed: bool,
}

/// Параметры `optimize.plan`.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct OptimizePlanParams {
    /// Идентификатор замера (если не задан — последний сохранённый).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub run_id: Option<String>,
}

/// Результат `optimize.plan`: предложения по последнему/указанному замеру.
#[derive(Debug, Clone, PartialEq, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct OptimizePlanResult {
    /// Предложения оптимизации (детерминированный порядок планировщика).
    pub proposals: Vec<OptimizeProposal>,
}

/// Параметры `optimize.apply`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OptimizeApplyParams {
    /// Идентификатор предложения из текущего плана (`optimize.plan`).
    pub proposal_id: String,
    /// Явное подтверждение применения (обязательно `true`).
    #[serde(default)]
    pub confirm: bool,
}

/// Результат `optimize.apply`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct OptimizeApplyResult {
    /// Созданная запись оптимизации.
    pub record: OptimizeRecord,
    /// Дедлайн «Оставить» (RFC3339 UTC), если запись применена и ожидает.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rollback_at: Option<String>,
}

/// Параметры `optimize.keep` и `optimize.rollback`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OptimizeRecordParams {
    /// Идентификатор записи оптимизации (`opt-...`).
    pub record_id: String,
}

/// Результат `optimize.keep` и `optimize.rollback`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct OptimizeRecordResult {
    /// Обновлённая запись оптимизации.
    pub record: OptimizeRecord,
}

/// Параметры `optimize.status` (`{}`).
pub type OptimizeStatusParams = EmptyParams;

/// Результат `optimize.status`.
#[derive(Debug, Clone, PartialEq, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct OptimizeStatusResult {
    /// Последняя/текущая запись оптимизации (если была).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub record: Option<OptimizeRecord>,
    /// Ожидающая подтверждения/применения запись (если есть).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub pending: Option<OptimizeRecord>,
}

/// Событие `optimize.state`: изменение состояния записи оптимизации.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct OptimizeStateEvent {
    /// Запись оптимизации после изменения.
    pub record: OptimizeRecord,
}

/// Параметры `get_state` (`{}`).
pub type GetStateParams = EmptyParams;
/// Параметры `get_diagnostics` (`{}`).
pub type GetDiagnosticsParams = EmptyParams;
/// Параметры `export_report` (`{}`).
pub type ExportReportParams = EmptyParams;
/// Параметры `telegram.connect` (`{}`).
pub type TelegramConnectParams = EmptyParams;
/// Параметры `telegram.disconnect` (`{}`).
pub type TelegramDisconnectParams = EmptyParams;
/// Параметры `telegram.get_link` (`{}`).
pub type TelegramGetLinkParams = EmptyParams;
/// Параметры `telegram.status` (`{}`).
pub type TelegramStatusParams = EmptyParams;
/// Параметры `updates.check` (`{}`).
pub type UpdatesCheckParams = EmptyParams;
/// Параметры `updates.apply` (`{}`).
pub type UpdatesApplyParams = EmptyParams;

/// Уровень события `log`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum LogLevel {
    /// Отладка.
    Debug,
    /// Информация.
    Info,
    /// Предупреждение.
    Warn,
    /// Ошибка.
    Error,
}

/// Уровень всплывающего уведомления `toast`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum ToastLevel {
    /// Информация.
    Info,
    /// Предупреждение.
    Warn,
    /// Ошибка.
    Error,
}

/// Событие `state`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StateEvent {
    /// Runtime-состояние ядра.
    pub core_state: CoreState,
    /// Режим пользователя.
    pub mode: Mode,
}

/// Событие `service_status`: `runtime` и его поля (`strategy_id`/`reason`/...) плоско.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ServiceStatusEvent {
    /// Идентификатор сервиса.
    pub id: String,
    /// Текущее состояние сервиса (плоско).
    #[serde(flatten)]
    pub runtime: ServiceRuntime,
}

/// Событие `probe_result`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ProbeResultEvent {
    /// Идентификатор сервиса.
    pub service_id: String,
    /// Имя пробы.
    pub probe: String,
    /// Результат.
    pub result: ProbeResult,
}

/// Событие `log` (сообщение уже прошло redaction).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LogEvent {
    /// Уровень.
    pub level: LogLevel,
    /// Целевой модуль/компонент.
    pub target: String,
    /// Текст сообщения (после redaction).
    pub message: String,
}

/// Событие `toast`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ToastEvent {
    /// Уровень уведомления.
    pub level: ToastLevel,
    /// Текст (после redaction).
    pub text: String,
}

/// Имена методов IPC.
pub mod methods {
    /// `hello`.
    pub const HELLO: &str = "hello";
    /// `get_state`.
    pub const GET_STATE: &str = "get_state";
    /// `subscribe`.
    pub const SUBSCRIBE: &str = "subscribe";
    /// `set_mode`.
    pub const SET_MODE: &str = "set_mode";
    /// `set_service`.
    pub const SET_SERVICE: &str = "set_service";
    /// `pick_strategy`.
    pub const PICK_STRATEGY: &str = "pick_strategy";
    /// `cancel_pick`.
    pub const CANCEL_PICK: &str = "cancel_pick";
    /// `probe_service`.
    pub const PROBE_SERVICE: &str = "probe_service";
    /// `diagnose` — пошаговая диагностика сервиса или URL.
    pub const DIAGNOSE: &str = "diagnose";
    /// `pause`.
    pub const PAUSE: &str = "pause";
    /// `get_diagnostics`.
    pub const GET_DIAGNOSTICS: &str = "get_diagnostics";
    /// `export_report`.
    pub const EXPORT_REPORT: &str = "export_report";
    /// `telegram.connect`.
    pub const TELEGRAM_CONNECT: &str = "telegram.connect";
    /// `telegram.disconnect`.
    pub const TELEGRAM_DISCONNECT: &str = "telegram.disconnect";
    /// `telegram.get_link`.
    pub const TELEGRAM_GET_LINK: &str = "telegram.get_link";
    /// `telegram.status`.
    pub const TELEGRAM_STATUS: &str = "telegram.status";
    /// `telegram.smart_status` — понятный статус Smart Mode (M6.2).
    pub const TELEGRAM_SMART_STATUS: &str = "telegram.smart_status";
    /// `telegram.health_check` — проверка доступности CF-фронтов (M6.2).
    pub const TELEGRAM_HEALTH_CHECK: &str = "telegram.health_check";
    /// `telegram.set_cf_domain` — смена пользовательского CF-домена (M6.2).
    pub const TELEGRAM_SET_CF_DOMAIN: &str = "telegram.set_cf_domain";
    /// `proxy.import_subscription`.
    pub const PROXY_IMPORT_SUBSCRIPTION: &str = "proxy.import_subscription";
    /// `proxy.remove_subscription`.
    pub const PROXY_REMOVE_SUBSCRIPTION: &str = "proxy.remove_subscription";
    /// `proxy.refresh_subscription`.
    pub const PROXY_REFRESH_SUBSCRIPTION: &str = "proxy.refresh_subscription";
    /// `updates.check`.
    pub const UPDATES_CHECK: &str = "updates.check";
    /// `updates.apply`.
    pub const UPDATES_APPLY: &str = "updates.apply";
    /// `set_quic_policy`.
    pub const SET_QUIC_POLICY: &str = "set_quic_policy";
    /// `custom_sites.list`.
    pub const CUSTOM_SITES_LIST: &str = "custom_sites.list";
    /// `custom_sites.add`.
    pub const CUSTOM_SITES_ADD: &str = "custom_sites.add";
    /// `custom_sites.remove`.
    pub const CUSTOM_SITES_REMOVE: &str = "custom_sites.remove";
    /// `custom_sites.set_enabled`.
    pub const CUSTOM_SITES_SET_ENABLED: &str = "custom_sites.set_enabled";
    /// `custom_sites.probe`.
    pub const CUSTOM_SITES_PROBE: &str = "custom_sites.probe";
    /// `custom_sites.update` — частичное изменение записи.
    pub const CUSTOM_SITES_UPDATE: &str = "custom_sites.update";
    /// `custom_sites.export` — экспорт записей (JSON и текст).
    pub const CUSTOM_SITES_EXPORT: &str = "custom_sites.export";
    /// `custom_sites.import` — импорт записей из JSON/текста (опасный метод).
    pub const CUSTOM_SITES_IMPORT: &str = "custom_sites.import";
    /// `custom_sites.presets` — статические пресеты.
    pub const CUSTOM_SITES_PRESETS: &str = "custom_sites.presets";
    /// `stop_daemon`.
    pub const STOP_DAEMON: &str = "stop_daemon";
    /// `network_profiles` — список сетевых профилей и текущая сеть.
    pub const NETWORK_PROFILES: &str = "network_profiles";
    /// `network_rename_profile` — переименование сетевого профиля.
    pub const NETWORK_RENAME_PROFILE: &str = "network_rename_profile";
    /// `metrics.get_state` — последний замер и оценка качества.
    pub const METRICS_GET_STATE: &str = "metrics.get_state";
    /// `metrics.history` — история замеров (фильтр kind/limit).
    pub const METRICS_HISTORY: &str = "metrics.history";
    /// `metrics.compare` — сравнение двух замеров «до/после».
    pub const METRICS_COMPARE: &str = "metrics.compare";
    /// `metrics.run` — запуск замера в фоне (`{job_id}` + события `metrics.*`).
    pub const METRICS_RUN: &str = "metrics.run";
    /// `optimize.plan` — предложения оптимизации по замеру.
    pub const OPTIMIZE_PLAN: &str = "optimize.plan";
    /// `optimize.apply` — применение предложения (опасный метод, `confirm=true`).
    pub const OPTIMIZE_APPLY: &str = "optimize.apply";
    /// `optimize.keep` — оставить применённое изменение.
    pub const OPTIMIZE_KEEP: &str = "optimize.keep";
    /// `optimize.rollback` — вернуть настройки как было.
    pub const OPTIMIZE_ROLLBACK: &str = "optimize.rollback";
    /// `optimize.status` — последняя/ожидающая запись оптимизации.
    pub const OPTIMIZE_STATUS: &str = "optimize.status";
    /// `mobile.export_profile` — экспорт мобильного JSON-профиля sing-box
    /// (опасный метод: ответ содержит секреты подписки).
    pub const MOBILE_EXPORT_PROFILE: &str = "mobile.export_profile";
    /// `scenarios.list` — список сценариев-пресетов и текущий/предыдущий.
    pub const SCENARIOS_LIST: &str = "scenarios.list";
    /// `scenarios.preview` — предпросмотр изменений сценария.
    pub const SCENARIOS_PREVIEW: &str = "scenarios.preview";
    /// `scenarios.apply` — применение сценария (сервисы/режим/QUIC/Telegram).
    pub const SCENARIOS_APPLY: &str = "scenarios.apply";
    /// `strategy.fragments` — библиотека фрагментов правил (конструктор).
    pub const STRATEGY_FRAGMENTS: &str = "strategy.fragments";
    /// `strategy.preview` — предпросмотр композиции по рецепту.
    pub const STRATEGY_PREVIEW: &str = "strategy.preview";
    /// `strategy.recompose` — пересборка стратегии из фрагментов в фоне.
    pub const STRATEGY_RECOMPOSE: &str = "strategy.recompose";
    /// `dns.status` — статус DNS-щита (M6.2).
    pub const DNS_STATUS: &str = "dns.status";
    /// `dns.enable` — включить DNS-щит (опасный метод).
    pub const DNS_ENABLE: &str = "dns.enable";
    /// `dns.disable` — выключить DNS-щит и вернуть DNS (опасный метод).
    pub const DNS_DISABLE: &str = "dns.disable";
    /// `dns.flush` — очистить кэш DNS-щита.
    pub const DNS_FLUSH: &str = "dns.flush";
    /// `dns.poison_check` — проверить подмену DNS.
    pub const DNS_POISON_CHECK: &str = "dns.poison_check";
    /// `dns.benchmark` — синхронный DNS-бенчмарк (системный + DoH).
    pub const DNS_BENCHMARK: &str = "dns.benchmark";
    /// `passport.scan` — запуск «Интернет-паспорта» в фоне (M6.2).
    pub const PASSPORT_SCAN: &str = "passport.scan";
    /// `passport.get` — последний паспорт текущей сети и история.
    pub const PASSPORT_GET: &str = "passport.get";
    /// `passport.export` — экспорт последнего паспорта (json/txt).
    pub const PASSPORT_EXPORT: &str = "passport.export";
    /// `passport.invalidate` — очистить кэш паспорта текущей сети.
    pub const PASSPORT_INVALIDATE: &str = "passport.invalidate";
    /// `ipv6.status` — статус IPv6 и политики AAAA (M6.2).
    pub const IPV6_STATUS: &str = "ipv6.status";
    /// `ipv6.set_policy` — сменить IPv6-политику (не опасный, как настройки).
    pub const IPV6_SET_POLICY: &str = "ipv6.set_policy";
    /// `app_filter.status` — статус per-app фильтра DPI (M6.2).
    pub const APP_FILTER_STATUS: &str = "app_filter.status";
    /// `app_filter.set` — изменение per-app фильтра DPI (M6.2).
    pub const APP_FILTER_SET: &str = "app_filter.set";
}

/// Имена событий IPC.
pub mod events {
    /// `state`.
    pub const STATE: &str = "state";
    /// `service_status`.
    pub const SERVICE_STATUS: &str = "service_status";
    /// `probe_result`.
    pub const PROBE_RESULT: &str = "probe_result";
    /// `log`.
    pub const LOG: &str = "log";
    /// `toast`.
    pub const TOAST: &str = "toast";
    /// `metrics.progress` — прогресс задачи замера.
    pub const METRICS_PROGRESS: &str = "metrics.progress";
    /// `metrics.result` — завершённый замер (`{run}`).
    pub const METRICS_RESULT: &str = "metrics.result";
    /// `metrics.error` — фатальная ошибка задачи замера (`{job_id, message}`).
    pub const METRICS_ERROR: &str = "metrics.error";
    /// `optimize.state` — изменение записи оптимизации (`{record}`).
    pub const OPTIMIZE_STATE: &str = "optimize.state";
    /// `dns.state` — изменение статуса DNS-щита (`{status}`).
    pub const DNS_STATE: &str = "dns.state";
    /// `passport.progress` — прогресс задачи паспорта.
    pub const PASSPORT_PROGRESS: &str = "passport.progress";
    /// `passport.result` — готовый паспорт (`{report}`).
    pub const PASSPORT_RESULT: &str = "passport.result";
    /// `passport.error` — ошибка задачи паспорта (`{job_id, message}`).
    pub const PASSPORT_ERROR: &str = "passport.error";
    /// `ipv6.state` — изменение статуса IPv6/политики (`{status}`).
    pub const IPV6_STATE: &str = "ipv6.state";
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::error::{IpcValidationError, SubscriptionError};
    use crate::probe::ProbeClass;
    use crate::subscription::{ServerView, SourceKind, SubscriptionUserInfo};
    use crate::telegram::{SecretHex32, TelegramOptions};
    use serde_json::json;

    fn sample_view() -> SubscriptionView {
        SubscriptionView {
            id: "sub-1".to_owned(),
            display_name: "Provider".to_owned(),
            masked_source: "https://sub.example.com/••••".to_owned(),
            source_kind: SourceKind::SubscriptionUrl,
            imported_via_crypt1: false,
            hide_url: false,
            servers: vec![ServerView {
                name: "node".to_owned(),
                protocol: "vless".to_owned(),
                transport: "ws".to_owned(),
                security: "tls".to_owned(),
                tag: "srv-001".to_owned(),
            }],
            servers_count: 1,
            skipped: vec![],
            update_interval_hours: Some(24),
            userinfo: Some(SubscriptionUserInfo {
                upload: 1,
                download: 2,
                total: 3,
                expire: None,
            }),
            updated_at: Some("2026-12-27T10:00:00Z".to_owned()),
        }
    }

    #[test]
    fn envelope_serde_and_validation() {
        let envelope = Envelope::command("req-1", methods::GET_STATE, json!({}));
        assert_eq!(
            serde_json::to_value(&envelope).unwrap(),
            json!({"v": 1, "id": "req-1", "kind": "cmd", "method": "get_state", "params": {}})
        );
        assert!(envelope.validate().is_ok());
        assert!(validate_envelope(&envelope).is_ok());

        let parsed: Envelope =
            serde_json::from_value(serde_json::to_value(&envelope).unwrap()).unwrap();
        assert_eq!(parsed, envelope);

        let mut bad_version = envelope.clone();
        bad_version.v = 2;
        assert_eq!(
            validate_envelope(&bad_version),
            Err(IpcValidationError::UnsupportedVersion { version: 2 })
        );

        let mut empty_id = envelope.clone();
        empty_id.id = "   ".to_owned();
        assert_eq!(
            validate_envelope(&empty_id),
            Err(IpcValidationError::EmptyId)
        );

        let mut too_large = envelope;
        too_large.params = json!({"blob": "x".repeat(IPC_MAX_MESSAGE_BYTES)});
        assert!(matches!(
            validate_envelope(&too_large),
            Err(IpcValidationError::TooLarge { .. })
        ));

        // kind-сериализация
        assert_eq!(
            serde_json::to_value(EnvelopeKind::Cmd).unwrap(),
            json!("cmd")
        );
        assert_eq!(
            serde_json::to_value(EnvelopeKind::Resp).unwrap(),
            json!("resp")
        );
        assert_eq!(
            serde_json::to_value(EnvelopeKind::Evt).unwrap(),
            json!("evt")
        );

        // отсутствие v/id ловится валидатором
        let parsed: Envelope =
            serde_json::from_value(json!({"kind": "cmd", "method": "hello", "params": {}}))
                .unwrap();
        assert!(matches!(
            parsed.validate(),
            Err(IpcValidationError::UnsupportedVersion { version: 0 })
        ));
    }

    #[test]
    fn envelope_response_constructors() {
        let ok = Envelope::response_ok("1", "hello", &HelloResult::new("0.1.0", true)).unwrap();
        assert_eq!(
            ok.params,
            json!({"ok": true, "result": {"daemon_version": "0.1.0", "protocol": 1, "service": true}})
        );
        assert_eq!(ok.kind, EnvelopeKind::Resp);

        let err = Envelope::response_error(
            "2",
            "probe_service",
            ResponseError::new(ErrorBody::from_subscription(
                &SubscriptionError::HttpStatus { status: 404 },
            )),
        )
        .unwrap();
        let value = serde_json::to_value(&err).unwrap();
        assert_eq!(
            value["params"],
            json!({
                "ok": false,
                "error": {
                    "code": "subscription_error",
                    "message": "Сервер подписки вернул HTTP 404",
                    "detail_code": "http_status"
                }
            })
        );
    }

    #[test]
    fn error_codes_serde_names() {
        let cases = [
            (ErrorCode::BadRequest, "bad_request"),
            (ErrorCode::UnknownMethod, "unknown_method"),
            (ErrorCode::NotFound, "not_found"),
            (ErrorCode::NotAvailable, "not_available"),
            (ErrorCode::Conflict, "conflict"),
            (ErrorCode::Forbidden, "forbidden"),
            (ErrorCode::EngineError, "engine_error"),
            (ErrorCode::SubscriptionError, "subscription_error"),
            (ErrorCode::Internal, "internal"),
        ];
        for (code, name) in cases {
            assert_eq!(serde_json::to_value(code).unwrap(), json!(name));
            assert_eq!(code.as_str(), name);
            let back: ErrorCode = serde_json::from_value(json!(name)).unwrap();
            assert_eq!(back, code);
        }

        let body = ErrorBody::new(ErrorCode::NotFound, "not found");
        assert_eq!(
            serde_json::to_value(&body).unwrap(),
            json!({"code": "not_found", "message": "not found"})
        );
        let err = ResponseError::new(body);
        assert_eq!(
            serde_json::to_value(&err).unwrap(),
            json!({"ok": false, "error": {"code": "not_found", "message": "not found"}})
        );
        let ok = ResponseOk::new(42);
        assert_eq!(
            serde_json::to_value(ok).unwrap(),
            json!({"ok": true, "result": 42})
        );
    }

    #[test]
    fn params_and_results_roundtrip() {
        let hello = HelloParams {
            client: ClientKind::Ui,
            version: "0.1.0".to_owned(),
        };
        assert_eq!(
            serde_json::to_value(&hello).unwrap(),
            json!({"client": "ui", "version": "0.1.0"})
        );

        let subscribe = SubscribeParams {
            topics: vec![
                SubscribeTopic::State,
                SubscribeTopic::ServiceStatus,
                SubscribeTopic::ProbeResult,
                SubscribeTopic::Log,
                SubscribeTopic::Toast,
            ],
        };
        assert_eq!(
            serde_json::to_value(&subscribe).unwrap(),
            json!({"topics": ["state", "service_status", "probe_result", "log", "toast"]})
        );

        assert_eq!(serde_json::to_value(EmptyParams {}).unwrap(), json!({}));
        assert_eq!(
            serde_json::to_value(OkResult::ok()).unwrap(),
            json!({"ok": true})
        );

        let set_mode = SetModeParams { mode: Mode::Dpi };
        assert_eq!(
            serde_json::to_value(&set_mode).unwrap(),
            json!({"mode": "dpi"})
        );

        let set_service = SetServiceParams {
            id: "youtube".to_owned(),
            enabled: Some(true),
            route: Some(ServiceRoute::Auto),
        };
        assert_eq!(
            serde_json::to_value(&set_service).unwrap(),
            json!({"id": "youtube", "enabled": true, "route": "auto"})
        );
        let set_service_min = SetServiceParams {
            id: "youtube".to_owned(),
            enabled: None,
            route: None,
        };
        assert_eq!(
            serde_json::to_value(&set_service_min).unwrap(),
            json!({"id": "youtube"})
        );

        let pick = PickStrategyParams {
            services: Some(vec!["youtube".to_owned()]),
        };
        assert_eq!(
            serde_json::to_value(&pick).unwrap(),
            json!({"services": ["youtube"]})
        );
        assert_eq!(
            serde_json::to_value(PickStrategyParams::default()).unwrap(),
            json!({})
        );
        let pick_result = PickStrategyResult {
            job_id: "job-1".to_owned(),
        };
        assert_eq!(
            serde_json::to_value(&pick_result).unwrap(),
            json!({"job_id": "job-1"})
        );

        let probe = ProbeServiceParams {
            id: "youtube".to_owned(),
        };
        assert_eq!(
            serde_json::to_value(&probe).unwrap(),
            json!({"id": "youtube"})
        );
        let probe_result = ProbeServiceResult {
            result: ProbeResult::Fail {
                class: ProbeClass::Timeout,
                latency_ms: 4000,
            },
        };
        assert_eq!(
            serde_json::to_value(&probe_result).unwrap(),
            json!({"result": {"status": "fail", "class": "timeout", "latency_ms": 4000}})
        );

        let pause = PauseParams { minutes: 30 };
        assert_eq!(
            serde_json::to_value(&pause).unwrap(),
            json!({"minutes": 30})
        );
        let state_result = StateResult {
            state: CoreState::Paused {
                until: "2026-12-27T12:00:00Z".to_owned(),
                reason: "user".to_owned(),
            },
        };
        assert_eq!(
            serde_json::to_value(&state_result).unwrap(),
            json!({"state": {"state": "paused", "until": "2026-12-27T12:00:00Z", "reason": "user"}})
        );

        let diagnostics = DiagnosticsResult {
            last_probes: vec![ProbeRecord {
                service_id: "youtube".to_owned(),
                probe: "web".to_owned(),
                result: ProbeResult::Ok {
                    latency_ms: 100,
                    mbps: None,
                    timings: None,
                },
                at: Some("2026-12-27T10:00:00Z".to_owned()),
            }],
            engine_status: EngineStatus {
                dpi: Some(EngineProcessStatus {
                    running: true,
                    pid: Some(1234),
                    version: Some("2.0.0".to_owned()),
                    detail: None,
                }),
                proxy: None,
                telegram: None,
            },
            netguard_snapshot_summary: Some("ok".to_owned()),
            preflight_warnings: vec!["сторонний адаптер".to_owned()],
            incidents_recent: Vec::new(),
        };
        let value = serde_json::to_value(&diagnostics).unwrap();
        assert_eq!(
            value,
            json!({
                "last_probes": [{
                    "service_id": "youtube",
                    "probe": "web",
                    "result": {"status": "ok", "latency_ms": 100},
                    "at": "2026-12-27T10:00:00Z"
                }],
                "engine_status": {
                    "dpi": {"running": true, "pid": 1234, "version": "2.0.0"}
                },
                "netguard_snapshot_summary": "ok",
                "preflight_warnings": ["сторонний адаптер"]
            })
        );
        let back: DiagnosticsResult = serde_json::from_value(value).unwrap();
        assert_eq!(back, diagnostics);

        let report = ExportReportResult {
            path: r"C:\PD\Perehod\reports\report.zip".to_owned(),
        };
        assert_eq!(
            serde_json::to_value(&report).unwrap(),
            json!({"path": r"C:\PD\Perehod\reports\report.zip"})
        );

        let tg = TelegramGetLinkResult {
            link: "tg://proxy?server=127.0.0.1&port=1443&secret=dd00112233445566778899aabbccddeeff"
                .to_owned(),
            port: 1443,
            state: TelegramBridgeState::Running { pid: 1, port: 1443 },
        };
        let debug = format!("{tg:?}");
        assert!(!debug.contains("00112233445566778899aabbccddeeff"));
        let value = serde_json::to_value(&tg).unwrap();
        assert_eq!(value["port"], json!(1443));
        assert!(value["link"].as_str().unwrap().starts_with("tg://proxy?"));

        let import = ProxyImportSubscriptionParams {
            secret: SubscriptionInput::SubscriptionUrl(
                "https://sub.example.com/secret-token".to_owned(),
            ),
        };
        let value = serde_json::to_value(&import).unwrap();
        assert_eq!(
            value,
            json!({"secret": {"kind": "subscription_url", "value": "https://sub.example.com/secret-token"}})
        );
        assert!(!format!("{import:?}").contains("secret-token"));

        assert_eq!(
            serde_json::to_value(ProxyRefreshSubscriptionParams::default()).unwrap(),
            json!({})
        );
        assert_eq!(
            serde_json::to_value(ProxyRemoveSubscriptionParams {
                id: Some("sub-1".to_owned())
            })
            .unwrap(),
            json!({"id": "sub-1"})
        );
        let sub_result = ProxySubscriptionResult {
            view: sample_view(),
        };
        let value = serde_json::to_value(&sub_result).unwrap();
        assert_eq!(value["view"]["servers_count"], json!(1));
        assert!(!value.to_string().contains("password"));
        assert!(!value.to_string().contains("uuid"));

        assert_eq!(
            serde_json::to_value(UpdatesCheckResult {
                available: true,
                version: Some("2.1.0".to_owned())
            })
            .unwrap(),
            json!({"available": true, "version": "2.1.0"})
        );
        assert_eq!(
            serde_json::to_value(UpdatesCheckResult {
                available: false,
                version: None
            })
            .unwrap(),
            json!({"available": false})
        );

        let stop = StopDaemonParams { confirm: true };
        assert_eq!(
            serde_json::to_value(&stop).unwrap(),
            json!({"confirm": true})
        );
    }

    #[test]
    fn get_state_result_roundtrip_without_secrets() {
        let result = GetStateResult {
            core_state: CoreState::Active,
            mode: Mode::Auto,
            services: vec![
                ServiceStateView {
                    id: "youtube".to_owned(),
                    enabled: true,
                    route: ServiceRoute::Auto,
                    runtime: ServiceRuntime::Dpi {
                        strategy_id: "general".to_owned(),
                    },
                },
                ServiceStateView {
                    id: "discord".to_owned(),
                    enabled: true,
                    route: ServiceRoute::Auto,
                    runtime: ServiceRuntime::Failed {
                        reason: "engine exited".to_owned(),
                    },
                },
                ServiceStateView {
                    id: "opencode".to_owned(),
                    enabled: true,
                    route: ServiceRoute::Direct,
                    runtime: ServiceRuntime::Direct,
                },
            ],
            health: HealthSummary {
                healthy: true,
                last_check_at: Some("2026-12-27T10:00:00Z".to_owned()),
                last_failure: None,
                ..HealthSummary::default()
            },
            telegram: TelegramStatusView {
                state: TelegramBridgeState::Running { pid: 7, port: 1443 },
                port: 1443,
                secret_configured: true,
                client_stats: Some(TelegramClientStats {
                    total: 260,
                    active: 2,
                    ws: 0,
                    h2: 5,
                    h2_req: 12,
                    cf: 257,
                    tcp_fb: 0,
                    bad: 0,
                    err: 3,
                    up_bytes: 1_572_864,
                    down_bytes: 10_445,
                }),
                client_seen: true,
            },
            subscription: SubscriptionStatusView {
                configured: true,
                display_name: Some("Provider".to_owned()),
                masked_source: Some("https://sub.example.com/••••".to_owned()),
                updated_at: Some("2026-12-27T10:00:00Z".to_owned()),
                servers_count: 3,
            },
            quic_policy: QuicPolicy::BlockUdp443,
            pick: None,
            metrics_job: None,
            optimization: None,
            scenario: "auto".to_owned(),
            previous_scenario: None,
            strategy_composition: None,
            dns_guard: None,
            passport_job: None,
            ipv6: None,
        };

        let value = serde_json::to_value(&result).unwrap();
        assert_eq!(value["scenario"], json!("auto"));
        assert!(value.get("previous_scenario").is_none());
        assert!(value.get("strategy_composition").is_none());
        assert!(value.get("pick").is_none(), "pick=None не сериализуется");
        assert!(
            value.get("metrics_job").is_none(),
            "metrics_job=None не сериализуется"
        );
        assert_eq!(value["quic_policy"], json!("block_udp443"));
        assert_eq!(value["telegram"]["client_seen"], json!(true));
        assert_eq!(value["telegram"]["client_stats"]["total"], json!(260));
        assert_eq!(value["telegram"]["client_stats"]["cf"], json!(257));
        assert_eq!(
            value["telegram"]["client_stats"]["up_bytes"],
            json!(1_572_864)
        );
        assert_eq!(
            value["telegram"]["client_stats"]["down_bytes"],
            json!(10_445)
        );
        assert_eq!(
            value["services"][0],
            json!({
                "id": "youtube",
                "enabled": true,
                "route": "auto",
                "runtime": "dpi",
                "strategy_id": "general"
            })
        );
        assert_eq!(
            value["services"][1],
            json!({
                "id": "discord",
                "enabled": true,
                "route": "auto",
                "runtime": "failed",
                "reason": "engine exited"
            })
        );
        assert_eq!(value["services"][2]["runtime"], json!("direct"));
        let text = value.to_string();
        assert!(!text.contains("tg://"));
        assert!(!text.contains("link"));
        assert_eq!(value["telegram"]["secret_configured"], json!(true));

        let back: GetStateResult = serde_json::from_value(value).unwrap();
        assert_eq!(back, result);

        // Старый JSON без scenario/previous_scenario читается как auto/None.
        let mut old = serde_json::to_value(&result).unwrap();
        old.as_object_mut().unwrap().remove("scenario");
        old.as_object_mut().unwrap().remove("previous_scenario");
        let old_back: GetStateResult = serde_json::from_value(old).unwrap();
        assert_eq!(old_back.scenario, "auto");
        assert_eq!(old_back.previous_scenario, None);

        let mut with_previous = result;
        with_previous.scenario = "direct".to_owned();
        with_previous.previous_scenario = Some("streaming".to_owned());
        let value = serde_json::to_value(&with_previous).unwrap();
        assert_eq!(value["scenario"], json!("direct"));
        assert_eq!(value["previous_scenario"], json!("streaming"));
        let back: GetStateResult = serde_json::from_value(value).unwrap();
        assert_eq!(back, with_previous);
    }

    #[test]
    fn events_serde_shape() {
        let state = StateEvent {
            core_state: CoreState::Active,
            mode: Mode::Auto,
        };
        assert_eq!(
            serde_json::to_value(&state).unwrap(),
            json!({"core_state": {"state": "active"}, "mode": "auto"})
        );

        let service_status = ServiceStatusEvent {
            id: "youtube".to_owned(),
            runtime: ServiceRuntime::Dpi {
                strategy_id: "general".to_owned(),
            },
        };
        assert_eq!(
            serde_json::to_value(&service_status).unwrap(),
            json!({"id": "youtube", "runtime": "dpi", "strategy_id": "general"})
        );
        let back: ServiceStatusEvent = serde_json::from_value(json!({
            "id": "youtube", "runtime": "dpi", "strategy_id": "general"
        }))
        .unwrap();
        assert_eq!(back, service_status);

        let failed = ServiceStatusEvent {
            id: "discord".to_owned(),
            runtime: ServiceRuntime::Failed {
                reason: "timeout".to_owned(),
            },
        };
        assert_eq!(
            serde_json::to_value(&failed).unwrap(),
            json!({"id": "discord", "runtime": "failed", "reason": "timeout"})
        );

        let probe = ProbeResultEvent {
            service_id: "youtube".to_owned(),
            probe: "web".to_owned(),
            result: ProbeResult::Ok {
                latency_ms: 50,
                mbps: Some(3.5),
                timings: None,
            },
        };
        assert_eq!(
            serde_json::to_value(&probe).unwrap(),
            json!({
                "service_id": "youtube",
                "probe": "web",
                "result": {"status": "ok", "latency_ms": 50, "mbps": 3.5}
            })
        );

        let log = LogEvent {
            level: LogLevel::Warn,
            target: "core".to_owned(),
            message: "redacted".to_owned(),
        };
        assert_eq!(
            serde_json::to_value(&log).unwrap(),
            json!({"level": "warn", "target": "core", "message": "redacted"})
        );
        let toast = ToastEvent {
            level: ToastLevel::Error,
            text: "Ошибка".to_owned(),
        };
        assert_eq!(
            serde_json::to_value(&toast).unwrap(),
            json!({"level": "error", "text": "Ошибка"})
        );
    }

    #[test]
    fn telegram_views_and_link() {
        let options = TelegramOptions::default();
        assert_eq!(options.language, "ru");
        assert!(!options.check_updates);
        let secret = SecretHex32::from_hex("00112233445566778899aabbccddeeff").unwrap();
        let result = TelegramGetLinkResult {
            link: crate::telegram::tg_proxy_link("127.0.0.1", 1443, &secret),
            port: 1443,
            state: TelegramBridgeState::Stopped,
        };
        let value = serde_json::to_value(&result).unwrap();
        assert_eq!(value["state"], json!({"status": "stopped"}));
        let back: TelegramGetLinkResult = serde_json::from_value(value).unwrap();
        assert_eq!(back, result);

        let status_result = TelegramStateResult {
            state: TelegramBridgeState::Starting,
        };
        assert_eq!(
            serde_json::to_value(&status_result).unwrap(),
            json!({"state": {"status": "starting"}})
        );
        let status = TelegramStatusView {
            state: TelegramBridgeState::Stopped,
            port: 1443,
            secret_configured: false,
            client_stats: None,
            client_seen: false,
        };
        assert_eq!(
            serde_json::to_value(&status).unwrap(),
            json!({
                "state": {"status": "stopped"},
                "port": 1443,
                "secret_configured": false,
                "client_seen": false
            })
        );
        let sub_status = SubscriptionStatusView::default();
        assert_eq!(
            serde_json::to_value(&sub_status).unwrap(),
            json!({
                "configured": false,
                "display_name": null,
                "masked_source": null,
                "updated_at": null,
                "servers_count": 0
            })
        );
    }

    #[test]
    fn method_and_event_constants() {
        assert_eq!(methods::HELLO, "hello");
        assert_eq!(methods::GET_STATE, "get_state");
        assert_eq!(methods::PICK_STRATEGY, "pick_strategy");
        assert_eq!(methods::CANCEL_PICK, "cancel_pick");
        assert_eq!(methods::TELEGRAM_GET_LINK, "telegram.get_link");
        assert_eq!(
            methods::PROXY_IMPORT_SUBSCRIPTION,
            "proxy.import_subscription"
        );
        assert_eq!(methods::UPDATES_APPLY, "updates.apply");
        assert_eq!(methods::STOP_DAEMON, "stop_daemon");
        assert_eq!(methods::MOBILE_EXPORT_PROFILE, "mobile.export_profile");
        assert_eq!(methods::SCENARIOS_LIST, "scenarios.list");
        assert_eq!(methods::SCENARIOS_PREVIEW, "scenarios.preview");
        assert_eq!(methods::SCENARIOS_APPLY, "scenarios.apply");
        assert_eq!(events::PROBE_RESULT, "probe_result");
    }

    #[test]
    fn mobile_export_result_serde_and_debug_hide_secrets() {
        let result = MobileExportResult {
            config_json: r#"{"outbounds":[{"uuid":"11111111-2222-3333-4444-555555555555"}]}"#
                .to_owned(),
            filename: "perehod-mobile.json".to_owned(),
            servers_count: 1,
            proxy_domains_count: 3,
        };
        let value = serde_json::to_value(&result).unwrap();
        assert_eq!(value["filename"], "perehod-mobile.json");
        assert_eq!(value["servers_count"], 1);
        assert_eq!(value["proxy_domains_count"], 3);
        assert!(value["config_json"].is_string());
        let back: MobileExportResult = serde_json::from_value(value).unwrap();
        assert_eq!(back, result);
        let debug = format!("{result:?}");
        assert!(!debug.contains("11111111-2222"), "{debug}");
        assert!(debug.contains("скрыто"), "{debug}");
        assert!(debug.contains("servers_count: 1"), "{debug}");
        let _: MobileExportParams = MobileExportParams {};
    }

    #[test]
    fn pick_progress_and_cancel_pick_serde() {
        let states = [
            (PickProgressState::Running, "running"),
            (PickProgressState::Done, "done"),
            (PickProgressState::Cancelled, "cancelled"),
            (PickProgressState::Failed, "failed"),
        ];
        for (state, name) in states {
            assert_eq!(serde_json::to_value(state).unwrap(), json!(name));
            let back: PickProgressState = serde_json::from_value(json!(name)).unwrap();
            assert_eq!(back, state);
        }
        assert_eq!(PickProgressState::default(), PickProgressState::Running);

        let progress = PickProgress {
            job_id: "job-1".to_owned(),
            state: PickProgressState::Running,
            candidate_id: Some("general".to_owned()),
            candidate_index: 2,
            candidate_total: 8,
            run: 1,
            runs_total: 2,
            service_id: Some("youtube".to_owned()),
            probe_name: Some("web".to_owned()),
            started_at: "2026-12-28T10:00:00Z".to_owned(),
            finished_at: None,
            message: None,
            score: Some(0.85),
            score_v2: Some(0.91),
        };
        let value = serde_json::to_value(&progress).unwrap();
        assert_eq!(value["job_id"], json!("job-1"));
        assert_eq!(value["state"], json!("running"));
        assert_eq!(value["candidate_id"], json!("general"));
        assert_eq!(value["candidate_index"], json!(2));
        assert_eq!(value["candidate_total"], json!(8));
        assert_eq!(value["run"], json!(1));
        assert_eq!(value["runs_total"], json!(2));
        assert_eq!(value["service_id"], json!("youtube"));
        assert_eq!(value["probe_name"], json!("web"));
        assert_eq!(value["started_at"], json!("2026-12-28T10:00:00Z"));
        assert!(value.get("finished_at").is_none());
        assert!(value.get("message").is_none());
        assert_eq!(value["score"], json!(0.85));
        assert_eq!(value["score_v2"], json!(0.91));
        let back: PickProgress = serde_json::from_value(value).unwrap();
        assert_eq!(back, progress);

        let done = PickProgress {
            state: PickProgressState::Done,
            probe_name: None,
            service_id: None,
            finished_at: Some("2026-12-28T10:00:12Z".to_owned()),
            message: Some("выбрана стратегия «general»".to_owned()),
            ..progress.clone()
        };
        let back: PickProgress =
            serde_json::from_value(serde_json::to_value(&done).unwrap()).unwrap();
        assert_eq!(back, done);

        // Старый/частичный JSON без новых полей парсится через serde(default).
        let minimal: PickProgress =
            serde_json::from_value(json!({"job_id": "job-2", "state": "cancelled"})).unwrap();
        assert_eq!(minimal.job_id, "job-2");
        assert_eq!(minimal.state, PickProgressState::Cancelled);
        assert_eq!(minimal.candidate_index, 0);
        assert_eq!(minimal.runs_total, 0);
        assert_eq!(minimal.started_at, "");
        assert_eq!(minimal.score, None);
        assert_eq!(minimal.score_v2, None);
        // None-оценки не сериализуются (аддитивные поля).
        let running = serde_json::to_value(PickProgress {
            job_id: "job-3".to_owned(),
            ..PickProgress::default()
        })
        .unwrap();
        assert!(running.get("score").is_none());
        assert!(running.get("score_v2").is_none());

        // GetStateResult без pick (старый JSON) → pick: None; с pick — roundtrip.
        let mut state_value = json!({
            "core_state": {"state": "active"},
            "mode": "auto",
            "services": [],
            "health": {"healthy": true, "last_check_at": null, "last_failure": null},
            "telegram": {
                "state": {"status": "stopped"},
                "port": 1443,
                "secret_configured": false
            },
            "subscription": {
                "configured": false,
                "display_name": null,
                "masked_source": null,
                "updated_at": null,
                "servers_count": 0
            }
        });
        let without_pick: GetStateResult = serde_json::from_value(state_value.clone()).unwrap();
        assert!(without_pick.pick.is_none());
        // Старый JSON без новых полей: quic_policy=Fake, client_stats=None, client_seen=false.
        assert_eq!(without_pick.quic_policy, QuicPolicy::Fake);
        assert!(without_pick.telegram.client_stats.is_none());
        assert!(!without_pick.telegram.client_seen);
        state_value["pick"] = serde_json::to_value(&done).unwrap();
        let with_pick: GetStateResult = serde_json::from_value(state_value).unwrap();
        assert_eq!(with_pick.pick, Some(done));

        assert_eq!(
            serde_json::to_value(PickCancelParams::default()).unwrap(),
            json!({})
        );
        assert_eq!(
            serde_json::to_value(PickCancelResult { cancelled: true }).unwrap(),
            json!({"cancelled": true})
        );
        assert_eq!(
            serde_json::to_value(PickCancelResult { cancelled: false }).unwrap(),
            json!({"cancelled": false})
        );
    }

    #[test]
    fn quic_policy_and_telegram_client_stats_serde() {
        let params = SetQuicPolicyParams {
            policy: QuicPolicy::BlockUdp443,
        };
        assert_eq!(
            serde_json::to_value(&params).unwrap(),
            json!({"policy": "block_udp443"})
        );
        let parsed: SetQuicPolicyParams =
            serde_json::from_value(json!({"policy": "block_udp443"})).unwrap();
        assert_eq!(parsed, params);
        let fake: SetQuicPolicyParams = serde_json::from_value(json!({"policy": "fake"})).unwrap();
        assert_eq!(fake.policy, QuicPolicy::Fake);
        assert!(serde_json::from_value::<SetQuicPolicyParams>(json!({"policy": "warp"})).is_err());

        let result = SetQuicPolicyResult {
            policy: QuicPolicy::BlockUdp443,
        };
        assert_eq!(
            serde_json::to_value(&result).unwrap(),
            json!({"policy": "block_udp443"})
        );
        let back: SetQuicPolicyResult =
            serde_json::from_value(json!({"policy": "block_udp443"})).unwrap();
        assert_eq!(back, result);
        assert_eq!(methods::SET_QUIC_POLICY, "set_quic_policy");

        let stats = TelegramClientStats {
            total: 4,
            active: 0,
            ws: 0,
            h2: 1,
            h2_req: 0,
            cf: 3,
            tcp_fb: 0,
            bad: 0,
            err: 576,
            up_bytes: 100,
            down_bytes: 200,
        };
        let value = serde_json::to_value(&stats).unwrap();
        assert_eq!(value["total"], json!(4));
        assert_eq!(value["h2_req"], json!(0));
        assert_eq!(value["err"], json!(576));
        assert_eq!(value["up_bytes"], json!(100));
        assert_eq!(value["down_bytes"], json!(200));
        let back: TelegramClientStats = serde_json::from_value(value).unwrap();
        assert_eq!(back, stats);
        // Частичный/пустой JSON → отсутствующие поля 0.
        let empty: TelegramClientStats = serde_json::from_value(json!({})).unwrap();
        assert_eq!(empty, TelegramClientStats::default());
        let partial: TelegramClientStats =
            serde_json::from_value(json!({"total": 5, "cf": 2})).unwrap();
        assert_eq!(partial.total, 5);
        assert_eq!(partial.cf, 2);
        assert_eq!(partial.active, 0);
    }

    #[test]
    fn custom_sites_types_serde_and_defaults() {
        assert_eq!(CustomSiteKind::default(), CustomSiteKind::Site);
        assert_eq!(
            serde_json::to_value(CustomSiteKind::Site).unwrap(),
            json!("site")
        );
        assert_eq!(
            serde_json::to_value(CustomSiteKind::App).unwrap(),
            json!("app")
        );
        for (kind, name) in [(CustomSiteKind::Site, "site"), (CustomSiteKind::App, "app")] {
            let back: CustomSiteKind = serde_json::from_value(json!(name)).unwrap();
            assert_eq!(back, kind);
        }

        let view = CustomSiteView {
            id: "custom-1".to_owned(),
            name: "YouTube".to_owned(),
            kind: CustomSiteKind::App,
            domains: vec!["youtube.com".to_owned(), "googlevideo.com".to_owned()],
            enabled: true,
        };
        let value = serde_json::to_value(&view).unwrap();
        assert_eq!(
            value,
            json!({
                "id": "custom-1",
                "name": "YouTube",
                "kind": "app",
                "domains": ["youtube.com", "googlevideo.com"],
                "enabled": true
            })
        );
        let back: CustomSiteView = serde_json::from_value(value).unwrap();
        assert_eq!(back, view);

        assert_eq!(
            serde_json::to_value(CustomSitesParams::default()).unwrap(),
            json!({})
        );
        let minimal = CustomSiteAddParams {
            name: "Example".to_owned(),
            kind: CustomSiteKind::default(),
            domains: "example.com".to_owned(),
            enabled: None,
        };
        assert_eq!(
            serde_json::to_value(&minimal).unwrap(),
            json!({"name": "Example", "kind": "site", "domains": "example.com"})
        );
        let parsed: CustomSiteAddParams =
            serde_json::from_value(json!({"name": "Example", "domains": "example.com"})).unwrap();
        assert_eq!(parsed, minimal);
        let with_enabled = CustomSiteAddParams {
            enabled: Some(false),
            ..minimal.clone()
        };
        assert_eq!(
            serde_json::to_value(&with_enabled).unwrap(),
            json!({
                "name": "Example",
                "kind": "site",
                "domains": "example.com",
                "enabled": false
            })
        );
        let parsed: CustomSiteAddParams = serde_json::from_value(json!({
            "name": "Example",
            "kind": "app",
            "domains": "example.com, example.org",
            "enabled": true
        }))
        .unwrap();
        assert_eq!(parsed.kind, CustomSiteKind::App);
        assert_eq!(parsed.enabled, Some(true));

        let params = CustomSiteParams {
            id: "custom-1".to_owned(),
        };
        assert_eq!(
            serde_json::to_value(&params).unwrap(),
            json!({"id": "custom-1"})
        );
        let back: CustomSiteParams = serde_json::from_value(json!({"id": "custom-1"})).unwrap();
        assert_eq!(back, params);

        let set_enabled = CustomSiteSetEnabledParams {
            id: "custom-1".to_owned(),
            enabled: false,
        };
        assert_eq!(
            serde_json::to_value(&set_enabled).unwrap(),
            json!({"id": "custom-1", "enabled": false})
        );
        let back: CustomSiteSetEnabledParams =
            serde_json::from_value(json!({"id": "custom-1", "enabled": false})).unwrap();
        assert_eq!(back, set_enabled);

        let list = CustomSitesListResult {
            sites: vec![view.clone()],
        };
        let back: CustomSitesListResult =
            serde_json::from_value(serde_json::to_value(&list).unwrap()).unwrap();
        assert_eq!(back, list);

        let result = CustomSiteResult {
            site: view,
            sites: vec![],
        };
        let value = serde_json::to_value(&result).unwrap();
        assert_eq!(value["site"]["id"], json!("custom-1"));
        assert_eq!(value["sites"], json!([]));
        let back: CustomSiteResult = serde_json::from_value(value).unwrap();
        assert_eq!(back, result);

        assert_eq!(methods::CUSTOM_SITES_LIST, "custom_sites.list");
        assert_eq!(methods::CUSTOM_SITES_ADD, "custom_sites.add");
        assert_eq!(methods::CUSTOM_SITES_REMOVE, "custom_sites.remove");
        assert_eq!(
            methods::CUSTOM_SITES_SET_ENABLED,
            "custom_sites.set_enabled"
        );
        assert_eq!(methods::CUSTOM_SITES_PROBE, "custom_sites.probe");
        assert_eq!(methods::CUSTOM_SITES_UPDATE, "custom_sites.update");
        assert_eq!(methods::CUSTOM_SITES_EXPORT, "custom_sites.export");
        assert_eq!(methods::CUSTOM_SITES_IMPORT, "custom_sites.import");
        assert_eq!(methods::CUSTOM_SITES_PRESETS, "custom_sites.presets");

        // custom_sites.update: все поля кроме id опциональны; алиас label → name.
        let update: CustomSiteUpdateParams =
            serde_json::from_value(json!({"id": "custom-1"})).expect("минимальный update");
        assert_eq!(
            update,
            CustomSiteUpdateParams {
                id: "custom-1".to_owned(),
                ..Default::default()
            }
        );
        let update: CustomSiteUpdateParams =
            serde_json::from_value(json!({"id": "custom-1", "label": "New", "enabled": false}))
                .expect("update с алиасом label");
        assert_eq!(update.name.as_deref(), Some("New"));
        assert_eq!(update.enabled, Some(false));
        let update = CustomSiteUpdateParams {
            id: "custom-1".to_owned(),
            name: Some("New".to_owned()),
            kind: Some(CustomSiteKind::App),
            domains: Some("example.com".to_owned()),
            enabled: Some(true),
        };
        let value = serde_json::to_value(&update).unwrap();
        assert_eq!(
            value,
            json!({
                "id": "custom-1",
                "name": "New",
                "kind": "app",
                "domains": "example.com",
                "enabled": true
            })
        );
        let back: CustomSiteUpdateParams = serde_json::from_value(value).unwrap();
        assert_eq!(back, update);

        // export/import/presets: сериализация и дефолты аддитивных полей.
        let export = CustomSiteExportResult {
            json: "{\"schema_version\":1,\"sites\":[]}".to_owned(),
            text: String::new(),
            count: 0,
        };
        let back: CustomSiteExportResult =
            serde_json::from_value(serde_json::to_value(&export).unwrap()).unwrap();
        assert_eq!(back, export);
        let import_params = CustomSiteImportParams {
            data: "example.com".to_owned(),
        };
        assert_eq!(
            serde_json::to_value(&import_params).unwrap(),
            json!({"data": "example.com"})
        );
        let import_result = CustomSiteImportResult {
            added: 1,
            skipped: 1,
            reasons: vec![CustomSiteImportSkip {
                entry: "bad".to_owned(),
                reason: "причина".to_owned(),
            }],
            sites: vec![],
        };
        let value = serde_json::to_value(&import_result).unwrap();
        assert_eq!(value["added"], json!(1));
        assert_eq!(value["skipped"], json!(1));
        assert_eq!(value["reasons"][0]["entry"], json!("bad"));
        let back: CustomSiteImportResult = serde_json::from_value(value).unwrap();
        assert_eq!(back, import_result);
        let minimal_import: CustomSiteImportResult =
            serde_json::from_value(json!({"added": 0, "skipped": 0, "sites": []})).unwrap();
        assert!(minimal_import.reasons.is_empty());
        let preset = CustomSitePreset {
            id: "p".to_owned(),
            name: "Пресет".to_owned(),
            description: "Описание".to_owned(),
            kind: CustomSiteKind::Site,
            domains: vec!["example.com".to_owned()],
            warning: None,
        };
        let value = serde_json::to_value(&preset).unwrap();
        assert!(value.get("warning").is_none());
        let back: CustomSitePreset = serde_json::from_value(value).unwrap();
        assert_eq!(back, preset);
        let presets = CustomSitePresetsResult {
            presets: vec![preset],
        };
        let back: CustomSitePresetsResult =
            serde_json::from_value(serde_json::to_value(&presets).unwrap()).unwrap();
        assert_eq!(back, presets);
    }

    #[test]
    fn metrics_params_and_results_serde() {
        assert_eq!(methods::METRICS_GET_STATE, "metrics.get_state");
        assert_eq!(methods::METRICS_HISTORY, "metrics.history");
        assert_eq!(methods::METRICS_COMPARE, "metrics.compare");
        assert_eq!(
            serde_json::to_value(MetricsGetStateParams {}).unwrap(),
            json!({})
        );
        assert_eq!(
            serde_json::to_value(MetricsGetStateResult::default()).unwrap(),
            json!({})
        );

        let history = MetricsHistoryParams {
            kind: Some(MeasurementKind::PingOnly),
            limit: Some(10),
        };
        assert_eq!(
            serde_json::to_value(&history).unwrap(),
            json!({"kind": "ping_only", "limit": 10})
        );
        assert_eq!(
            serde_json::to_value(MetricsHistoryParams::default()).unwrap(),
            json!({})
        );
        assert_eq!(
            serde_json::to_value(MetricsHistoryResult::default()).unwrap(),
            json!({"runs": []})
        );
        assert!(serde_json::from_value::<MetricsHistoryParams>(json!({"kind": "bad"})).is_err());

        let compare = MetricsCompareParams {
            a: "run-1".into(),
            b: "latest".into(),
        };
        assert_eq!(
            serde_json::to_value(&compare).unwrap(),
            json!({"a": "run-1", "b": "latest"})
        );
        let result = CompareResult {
            delta: crate::metrics::CompareDelta::default(),
            verdict: crate::metrics::CompareVerdict::Same,
            summary: "Без существенных изменений".into(),
        };
        let value = serde_json::to_value(&result).unwrap();
        assert_eq!(value["verdict"], "same");
        assert_eq!(value["delta"], json!({}));

        assert_eq!(methods::METRICS_RUN, "metrics.run");
        assert_eq!(events::METRICS_PROGRESS, "metrics.progress");
        assert_eq!(events::METRICS_RESULT, "metrics.result");
        assert_eq!(events::METRICS_ERROR, "metrics.error");
        assert_eq!(
            serde_json::to_value(SubscribeTopic::Metrics).unwrap(),
            json!("metrics")
        );
        let subscribe: SubscribeParams =
            serde_json::from_value(json!({"topics": ["metrics"]})).unwrap();
        assert_eq!(subscribe.topics, vec![SubscribeTopic::Metrics]);
    }

    #[test]
    fn passport_types_events_and_methods_serde() {
        assert_eq!(methods::PASSPORT_SCAN, "passport.scan");
        assert_eq!(methods::PASSPORT_GET, "passport.get");
        assert_eq!(methods::PASSPORT_EXPORT, "passport.export");
        assert_eq!(methods::PASSPORT_INVALIDATE, "passport.invalidate");
        assert_eq!(events::PASSPORT_PROGRESS, "passport.progress");
        assert_eq!(events::PASSPORT_RESULT, "passport.result");
        assert_eq!(events::PASSPORT_ERROR, "passport.error");
        assert_eq!(
            serde_json::to_value(SubscribeTopic::Passport).unwrap(),
            json!("passport")
        );
        let subscribe: SubscribeParams =
            serde_json::from_value(json!({"topics": ["passport"]})).unwrap();
        assert_eq!(subscribe.topics, vec![SubscribeTopic::Passport]);

        let params: PassportScanParams = serde_json::from_value(json!({})).unwrap();
        assert!(!params.fast);
        assert!(!params.include_custom);
        let params = PassportScanParams {
            include_custom: true,
            fast: true,
        };
        assert_eq!(
            serde_json::to_value(&params).unwrap(),
            json!({"include_custom": true, "fast": true})
        );
        assert_eq!(
            serde_json::from_value::<PassportScanParams>(
                json!({"include_custom": true, "fast": false})
            )
            .unwrap(),
            PassportScanParams {
                include_custom: true,
                fast: false
            }
        );

        let job = PassportJobView {
            job_id: "passport-1-1".into(),
            state: PassportJobState::Running,
            fast: true,
            include_custom: false,
            stage: Some("classify".into()),
            done: 2,
            total: 7,
            percent: 28,
            started_at: "2026-12-31T10:00:00Z".into(),
            finished_at: None,
            message: None,
        };
        let value = serde_json::to_value(&job).unwrap();
        assert_eq!(value["state"], "running");
        assert_eq!(value["fast"], true);
        assert_eq!(value["done"], 2);
        assert_eq!(value["total"], 7);
        assert!(value.get("finished_at").is_none());
        assert_eq!(
            serde_json::from_value::<PassportJobView>(value).unwrap(),
            job
        );
        let minimal: PassportJobView = serde_json::from_value(json!({})).unwrap();
        assert_eq!(minimal.state, PassportJobState::Running);
        assert_eq!(minimal.percent, 0);

        let progress = PassportProgressEvent {
            job_id: "passport-1-1".into(),
            stage: "classify".into(),
            done: 3,
            total: 7,
            percent: 42,
        };
        assert_eq!(
            serde_json::to_value(&progress).unwrap(),
            json!({
                "job_id": "passport-1-1",
                "stage": "classify",
                "done": 3,
                "total": 7,
                "percent": 42
            })
        );
        let error = PassportErrorEvent {
            job_id: "passport-1-1".into(),
            message: "не удалось сохранить паспорт".into(),
        };
        assert_eq!(
            serde_json::from_value::<PassportErrorEvent>(serde_json::to_value(&error).unwrap())
                .unwrap(),
            error
        );

        let result = crate::passport::PassportReport {
            id: "passport-1".into(),
            generated_at: "2026-12-31T10:00:00Z".into(),
            network_profile_id: "unknown".into(),
            fast: true,
            ..crate::passport::PassportReport::default()
        };
        let event = PassportResultEvent {
            report: result.clone(),
        };
        let value = serde_json::to_value(&event).unwrap();
        assert_eq!(value["report"]["id"], "passport-1");
        assert_eq!(
            serde_json::from_value::<PassportResultEvent>(value)
                .unwrap()
                .report,
            result
        );

        let get: PassportGetResult = serde_json::from_value(json!({})).unwrap();
        assert!(get.report.is_none());
        assert!(get.history.is_empty());
        let mut get_value = serde_json::to_value(&get).unwrap();
        assert!(get_value.get("report").is_none());
        assert!(get_value.get("history").is_none());
        get_value["report"] = serde_json::to_value(&result).unwrap();
        let parsed: PassportGetResult = serde_json::from_value(get_value).unwrap();
        assert_eq!(parsed.report, Some(result));

        let export_params: PassportExportParams = serde_json::from_value(json!({})).unwrap();
        assert_eq!(
            export_params.format,
            crate::passport::PassportExportFormat::Json
        );
        let bad = serde_json::from_value::<PassportExportParams>(json!({"format": "pdf"}));
        assert!(bad.is_err());
        let export = PassportExportResult {
            format: crate::passport::PassportExportFormat::Txt,
            content: "Паспорт".into(),
            filename: "passport-1.txt".into(),
        };
        assert_eq!(
            serde_json::to_value(&export).unwrap(),
            json!({"format": "txt", "content": "Паспорт", "filename": "passport-1.txt"})
        );
        assert_eq!(
            serde_json::to_value(PassportInvalidateResult { removed: true }).unwrap(),
            json!({"removed": true})
        );
    }

    #[test]
    fn metrics_run_types_and_events_serde() {
        let suites = [
            (MetricsSuite::Quick, "quick"),
            (MetricsSuite::Full, "full"),
            (MetricsSuite::Ping, "ping"),
            (MetricsSuite::Speed, "speed"),
            (MetricsSuite::Dns, "dns"),
            (MetricsSuite::Route, "route"),
            (MetricsSuite::Ab, "ab"),
        ];
        for (suite, name) in suites {
            assert_eq!(suite.as_str(), name);
            assert_eq!(suite.to_string(), name);
            assert_eq!(serde_json::to_value(suite).unwrap(), json!(name));
            let back: MetricsSuite = serde_json::from_value(json!(name)).unwrap();
            assert_eq!(back, suite);
            assert_eq!(MetricsSuite::parse(name), Some(suite));
        }
        assert_eq!(MetricsSuite::default(), MetricsSuite::Quick);
        assert_eq!(MetricsSuite::parse("bad"), None);
        let err = serde_json::from_value::<MetricsSuite>(json!("bad")).unwrap_err();
        assert!(
            err.to_string().contains("неизвестный набор замеров"),
            "{err}"
        );

        let params = MetricsRunParams {
            suite: MetricsSuite::Ping,
            targets: Some(vec![
                "example.com:443".into(),
                "https://example.com/".into(),
            ]),
            samples: Some(5),
        };
        let value = serde_json::to_value(&params).unwrap();
        assert_eq!(
            value,
            json!({
                "suite": "ping",
                "targets": ["example.com:443", "https://example.com/"],
                "samples": 5
            })
        );
        assert_eq!(
            serde_json::from_value::<MetricsRunParams>(value).unwrap(),
            params
        );
        let minimal: MetricsRunParams = serde_json::from_value(json!({"suite": "quick"})).unwrap();
        assert_eq!(minimal.suite, MetricsSuite::Quick);
        assert!(minimal.targets.is_none());
        assert!(minimal.samples.is_none());
        assert!(serde_json::from_value::<MetricsRunParams>(json!({})).is_err());
        let bad_suite =
            serde_json::from_value::<MetricsRunParams>(json!({"suite": "warp"})).unwrap_err();
        assert!(bad_suite.to_string().contains("неизвестный набор замеров"));

        let result = MetricsRunResult {
            job_id: "metrics-1-1".into(),
        };
        assert_eq!(
            serde_json::to_value(&result).unwrap(),
            json!({"job_id": "metrics-1-1"})
        );

        let mut job = MetricsJobView {
            job_id: "metrics-1-1".into(),
            state: MetricsJobState::Running,
            suite: MetricsSuite::Full,
            stage: Some("ping".into()),
            percent: 25,
            started_at: "2026-12-31T10:00:00Z".into(),
            finished_at: None,
            message: None,
        };
        let value = serde_json::to_value(&job).unwrap();
        assert_eq!(value["state"], "running");
        assert_eq!(value["suite"], "full");
        assert_eq!(value["stage"], "ping");
        assert_eq!(value["percent"], 25);
        assert!(value.get("finished_at").is_none());
        assert!(value.get("message").is_none());
        assert_eq!(
            serde_json::from_value::<MetricsJobView>(value).unwrap(),
            job
        );
        job.state = MetricsJobState::Done;
        job.stage = Some("done".into());
        job.percent = 100;
        job.finished_at = Some("2026-12-31T10:00:10Z".into());
        job.message = Some("замер сохранён: run-1".into());
        let value = serde_json::to_value(&job).unwrap();
        assert_eq!(value["state"], "done");
        assert_eq!(value["finished_at"], "2026-12-31T10:00:10Z");
        assert_eq!(
            serde_json::from_value::<MetricsJobView>(value).unwrap(),
            job
        );
        let failed: MetricsJobState = serde_json::from_value(json!("failed")).unwrap();
        assert_eq!(failed, MetricsJobState::Failed);
        let minimal_job: MetricsJobView =
            serde_json::from_value(json!({"job_id": "j", "state": "failed", "percent": 5}))
                .unwrap();
        assert_eq!(minimal_job.suite, MetricsSuite::Quick);
        assert!(minimal_job.stage.is_none());

        // Старый JSON get_state без metrics_job читается; с metrics_job — roundtrip.
        let mut state_value = json!({
            "core_state": {"state": "off"},
            "mode": "auto",
            "services": [],
            "health": {"healthy": true, "last_check_at": null, "last_failure": null},
            "telegram": {
                "state": {"status": "stopped"},
                "port": 1443,
                "secret_configured": false
            },
            "subscription": {
                "configured": false,
                "display_name": null,
                "masked_source": null,
                "updated_at": null,
                "servers_count": 0
            }
        });
        let old: GetStateResult = serde_json::from_value(state_value.clone()).unwrap();
        assert!(old.metrics_job.is_none());
        state_value["metrics_job"] = serde_json::to_value(&job).unwrap();
        let with_job: GetStateResult = serde_json::from_value(state_value).unwrap();
        assert_eq!(with_job.metrics_job, Some(job));

        let progress = MetricsProgressEvent {
            job_id: "metrics-1-1".into(),
            stage: "dns".into(),
            percent: 40,
        };
        assert_eq!(
            serde_json::to_value(&progress).unwrap(),
            json!({"job_id": "metrics-1-1", "stage": "dns", "percent": 40})
        );
        let run =
            MeasurementRunSummary::new(MeasurementKind::Quick, "2026-12-31T10:00:10Z", "np-1");
        let result_event = MetricsResultEvent { run: run.clone() };
        let value = serde_json::to_value(&result_event).unwrap();
        assert_eq!(value["run"]["kind"], "quick");
        assert_eq!(
            serde_json::from_value::<MetricsResultEvent>(value)
                .unwrap()
                .run,
            run
        );
        let error_event = MetricsErrorEvent {
            job_id: "metrics-1-1".into(),
            message: "сбой бэкенда".into(),
        };
        assert_eq!(
            serde_json::to_value(&error_event).unwrap(),
            json!({"job_id": "metrics-1-1", "message": "сбой бэкенда"})
        );
        assert_eq!(MAX_METRICS_TARGETS, 10);
    }

    #[test]
    fn optimize_ipc_types_names_and_get_state_additive() {
        assert_eq!(methods::OPTIMIZE_PLAN, "optimize.plan");
        assert_eq!(methods::OPTIMIZE_APPLY, "optimize.apply");
        assert_eq!(methods::OPTIMIZE_KEEP, "optimize.keep");
        assert_eq!(methods::OPTIMIZE_ROLLBACK, "optimize.rollback");
        assert_eq!(methods::OPTIMIZE_STATUS, "optimize.status");
        assert_eq!(events::OPTIMIZE_STATE, "optimize.state");
        assert_eq!(
            serde_json::to_value(SubscribeTopic::Optimize).unwrap(),
            json!("optimize")
        );
        let subscribe: SubscribeParams =
            serde_json::from_value(json!({"topics": ["optimize"]})).unwrap();
        assert_eq!(subscribe.topics, vec![SubscribeTopic::Optimize]);

        assert_eq!(
            serde_json::to_value(OptimizePlanParams::default()).unwrap(),
            json!({})
        );
        assert_eq!(
            serde_json::to_value(OptimizePlanParams {
                run_id: Some("run-1".into())
            })
            .unwrap(),
            json!({"run_id": "run-1"})
        );
        assert_eq!(
            serde_json::to_value(OptimizePlanResult::default()).unwrap(),
            json!({"proposals": []})
        );
        let apply: OptimizeApplyParams =
            serde_json::from_value(json!({"proposal_id": "prop-run-1-1"})).unwrap();
        assert!(!apply.confirm);
        let apply = OptimizeApplyParams {
            proposal_id: "prop-run-1-1".into(),
            confirm: true,
        };
        assert_eq!(
            serde_json::to_value(&apply).unwrap(),
            json!({"proposal_id": "prop-run-1-1", "confirm": true})
        );
        assert_eq!(
            serde_json::to_value(OptimizeRecordParams {
                record_id: "opt-1-1".into()
            })
            .unwrap(),
            json!({"record_id": "opt-1-1"})
        );
        assert_eq!(
            serde_json::to_value(OptimizeStatusResult::default()).unwrap(),
            json!({})
        );
        assert_eq!(
            serde_json::to_value(GetStateOptimization::default()).unwrap(),
            json!({})
        );

        // Аддитивность: старый get_state без optimization читается.
        let old: GetStateResult = serde_json::from_value(json!({
            "core_state": {"state": "off"},
            "mode": "auto",
            "services": [],
            "health": {"healthy": true, "last_check_at": null, "last_failure": null},
            "telegram": {
                "state": {"status": "stopped"},
                "port": 1443,
                "secret_configured": false
            },
            "subscription": {
                "configured": false,
                "display_name": null,
                "masked_source": null,
                "updated_at": null,
                "servers_count": 0
            }
        }))
        .unwrap();
        assert!(old.optimization.is_none());
        let value = serde_json::to_value(&old).unwrap();
        assert!(value.get("optimization").is_none());
    }

    #[test]
    fn strategy_ipc_types_serde_and_defaults() {
        let fragment = crate::fragment::FragmentDef {
            schema_version: 2,
            id: "youtube-frag".to_owned(),
            title: "YouTube правило".to_owned(),
            description: "Описание".to_owned(),
            provenance: "seed".to_owned(),
            priority: crate::fragment::FragmentPriority::High,
            tags: vec!["youtube".to_owned()],
            for_services: vec!["youtube".to_owned()],
            filters: Vec::new(),
            notes: None,
            experimental_ipv6: false,
        };
        let view = FragmentView::from_def(&fragment);
        let value = serde_json::to_value(&view).unwrap();
        assert_eq!(value["id"], json!("youtube-frag"));
        assert_eq!(value["priority"], json!("high"));
        assert_eq!(value["for_services"], json!(["youtube"]));
        assert!(value.get("filters").is_none());
        assert!(value.get("notes").is_none());
        let back: FragmentView = serde_json::from_value(value).unwrap();
        assert_eq!(back, view);
        assert_eq!(
            serde_json::to_value(StrategyFragmentsResult::default()).unwrap(),
            json!({"fragments": []})
        );

        let recipe: StrategyRecipe =
            serde_json::from_str(r#"{"per_service":{"youtube":[{"fragment_id":"youtube-frag"}]}}"#)
                .unwrap();
        let preview = StrategyPreviewResult {
            profile_id: "composed-12345678".to_owned(),
            profile: StrategyProfile {
                id: "composed-12345678".to_owned(),
                engine: "winws2".to_owned(),
                title: "Композиция".to_owned(),
                for_services: vec!["youtube".to_owned()],
                isp_hints: Vec::new(),
                capture: crate::profile::CaptureSpec {
                    tcp_out: Vec::new(),
                    udp_out: Vec::new(),
                },
                filters: Vec::new(),
                raw_args: None,
                schema_version: 2,
                app_filter: None,
            },
            fragment_ids: vec!["youtube-frag".to_owned()],
            warnings: Vec::new(),
            argv: vec!["winws2.exe".to_owned()],
            best_score_v2: None,
        };
        let value = serde_json::to_value(&preview).unwrap();
        assert!(value.get("best_score_v2").is_none());
        let back: StrategyPreviewResult = serde_json::from_value(value).unwrap();
        assert_eq!(back, preview);
        let params = StrategyPreviewParams { recipe };
        let back: StrategyPreviewParams =
            serde_json::from_value(serde_json::to_value(&params).unwrap()).unwrap();
        assert_eq!(back, params);

        assert_eq!(
            serde_json::to_value(StrategyRecomposeParams::default()).unwrap(),
            json!({})
        );
        let params = StrategyRecomposeParams {
            targets: Some(vec!["youtube".to_owned(), "discord".to_owned()]),
        };
        assert_eq!(
            serde_json::to_value(&params).unwrap(),
            json!({"targets": ["youtube", "discord"]})
        );
        let back: StrategyRecomposeParams = serde_json::from_value(json!({})).unwrap();
        assert!(back.targets.is_none());
        assert_eq!(
            serde_json::to_value(StrategyRecomposeResult {
                job_id: "job-1".to_owned()
            })
            .unwrap(),
            json!({"job_id": "job-1"})
        );
        assert_eq!(
            serde_json::to_value(StrategyCompositionView::default()).unwrap(),
            json!({"fragments": []})
        );
        let composition = StrategyCompositionView {
            strategy_id: Some("composed-12345678".to_owned()),
            fragments: vec!["youtube-frag".to_owned()],
            recipe_id: Some("composed-12345678".to_owned()),
            warnings: vec!["конфликт".to_owned()],
        };
        let back: StrategyCompositionView =
            serde_json::from_value(serde_json::to_value(&composition).unwrap()).unwrap();
        assert_eq!(back, composition);
        assert_eq!(methods::STRATEGY_FRAGMENTS, "strategy.fragments");
        assert_eq!(methods::STRATEGY_PREVIEW, "strategy.preview");
        assert_eq!(methods::STRATEGY_RECOMPOSE, "strategy.recompose");

        // Старый get_state без strategy_composition читается (None), с полем — roundtrip.
        let mut state_value = json!({
            "core_state": {"state": "active"},
            "mode": "auto",
            "services": [],
            "health": {"healthy": true, "last_check_at": null, "last_failure": null},
            "telegram": {
                "state": {"status": "stopped"},
                "port": 1443,
                "secret_configured": false
            },
            "subscription": {
                "configured": false,
                "display_name": null,
                "masked_source": null,
                "updated_at": null,
                "servers_count": 0
            }
        });
        let old: GetStateResult = serde_json::from_value(state_value.clone()).unwrap();
        assert!(old.strategy_composition.is_none());
        state_value["strategy_composition"] = serde_json::to_value(&composition).unwrap();
        let with_composition: GetStateResult = serde_json::from_value(state_value).unwrap();
        assert_eq!(with_composition.strategy_composition, Some(composition));
    }

    #[test]
    fn dns_shield_ipc_types_serde_and_defaults() {
        assert_eq!(methods::DNS_STATUS, "dns.status");
        assert_eq!(methods::DNS_ENABLE, "dns.enable");
        assert_eq!(methods::DNS_DISABLE, "dns.disable");
        assert_eq!(methods::DNS_FLUSH, "dns.flush");
        assert_eq!(methods::DNS_POISON_CHECK, "dns.poison_check");
        assert_eq!(methods::DNS_BENCHMARK, "dns.benchmark");
        assert_eq!(events::DNS_STATE, "dns.state");
        assert_eq!(
            serde_json::to_value(SubscribeTopic::Dns).unwrap(),
            json!("dns")
        );
        let subscribe: SubscribeParams =
            serde_json::from_value(json!({"topics": ["dns"]})).unwrap();
        assert_eq!(subscribe.topics, vec![SubscribeTopic::Dns]);

        for (state, name) in [
            (DnsShieldState::Off, "off"),
            (DnsShieldState::Starting, "starting"),
            (DnsShieldState::Running, "running"),
            (DnsShieldState::Degraded, "degraded"),
            (DnsShieldState::Error, "error"),
        ] {
            assert_eq!(state.as_str(), name);
            assert_eq!(serde_json::to_value(state).unwrap(), json!(name));
            let back: DnsShieldState = serde_json::from_value(json!(name)).unwrap();
            assert_eq!(back, state);
        }
        assert_eq!(DnsShieldState::default(), DnsShieldState::Off);

        let status = DnsStatusView {
            enabled: true,
            state: DnsShieldState::Running,
            listen_addr: Some("127.0.0.1:53".to_owned()),
            upstreams: vec!["google".to_owned(), "cloudflare".to_owned()],
            cache_entries: 12,
            cache_hits: 40,
            cache_misses: 7,
            prefer_ipv4_domains: vec!["youtube.com".to_owned()],
            poison: Some(PoisonCheckResult {
                checked_at: "2026-12-31T10:00:00Z".to_owned(),
                spoofed: false,
                mismatches: 0,
                details: Vec::new(),
                error: None,
            }),
            last_error: None,
            ipv6_mode: None,
        };
        let value = serde_json::to_value(&status).unwrap();
        assert_eq!(value["state"], json!("running"));
        assert_eq!(value["listen_addr"], json!("127.0.0.1:53"));
        assert_eq!(value["poison"]["spoofed"], json!(false));
        assert!(value.get("last_error").is_none());
        let back: DnsStatusView = serde_json::from_value(value).unwrap();
        assert_eq!(back, status);
        let minimal: DnsStatusView = serde_json::from_value(json!({})).unwrap();
        assert_eq!(minimal, DnsStatusView::default());

        let enable = DnsEnableParams {
            upstreams: Some(vec!["google".to_owned()]),
            prefer_ipv4_domains: Some(vec!["youtube.com".to_owned()]),
        };
        assert_eq!(
            serde_json::to_value(&enable).unwrap(),
            json!({"upstreams": ["google"], "prefer_ipv4_domains": ["youtube.com"]})
        );
        assert_eq!(
            serde_json::to_value(DnsEnableParams::default()).unwrap(),
            json!({})
        );
        let status_result = DnsStatusResult {
            status: status.clone(),
        };
        assert_eq!(
            serde_json::from_value::<DnsStatusResult>(
                serde_json::to_value(&status_result).unwrap()
            )
            .unwrap(),
            status_result
        );
        assert_eq!(
            serde_json::to_value(DnsFlushResult { cleared: true }).unwrap(),
            json!({"cleared": true})
        );
        let check = DnsPoisonCheckResult {
            result: status.poison.clone().unwrap(),
        };
        assert_eq!(
            serde_json::from_value::<DnsPoisonCheckResult>(serde_json::to_value(&check).unwrap())
                .unwrap(),
            check
        );
        let bench = DnsBenchmarkResult {
            entries: vec![DnsBenchEntry {
                resolver: "system".to_owned(),
                ok: true,
                ..DnsBenchEntry::default()
            }],
        };
        assert_eq!(
            serde_json::to_value(&bench).unwrap()["entries"][0]["resolver"],
            json!("system")
        );
        assert_eq!(
            serde_json::to_value(DnsBenchmarkResult::default()).unwrap(),
            json!({"entries": []})
        );
        let event = DnsStateEvent {
            status: status.clone(),
        };
        let back: DnsStateEvent =
            serde_json::from_value(serde_json::to_value(&event).unwrap()).unwrap();
        assert_eq!(back, event);
        let guard = GetStateDnsGuard {
            enabled: true,
            state: DnsShieldState::Degraded,
            upstreams: vec!["google".to_owned()],
            poison_spoofed: Some(true),
        };
        let back: GetStateDnsGuard =
            serde_json::from_value(serde_json::to_value(&guard).unwrap()).unwrap();
        assert_eq!(back, guard);
        let guard_min: GetStateDnsGuard =
            serde_json::from_value(json!({"enabled": false, "state": "off"})).unwrap();
        assert!(guard_min.upstreams.is_empty());
        assert_eq!(guard_min.poison_spoofed, None);

        // Старый get_state без dns_guard читается (None), с dns_guard — roundtrip.
        let old: GetStateResult = serde_json::from_value(json!({
            "core_state": {"state": "off"},
            "mode": "auto",
            "services": [],
            "health": {"healthy": false, "last_check_at": null, "last_failure": null},
            "telegram": {"state": {"status": "stopped"}, "port": 1443, "secret_configured": false},
            "subscription": {"configured": false, "display_name": null, "masked_source": null, "updated_at": null, "servers_count": 0}
        }))
        .unwrap();
        assert!(old.dns_guard.is_none());
        let with_guard: GetStateResult = serde_json::from_value(json!({
            "core_state": {"state": "off"},
            "mode": "auto",
            "services": [],
            "health": {"healthy": false, "last_check_at": null, "last_failure": null},
            "telegram": {"state": {"status": "stopped"}, "port": 1443, "secret_configured": false},
            "subscription": {"configured": false, "display_name": null, "masked_source": null, "updated_at": null, "servers_count": 0},
            "dns_guard": {"enabled": true, "state": "running", "upstreams": ["google"], "poison_spoofed": false}
        }))
        .unwrap();
        assert_eq!(
            with_guard.dns_guard,
            Some(GetStateDnsGuard {
                enabled: true,
                state: DnsShieldState::Running,
                upstreams: vec!["google".to_owned()],
                poison_spoofed: Some(false),
            })
        );
    }

    #[test]
    fn ipv6_ipc_types_serde_and_defaults() {
        assert_eq!(methods::IPV6_STATUS, "ipv6.status");
        assert_eq!(methods::IPV6_SET_POLICY, "ipv6.set_policy");
        assert_eq!(events::IPV6_STATE, "ipv6.state");
        assert_eq!(
            serde_json::to_value(SubscribeTopic::Ipv6).unwrap(),
            json!("ipv6")
        );
        let subscribe: SubscribeParams =
            serde_json::from_value(json!({"topics": ["ipv6"]})).unwrap();
        assert_eq!(subscribe.topics, vec![SubscribeTopic::Ipv6]);

        let status = Ipv6StatusView {
            global: true,
            working: Some(false),
            mode: crate::ipv6::Ipv6Mode::Auto,
            effective_mode: crate::ipv6::Ipv6EffectiveMode::PreferIpv4,
            prefer_ipv4_domains: vec!["youtube.com".to_owned()],
            dns_shield_enabled: false,
            hint: Some(crate::ipv6::IPV6_DNS_SHIELD_HINT.to_owned()),
        };
        let value = serde_json::to_value(&status).unwrap();
        assert_eq!(value["mode"], json!("auto"));
        assert_eq!(value["effective_mode"], json!("prefer_ipv4"));
        assert_eq!(value["working"], json!(false));
        assert_eq!(value["prefer_ipv4_domains"], json!(["youtube.com"]));
        assert_eq!(value["hint"], json!(crate::ipv6::IPV6_DNS_SHIELD_HINT));
        let back: Ipv6StatusView = serde_json::from_value(value).unwrap();
        assert_eq!(back, status);
        let minimal: Ipv6StatusView = serde_json::from_value(json!({})).unwrap();
        assert!(!minimal.global);
        assert_eq!(minimal.working, None);
        assert_eq!(minimal.mode, crate::ipv6::Ipv6Mode::Auto);
        assert_eq!(
            minimal.effective_mode,
            crate::ipv6::Ipv6EffectiveMode::System
        );
        assert!(minimal.prefer_ipv4_domains.is_empty());
        assert!(!minimal.dns_shield_enabled);
        assert_eq!(minimal.hint, None);

        let event = Ipv6StateEvent {
            status: status.clone(),
        };
        let back: Ipv6StateEvent =
            serde_json::from_value(serde_json::to_value(&event).unwrap()).unwrap();
        assert_eq!(back, event);

        let params = Ipv6SetPolicyParams {
            mode: crate::ipv6::Ipv6Mode::PreferIpv4,
            domains: Some(vec!["youtube.com".to_owned()]),
        };
        assert_eq!(
            serde_json::to_value(&params).unwrap(),
            json!({"mode": "prefer_ipv4", "domains": ["youtube.com"]})
        );
        let params_min = Ipv6SetPolicyParams {
            mode: crate::ipv6::Ipv6Mode::System,
            domains: None,
        };
        assert_eq!(
            serde_json::to_value(&params_min).unwrap(),
            json!({"mode": "system"})
        );

        // get_state.ipv6 аддитивно: старый JSON читается (None), с полем — roundtrip.
        let mut state_value = json!({
            "core_state": {"state": "off"},
            "mode": "auto",
            "services": [],
            "health": {"healthy": false, "last_check_at": null, "last_failure": null},
            "telegram": {"state": {"status": "stopped"}, "port": 1443, "secret_configured": false},
            "subscription": {"configured": false, "display_name": null, "masked_source": null, "updated_at": null, "servers_count": 0}
        });
        let old: GetStateResult = serde_json::from_value(state_value.clone()).unwrap();
        assert!(old.ipv6.is_none());
        state_value["ipv6"] = serde_json::to_value(&status).unwrap();
        let with_ipv6: GetStateResult = serde_json::from_value(state_value).unwrap();
        assert_eq!(with_ipv6.ipv6, Some(status));
    }
}
