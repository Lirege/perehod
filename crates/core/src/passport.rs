//! Ядро «Интернет-паспорта» сети (M6.2, T6.2.6).
//!
//! Модуль чистый и тестируемый без сети: каталог целей строится из seed
//! сервисов (`ServiceDef`) и «Моих сайтов», классификация каждой цели
//! выполняется через существующую диагностику (`core::diagnose`, шаги L0–L8,
//! переданную замыканием), а сводка/рекомендации/лимиты собираются здесь.
//!
//! # Режимы
//!
//! - `fast` — только ключевые цели каталога (6–7) + контроль, ограниченный
//!   бюджет [`FAST_BUDGET_MS`] ≤ 45 с и сокращённые таймауты;
//! - полный — все цели каталога и, при `include_custom`, свои сайты, мягкий
//!   бюджет [`FULL_BUDGET_MS`] ≤ 115 с; не успевшие цели честно помечаются
//!   `unknown` с заметкой «не проверено».
//!
//! В отчёт не попадают секреты и URL с query: у цели хранится только хост,
//! свободные тексты проходят редакцию (`redact_text`) и ограничение длины.

use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use perehod_common::probe::ProbeKind;
use perehod_common::redact::redact_text;
use perehod_common::{
    blocker_note_ru, format_rfc3339_utc, BlockerClass, DiagnosisReport, PassportCustomTarget,
    PassportReport, PassportSummary, PassportTargetReport, PassportTargetSpec, PassportVerdict,
    ServiceDef, StepStatus, MAX_PASSPORT_NAME_CHARS, MAX_PASSPORT_NOTES,
    MAX_PASSPORT_RECOMMENDATIONS, MAX_PASSPORT_REPORT_BYTES, MAX_PASSPORT_TARGETS,
    MAX_PASSPORT_TARGET_CHARS, MAX_PASSPORT_TEXT_CHARS, PASSPORT_SCHEMA_VERSION,
    PASSPORT_UNKNOWN_NETWORK_ID,
};

use crate::diagnose::DiagnoseLimits;

/// Максимальное число целей в быстром режиме.
pub const FAST_TARGET_LIMIT: usize = 8;
/// Мягкий общий бюджет быстрого паспорта, мс (≤ 45 с).
pub const FAST_BUDGET_MS: u64 = 45_000;
/// Мягкий общий бюджет полного паспорта, мс (≤ 115 с).
pub const FULL_BUDGET_MS: u64 = 115_000;
/// Максимальная длина краткого доказательства цели, символов.
pub const MAX_EVIDENCE_CHARS: usize = 160;
/// Ключевые цели быстрого режима (в порядке каталога).
pub const FAST_KEY_TARGET_IDS: [&str; 7] = [
    "youtube-web",
    "discord-gateway",
    "twitch-web",
    "telegram-web",
    "instagram-web",
    "openai-web",
    "yandex-web",
];

/// Контекст сборки паспорта (сеть, режим, доступность резерва).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PassportScanContext {
    /// Идентификатор сетевого профиля (`np-…` или `unknown`).
    pub network_profile_id: String,
    /// Название сети (человеческое, если известно).
    pub network_label: Option<String>,
    /// Быстрый режим.
    pub fast: bool,
    /// Настроен ли резервный туннель (VPN-подписка).
    pub backup_configured: bool,
    /// Дополнительные заметки от daemon (например, мобильная сеть).
    pub extra_notes: Vec<String>,
}

impl Default for PassportScanContext {
    fn default() -> Self {
        Self {
            network_profile_id: PASSPORT_UNKNOWN_NETWORK_ID.to_owned(),
            network_label: None,
            fast: false,
            backup_configured: false,
            extra_notes: Vec::new(),
        }
    }
}

/// Таймауты диагностики для паспорта: быстрый режим — сокращённые.
pub fn diagnose_limits(fast: bool) -> DiagnoseLimits {
    if fast {
        DiagnoseLimits {
            resolve_timeout: Duration::from_millis(900),
            reference_timeout: Duration::from_millis(900),
            tcp_timeout: Duration::from_millis(700),
            http_timeout: Duration::from_millis(1_600),
            ping_timeout: Duration::from_millis(400),
            control_timeout: Duration::from_millis(1_000),
            total_budget: Duration::from_millis(2_300),
        }
    } else {
        DiagnoseLimits {
            resolve_timeout: Duration::from_millis(2_000),
            reference_timeout: Duration::from_millis(2_000),
            tcp_timeout: Duration::from_millis(1_200),
            http_timeout: Duration::from_millis(3_500),
            ping_timeout: Duration::from_millis(800),
            control_timeout: Duration::from_millis(2_000),
            total_budget: Duration::from_millis(4_200),
        }
    }
}

/// Общий мягкий бюджет паспорта для режима.
pub fn passport_budget(fast: bool) -> Duration {
    Duration::from_millis(if fast { FAST_BUDGET_MS } else { FULL_BUDGET_MS })
}

/// Строит каталог целей паспорта из seed-сервисов и «Моих сайтов».
///
/// В быстром режиме остаются только ключевые цели ([`FAST_KEY_TARGET_IDS`]) и
/// (если включено и есть место) свои сайты — не больше [`FAST_TARGET_LIMIT`].
/// В полном — все HTTP-цели каталога (YouTube web/video, Discord
/// gateway/cdn/голос, Twitch, Telegram, Instagram, Facebook, Spotify, OpenAI,
/// protected-контроли и т.д.) плюс свои сайты, не больше
/// [`MAX_PASSPORT_TARGETS`].
pub fn build_catalog(
    services: &[ServiceDef],
    custom: &[PassportCustomTarget],
    include_custom: bool,
    fast: bool,
) -> Vec<PassportTargetSpec> {
    let mut full: Vec<PassportTargetSpec> = Vec::new();
    let mut seen_ids: Vec<String> = Vec::new();
    for service in services {
        let targets = service_targets(service);
        let multi = targets.len() > 1;
        for (probe_name, _kind, url, target, label) in targets {
            let id = format!("{}-{}", service.id, probe_name);
            if seen_ids.iter().any(|existing| existing == &id) {
                continue;
            }
            let name = if multi || label != "сайт" {
                format!("{} ({label})", service.title)
            } else {
                service.title.clone()
            };
            seen_ids.push(id.clone());
            full.push(PassportTargetSpec {
                id: id.clone(),
                name: clean_text(&name, MAX_PASSPORT_NAME_CHARS),
                service_id: Some(service.id.clone()),
                custom: false,
                target: truncate_chars(&target, MAX_PASSPORT_TARGET_CHARS),
                url,
                protected: service.policy.protected,
                key: FAST_KEY_TARGET_IDS.contains(&id.as_str()),
            });
        }
    }
    if include_custom {
        for (index, site) in custom.iter().enumerate() {
            let domain = normalize_domain(&site.domain);
            let Some(domain) = domain else {
                continue;
            };
            let id = if site.id.trim().is_empty() {
                format!("custom-{}", index + 1)
            } else {
                site.id.trim().to_owned()
            };
            if seen_ids.iter().any(|existing| existing == &id) {
                continue;
            }
            seen_ids.push(id.clone());
            let name = if site.name.trim().is_empty() {
                domain.clone()
            } else {
                clean_text(&site.name, MAX_PASSPORT_NAME_CHARS)
            };
            full.push(PassportTargetSpec {
                id,
                name,
                service_id: None,
                custom: true,
                target: domain.clone(),
                url: format!("https://{domain}/"),
                protected: false,
                key: false,
            });
        }
    }
    if fast {
        let mut selected: Vec<PassportTargetSpec> =
            full.iter().filter(|spec| spec.key).cloned().collect();
        if include_custom {
            for spec in full.iter().filter(|spec| spec.custom) {
                if selected.len() >= FAST_TARGET_LIMIT {
                    break;
                }
                selected.push(spec.clone());
            }
        }
        selected.truncate(FAST_TARGET_LIMIT);
        selected
    } else {
        full.truncate(MAX_PASSPORT_TARGETS);
        full
    }
}

/// Нормализует домен из «Моих сайтов» (нижний регистр, без схемы/пути/порта).
pub fn normalize_domain(raw: &str) -> Option<String> {
    let lower = raw.trim().to_ascii_lowercase();
    let trimmed = lower.trim_end_matches('.');
    let without_scheme = trimmed
        .strip_prefix("https://")
        .or_else(|| trimmed.strip_prefix("http://"))
        .unwrap_or(trimmed);
    let host = without_scheme
        .split(['/', '?', '#'])
        .next()
        .unwrap_or("")
        .split(':')
        .next()
        .unwrap_or("")
        .trim()
        .to_owned();
    if host.is_empty() || host.chars().count() > MAX_PASSPORT_TARGET_CHARS {
        return None;
    }
    if host
        .chars()
        .any(|ch| ch.is_whitespace() || ch.is_control() || matches!(ch, '@' | '\\'))
    {
        return None;
    }
    Some(host)
}

/// Одна цель сервиса: `(имя пробы, вид, url, хост для отчёта, подпись)`.
type ServiceTarget = (String, ProbeKind, String, String, &'static str);

fn service_targets(service: &ServiceDef) -> Vec<ServiceTarget> {
    let mut targets: Vec<ServiceTarget> = Vec::new();
    for probe in &service.probes {
        let label = probe_label(&probe.name);
        match probe.kind {
            ProbeKind::Http | ProbeKind::DiscordGateway => {
                if let Some(raw_url) = probe.url.as_deref() {
                    if let Some((url, host)) = sanitize_url(raw_url) {
                        targets.push((probe.name.clone(), probe.kind, url, host, label));
                    }
                }
            }
            ProbeKind::YoutubeVideo => {
                targets.push((
                    probe.name.clone(),
                    probe.kind,
                    "https://www.youtube.com/watch".to_owned(),
                    "www.youtube.com".to_owned(),
                    label,
                ));
            }
            ProbeKind::UdpStun if service.id == "discord" => {
                targets.push((
                    probe.name.clone(),
                    probe.kind,
                    "https://discord.media/".to_owned(),
                    "discord.media".to_owned(),
                    label,
                ));
            }
            _ => {}
        }
    }
    if targets.is_empty() {
        if let Some(domain) = service.domains.first().and_then(|d| normalize_domain(d)) {
            targets.push((
                "web".to_owned(),
                ProbeKind::Http,
                format!("https://{domain}/"),
                domain,
                "сайт",
            ));
        }
    }
    targets
}

fn probe_label(name: &str) -> &'static str {
    match name {
        "web" => "сайт",
        "video" => "видео",
        "gateway" => "шлюз",
        "cdn" => "CDN",
        "voice" => "голос",
        _ => "проверка",
    }
}

/// Извлекает безопасный URL (без query/fragment/userinfo) и хост.
fn sanitize_url(raw: &str) -> Option<(String, String)> {
    let trimmed = raw.trim();
    let (scheme, rest) = if let Some(rest) = trimmed.strip_prefix("https://") {
        ("https", rest)
    } else {
        let rest = trimmed.strip_prefix("http://")?;
        ("http", rest)
    };
    let rest = rest.split(['#', '?']).next().unwrap_or(rest);
    let authority_end = rest.find('/').unwrap_or(rest.len());
    let authority = &rest[..authority_end];
    let host_port = authority
        .rsplit_once('@')
        .map_or(authority, |(_, host_port)| host_port);
    let host = if let Some(stripped) = host_port.strip_prefix('[') {
        stripped.split(']').next().unwrap_or("")
    } else {
        host_port.split(':').next().unwrap_or("")
    };
    let host = host.trim().to_ascii_lowercase();
    if host.is_empty()
        || host
            .chars()
            .any(|ch| ch.is_whitespace() || ch.is_control() || matches!(ch, '/' | '?' | '#' | '@'))
    {
        return None;
    }
    let path = &rest[authority_end..];
    let mut url = format!("{scheme}://{host_port}{path}");
    if url.chars().count() > 512 {
        url = format!("{scheme}://{host_port}/");
    }
    Some((url, host))
}

/// Классифицирует готовый отчёт диагностики в строку паспорта.
pub fn target_report_from_diagnosis(
    spec: &PassportTargetSpec,
    report: &DiagnosisReport,
) -> PassportTargetReport {
    let blocker = report.verdict;
    PassportTargetReport {
        id: spec.id.clone(),
        name: clean_text(&spec.name, MAX_PASSPORT_NAME_CHARS),
        service_id: spec.service_id.clone(),
        custom: spec.custom,
        target: truncate_chars(&spec.target, MAX_PASSPORT_TARGET_CHARS),
        blocker,
        verdict: PassportVerdict::from_blocker(blocker),
        note_ru: blocker_note_ru(blocker).to_owned(),
        latency_ms: extract_latency(report),
        evidence_short: build_evidence(report),
    }
}

fn extract_latency(report: &DiagnosisReport) -> Option<u32> {
    if let Some(timings) = &report.timings {
        if let Some(total) = timings.total_ms {
            return Some(total);
        }
        if let Some(ttfb) = timings.ttfb_ms {
            return Some(ttfb);
        }
    }
    let step_latency = |id: &str| {
        report
            .steps
            .iter()
            .find(|step| step.id == id)
            .and_then(|step| step.latency_ms)
    };
    step_latency("l5_http")
        .or_else(|| step_latency("l4_tls"))
        .or_else(|| step_latency("l3_tcp4"))
}

fn build_evidence(report: &DiagnosisReport) -> Option<String> {
    let mut parts: Vec<String> = Vec::new();
    if report.verdict == BlockerClass::OkDirect {
        for id in ["l4_tls", "l5_http"] {
            if let Some(step) = report.steps.iter().find(|step| step.id == id) {
                if step.status == StepStatus::Pass && !step.detail.trim().is_empty() {
                    parts.push(step.detail.trim().to_owned());
                }
            }
        }
    }
    if parts.is_empty() {
        let order = [
            "l4_tls",
            "l5_http",
            "l6_quic",
            "l3_tcp6",
            "l3_tcp4",
            "l2_dns_system",
            "l1_internet",
            "l0_link",
        ];
        for id in order {
            if let Some(step) = report.steps.iter().find(|step| step.id == id) {
                if step.status == StepStatus::Fail && !step.detail.trim().is_empty() {
                    parts.push(step.detail.trim().to_owned());
                    break;
                }
            }
        }
    }
    if parts.is_empty() {
        if let Some(step) = report
            .steps
            .iter()
            .find(|step| !step.detail.trim().is_empty())
        {
            parts.push(step.detail.trim().to_owned());
        }
    }
    if parts.is_empty() {
        return None;
    }
    let joined = parts.join("; ");
    let safe = clean_text(&joined, MAX_EVIDENCE_CHARS);
    if safe.is_empty() {
        None
    } else {
        Some(safe)
    }
}

fn clean_text(raw: &str, max_chars: usize) -> String {
    let redacted = redact_text(raw);
    let mut out = String::with_capacity(redacted.len().min(max_chars * 2));
    let mut last_space = false;
    for ch in redacted.chars() {
        let ch = if ch.is_control() || ch == '\n' || ch == '\r' || ch == '\t' {
            ' '
        } else {
            ch
        };
        if ch == ' ' {
            if !last_space && !out.is_empty() {
                out.push(' ');
                last_space = true;
            }
        } else {
            out.push(ch);
            last_space = false;
        }
    }
    let trimmed = out.trim();
    truncate_chars(trimmed, max_chars)
}

fn truncate_chars(text: &str, max_chars: usize) -> String {
    if text.chars().count() <= max_chars {
        return text.to_owned();
    }
    if max_chars <= 1 {
        return text.chars().take(max_chars).collect();
    }
    let mut result: String = text.chars().take(max_chars - 1).collect();
    result.push('…');
    result
}

fn unix_millis(time: SystemTime) -> u128 {
    match time.duration_since(UNIX_EPOCH) {
        Ok(duration) => duration.as_millis(),
        Err(_) => 0,
    }
}

/// Выполняет паспорт по готовому каталогу целей.
///
/// `classify` — диагностика одной цели (в daemon — реальный `run_diagnosis`
/// через [`crate::diagnose`], в тестах — фикстуры); `progress(done, total)`
/// вызывается после старта и после каждой цели. Цели, не успевшие в `budget`,
/// честно помечаются `unknown` с заметкой «не проверено».
pub fn run_passport<F, P>(
    specs: &[PassportTargetSpec],
    context: &PassportScanContext,
    now: SystemTime,
    budget: Duration,
    mut classify: F,
    mut progress: P,
) -> PassportReport
where
    F: FnMut(&PassportTargetSpec) -> Result<DiagnosisReport, String>,
    P: FnMut(usize, usize),
{
    let specs = &specs[..specs.len().min(MAX_PASSPORT_TARGETS)];
    let total = specs.len();
    let deadline = Instant::now() + budget;
    let mut targets: Vec<PassportTargetReport> = Vec::with_capacity(total);
    let mut skipped = 0usize;
    let mut failed = 0usize;
    progress(0, total);
    for (index, spec) in specs.iter().enumerate() {
        if Instant::now() >= deadline {
            skipped += 1;
            targets.push(PassportTargetReport {
                id: spec.id.clone(),
                name: clean_text(&spec.name, MAX_PASSPORT_NAME_CHARS),
                service_id: spec.service_id.clone(),
                custom: spec.custom,
                target: truncate_chars(&spec.target, MAX_PASSPORT_TARGET_CHARS),
                blocker: BlockerClass::Unknown,
                verdict: PassportVerdict::Unknown,
                note_ru: "Не проверено: исчерпан бюджет времени".to_owned(),
                latency_ms: None,
                evidence_short: None,
            });
            progress(index + 1, total);
            continue;
        }
        match classify(spec) {
            Ok(report) => targets.push(target_report_from_diagnosis(spec, &report)),
            Err(message) => {
                failed += 1;
                let reason = clean_text(&message, 80);
                let note = if reason.is_empty() {
                    "Ошибка диагностики".to_owned()
                } else {
                    format!("Ошибка диагностики: {reason}")
                };
                targets.push(PassportTargetReport {
                    id: spec.id.clone(),
                    name: clean_text(&spec.name, MAX_PASSPORT_NAME_CHARS),
                    service_id: spec.service_id.clone(),
                    custom: spec.custom,
                    target: truncate_chars(&spec.target, MAX_PASSPORT_TARGET_CHARS),
                    blocker: BlockerClass::Unknown,
                    verdict: PassportVerdict::Unknown,
                    note_ru: truncate_chars(&note, MAX_PASSPORT_TEXT_CHARS),
                    latency_ms: None,
                    evidence_short: None,
                });
            }
        }
        progress(index + 1, total);
    }
    let summary = PassportSummary::from_targets(&targets);
    let recommendations = build_recommendations(&targets, &summary);
    let mut notes: Vec<String> = Vec::new();
    let mut push_note = |note: &str| {
        let clean = clean_text(note, MAX_PASSPORT_TEXT_CHARS);
        if !clean.is_empty()
            && notes.len() < MAX_PASSPORT_NOTES
            && !notes.iter().any(|existing| existing == &clean)
        {
            notes.push(clean);
        }
    };
    for note in &context.extra_notes {
        push_note(note);
    }
    if skipped > 0 {
        push_note(&format!(
            "Проверка остановлена по бюджету времени: не проверено целей — {skipped}."
        ));
    }
    if failed > 0 {
        push_note(&format!(
            "Не удалось выполнить диагностику целей: {failed}."
        ));
    }
    if summary.blocked_ip > 0 && !context.backup_configured {
        push_note("VPN-подписка не настроена — резервный туннель для IP-блокировок недоступен.");
    }
    let network_id = normalize_network_id(&context.network_profile_id);
    if network_id == PASSPORT_UNKNOWN_NETWORK_ID {
        push_note("Профиль сети не определён — паспорт сохранён в общий кэш.");
    }
    if context.fast {
        push_note("Быстрый паспорт: проверены только ключевые цели с сокращёнными таймаутами.");
    }
    let network_label = context
        .network_label
        .as_deref()
        .map(|label| clean_text(label, 64))
        .filter(|label| !label.is_empty());
    let report = PassportReport {
        schema_version: PASSPORT_SCHEMA_VERSION,
        id: format!("passport-{}", unix_millis(now)),
        generated_at: format_rfc3339_utc(now),
        network_profile_id: network_id,
        network_label,
        fast: context.fast,
        summary,
        targets,
        recommendations,
        notes,
    };
    fit_report_to_limit(report)
}

/// Нормализует идентификатор сети: пустой/небезопасный → `"unknown"`.
pub fn normalize_network_id(raw: &str) -> String {
    let trimmed = raw.trim();
    if !trimmed.is_empty()
        && trimmed.len() <= 64
        && trimmed
            .chars()
            .all(|ch| ch.is_ascii_alphanumeric() || matches!(ch, '-' | '_'))
    {
        trimmed.to_owned()
    } else {
        PASSPORT_UNKNOWN_NETWORK_ID.to_owned()
    }
}

fn names_for(
    targets: &[PassportTargetReport],
    predicate: impl Fn(&PassportTargetReport) -> bool,
) -> Vec<String> {
    let mut names: Vec<String> = Vec::new();
    for target in targets.iter().filter(|target| predicate(target)) {
        let name = truncate_chars(target.name.trim(), 32);
        if !name.is_empty() && !names.iter().any(|existing| existing == &name) {
            names.push(name);
        }
    }
    names
}

fn join_names(names: &[String]) -> String {
    if names.len() <= 4 {
        names.join(", ")
    } else {
        format!("{}, и ещё {}", names[..4].join(", "), names.len() - 4)
    }
}

/// Строит рекомендации по-русски (без обещаний «аудита всего интернета»).
pub fn build_recommendations(
    targets: &[PassportTargetReport],
    summary: &PassportSummary,
) -> Vec<String> {
    let mut items: Vec<String> = Vec::new();
    let mut push = |text: String| {
        let clean = clean_text(&text, MAX_PASSPORT_TEXT_CHARS);
        if !clean.is_empty()
            && items.len() < MAX_PASSPORT_RECOMMENDATIONS
            && !items.iter().any(|existing| existing == &clean)
        {
            items.push(clean);
        }
    };
    if summary.blocked_ip > 0 {
        let names = names_for(targets, |target| target.blocker == BlockerClass::IpBlocked);
        push(format!(
            "Серверы недоступны по IP ({}): DPI-обход по имени сайта не поможет — нужен резервный туннель (WARP/подписка VPN).",
            join_names(&names)
        ));
    }
    if summary.dpi_bypass > 0 {
        let names = names_for(targets, |target| {
            matches!(
                target.blocker,
                BlockerClass::SniReset
                    | BlockerClass::SniTimeout
                    | BlockerClass::TlsBlocked
                    | BlockerClass::QuicBlocked
            )
        });
        push(format!(
            "Блокировка по SNI/DPI ({}): включите или подберите обход DPI (сценарий или вкладка «Статус»).",
            join_names(&names)
        ));
    }
    let spoofed = names_for(targets, |target| target.blocker == BlockerClass::DnsSpoofed);
    if !spoofed.is_empty() {
        push(format!(
            "DNS-ответы подменяются ({}): включите DNS-щит (DoH) и повторите паспорт.",
            join_names(&spoofed)
        ));
    } else if summary.dns_issue > 0 {
        let names = names_for(targets, |target| {
            matches!(
                target.blocker,
                BlockerClass::DnsFailure | BlockerClass::DnsSpoofed
            )
        });
        push(format!(
            "DNS не отвечает ({}): проверьте DNS-серверы или включите DNS-щит (DoH).",
            join_names(&names)
        ));
    }
    if summary.broken_ipv6 > 0 {
        let names = names_for(targets, |target| target.blocker == BlockerClass::Ipv6Broken);
        push(format!(
            "IPv6 в сети сломан ({}): включите prefer_ipv4 для этих доменов через DNS-щит.",
            join_names(&names)
        ));
    }
    let quic = names_for(targets, |target| {
        target.blocker == BlockerClass::QuicBlocked
    });
    if !quic.is_empty() {
        push(format!(
            "UDP/QUIC блокируется ({}): переключите политику QUIC на «block_udp443» в настройках.",
            join_names(&quic)
        ));
    }
    if targets
        .iter()
        .any(|target| target.blocker == BlockerClass::CaptivePortal)
    {
        push(
            "Похоже, Wi-Fi требует входа (captive portal): откройте страницу портала, войдите в сеть и повторите проверку."
                .to_owned(),
        );
    }
    if targets
        .iter()
        .any(|target| target.blocker == BlockerClass::NoInternet)
    {
        push(
            "Нет связи с интернетом: проверьте кабель/Wi-Fi и шлюз — обход тут ни при чём."
                .to_owned(),
        );
    }
    if targets
        .iter()
        .any(|target| target.blocker == BlockerClass::EngineFailed)
    {
        push(
            "Движок обхода не запущен или завершился с ошибкой: проверьте службу и журнал."
                .to_owned(),
        );
    }
    if summary.geo > 0 {
        let names = names_for(targets, |target| target.blocker == BlockerClass::GeoOrAuth);
        push(format!(
            "Ограничения сайтов ({}): это гео/авторизация самих сайтов — обход DPI не поможет.",
            join_names(&names)
        ));
    }
    let throttled = names_for(targets, |target| target.blocker == BlockerClass::Throttled);
    if !throttled.is_empty() {
        push(format!(
            "Низкая скорость ({}): попробуйте другую стратегию обхода или резервный туннель.",
            join_names(&throttled)
        ));
    }
    let unknown = names_for(targets, |target| target.blocker == BlockerClass::Unknown);
    drop(push);
    if !unknown.is_empty() && items.is_empty() {
        items.push(
            "Часть целей не удалось однозначно классифицировать — повторите проверку.".to_owned(),
        );
    }
    if items.is_empty() {
        items.push("Все проверенные цели работают — дополнительные действия не нужны.".to_owned());
    }
    items
}

/// Ограничивает сериализованный размер отчёта (≤ [`MAX_PASSPORT_REPORT_BYTES`]).
pub fn fit_report_to_limit(mut report: PassportReport) -> PassportReport {
    if serialized_len(&report) <= MAX_PASSPORT_REPORT_BYTES {
        return report;
    }
    for target in &mut report.targets {
        target.evidence_short = None;
    }
    if serialized_len(&report) <= MAX_PASSPORT_REPORT_BYTES {
        return report;
    }
    while serialized_len(&report) > MAX_PASSPORT_REPORT_BYTES && !report.recommendations.is_empty()
    {
        report.recommendations.pop();
    }
    while serialized_len(&report) > MAX_PASSPORT_REPORT_BYTES && !report.notes.is_empty() {
        report.notes.pop();
    }
    while serialized_len(&report) > MAX_PASSPORT_REPORT_BYTES && report.targets.len() > 1 {
        report.targets.pop();
        report.summary = PassportSummary::from_targets(&report.targets);
    }
    report
}

fn serialized_len(report: &PassportReport) -> usize {
    serde_json::to_vec(report)
        .map(|bytes| bytes.len())
        .unwrap_or(0)
}

#[cfg(test)]
mod tests {
    use super::*;
    use perehod_common::{seed_services, HttpTimings, RouteSnapshot};

    fn fixture_report(verdict: BlockerClass, total_ms: Option<u32>) -> DiagnosisReport {
        let steps = vec![
            perehod_common::DiagnosisStep {
                id: "l3_tcp4".to_owned(),
                title: "TCP".to_owned(),
                status: if matches!(verdict, BlockerClass::IpBlocked) {
                    StepStatus::Fail
                } else {
                    StepStatus::Pass
                },
                class: None,
                detail: "198.51.100.10:443 25 мс".to_owned(),
                latency_ms: Some(25),
            },
            perehod_common::DiagnosisStep {
                id: "l5_http".to_owned(),
                title: "HTTP".to_owned(),
                status: if verdict == BlockerClass::OkDirect {
                    StepStatus::Pass
                } else {
                    StepStatus::Fail
                },
                class: None,
                detail: if verdict == BlockerClass::OkDirect {
                    "HTTP 200, TTFB 75 мс".to_owned()
                } else {
                    format!("провал ({})", verdict.as_str())
                },
                latency_ms: total_ms,
            },
        ];
        DiagnosisReport::from_verdict(
            "diag-test",
            "service:test",
            "service",
            None,
            "2026-12-31T10:00:00Z",
            RouteSnapshot::default(),
            steps,
            verdict,
            Vec::new(),
            total_ms.map(|total| HttpTimings {
                total_ms: Some(total),
                ..HttpTimings::default()
            }),
        )
    }

    fn small_specs() -> Vec<PassportTargetSpec> {
        let service_ids = ["youtube", "discord", "instagram", "facebook", "yandex"];
        let services: Vec<ServiceDef> = seed_services()
            .into_iter()
            .filter(|service| service_ids.contains(&service.id.as_str()))
            .collect();
        build_catalog(&services, &[], false, false)
    }

    fn run_fixture(
        classes: &[(&str, BlockerClass)],
        network: &str,
        backup_configured: bool,
    ) -> PassportReport {
        let specs = small_specs();
        let mut requested = 0usize;
        let report = run_passport(
            &specs,
            &PassportScanContext {
                network_profile_id: network.to_owned(),
                network_label: Some("Тестовая сеть".to_owned()),
                fast: false,
                backup_configured,
                extra_notes: Vec::new(),
            },
            UNIX_EPOCH + Duration::from_millis(1_798_365_600_000),
            Duration::from_secs(30),
            |spec| {
                requested += 1;
                let verdict = classes
                    .iter()
                    .find(|(id, _)| *id == spec.id)
                    .map(|(_, class)| *class)
                    .unwrap_or(BlockerClass::OkDirect);
                Ok(fixture_report(verdict, Some(90)))
            },
            |_, _| {},
        );
        assert!(requested > 0);
        report
    }

    #[test]
    fn catalog_builds_seed_targets_and_custom_safely() {
        let services = seed_services();
        let full = build_catalog(&services, &[], false, false);
        let ids: Vec<&str> = full.iter().map(|spec| spec.id.as_str()).collect();
        for expected in [
            "youtube-web",
            "youtube-video",
            "discord-gateway",
            "discord-cdn",
            "discord-voice",
            "twitch-web",
            "telegram-web",
            "instagram-web",
            "facebook-web",
            "spotify-web",
            "openai-web",
            "yandex-web",
        ] {
            assert!(ids.contains(&expected), "нет цели {expected}: {ids:?}");
        }
        assert!(full.len() > 20, "каталог слишком мал: {}", full.len());
        assert!(full.iter().all(|spec| !spec.target.contains("://")));
        assert!(full.iter().all(|spec| !spec.url.contains('?')));
        assert!(full.iter().any(|spec| spec.id == "yandex-web"
            && spec.protected
            && spec.service_id.as_deref() == Some("yandex")));
        let youtube_web = full.iter().find(|spec| spec.id == "youtube-web").unwrap();
        assert_eq!(youtube_web.name, "YouTube (сайт)");
        assert_eq!(youtube_web.target, "www.youtube.com");
        let yandex = full.iter().find(|spec| spec.id == "yandex-web").unwrap();
        assert_eq!(yandex.name, "Яндекс");

        let fast = build_catalog(&services, &[], false, true);
        assert!(fast.len() <= FAST_TARGET_LIMIT);
        assert!(fast.len() >= 6);
        let fast_ids: Vec<&str> = fast.iter().map(|spec| spec.id.as_str()).collect();
        assert!(fast_ids.contains(&"yandex-web"));
        assert!(fast_ids.contains(&"youtube-web"));
        assert!(fast_ids.contains(&"discord-gateway"));
        assert!(fast_ids.contains(&"instagram-web"));
        assert!(!fast_ids.contains(&"youtube-video"));

        let custom = vec![
            PassportCustomTarget {
                id: "custom-1".to_owned(),
                name: "Patreon".to_owned(),
                domain: "patreon.com".to_owned(),
            },
            PassportCustomTarget {
                id: "custom-2".to_owned(),
                name: "Плохой".to_owned(),
                domain: "https://bad.example/path?token=secret".to_owned(),
            },
        ];
        let without = build_catalog(&services, &custom, false, false);
        assert!(!without.iter().any(|spec| spec.custom));
        let with = build_catalog(&services, &custom, true, false);
        let patreon = with.iter().find(|spec| spec.custom).unwrap();
        assert_eq!(patreon.id, "custom-1");
        assert_eq!(patreon.target, "patreon.com");
        assert_eq!(patreon.url, "https://patreon.com/");
        assert!(with
            .iter()
            .any(|spec| spec.id == "custom-2" && spec.target == "bad.example"));
        let fast_custom = build_catalog(&services, &custom, true, true);
        assert!(fast_custom.len() <= FAST_TARGET_LIMIT);
        assert_eq!(fast_custom.len(), FAST_TARGET_LIMIT);
        assert_eq!(fast_custom.iter().filter(|spec| spec.custom).count(), 1);
        assert!(fast_custom.iter().any(|spec| spec.id == "custom-1"));
        assert_eq!(
            normalize_domain("HTTPS://Example.COM:443/x?y=1"),
            Some("example.com".to_owned())
        );
        assert_eq!(normalize_domain(" "), None);
    }

    #[test]
    fn fixture_normal_network_all_ok() {
        let report = run_fixture(&[], "np-normal", true);
        assert_eq!(report.schema_version, PASSPORT_SCHEMA_VERSION);
        assert_eq!(report.network_profile_id, "np-normal");
        assert_eq!(report.summary.total, report.targets.len());
        assert_eq!(report.summary.direct_ok, report.targets.len());
        assert_eq!(report.summary.blocked_ip, 0);
        assert!(report
            .recommendations
            .iter()
            .any(|item| item.contains("Все проверенные цели работают")));
        assert!(!report.id.is_empty() && report.id.starts_with("passport-"));
        let target = &report.targets[0];
        assert_eq!(target.verdict, PassportVerdict::Ok);
        assert_eq!(target.latency_ms, Some(90));
        assert!(target
            .evidence_short
            .as_deref()
            .unwrap_or("")
            .contains("HTTP 200"));
        assert!(serialized_len(&report) <= MAX_PASSPORT_REPORT_BYTES);
    }

    #[test]
    fn fixture_sni_block_without_dpi() {
        let report = run_fixture(
            &[
                ("youtube-web", BlockerClass::SniReset),
                ("discord-gateway", BlockerClass::SniTimeout),
                ("telegram-web", BlockerClass::SniReset),
            ],
            "np-sni",
            false,
        );
        assert_eq!(report.summary.dpi_bypass, 2);
        assert_eq!(report.summary.direct_ok, report.summary.total - 2);
        assert!(report
            .recommendations
            .iter()
            .any(|item| item.contains("Блокировка по SNI/DPI")));
        let youtube = report
            .targets
            .iter()
            .find(|target| target.id == "youtube-web")
            .unwrap();
        assert_eq!(youtube.blocker, BlockerClass::SniReset);
        assert_eq!(youtube.verdict, PassportVerdict::Blocked);
        assert!(youtube.note_ru.contains("SNI"));
    }

    #[test]
    fn fixture_ip_blocked_instagram_facebook_needs_reserve() {
        let report = run_fixture(
            &[
                ("instagram-web", BlockerClass::IpBlocked),
                ("facebook-web", BlockerClass::IpBlocked),
            ],
            "np-ipblock",
            false,
        );
        assert_eq!(report.summary.blocked_ip, 2);
        assert_eq!(
            report.reserve_names(),
            vec!["Instagram".to_owned(), "Facebook".to_owned()]
        );
        assert!(report
            .recommendations
            .iter()
            .any(|item| item.contains("резервный туннель") && item.contains("Instagram")));
        assert!(report
            .notes
            .iter()
            .any(|note| note.contains("VPN-подписка не настроена")));
        let backup = run_fixture(
            &[
                ("instagram-web", BlockerClass::IpBlocked),
                ("facebook-web", BlockerClass::IpBlocked),
            ],
            "np-ipblock",
            true,
        );
        assert!(!backup
            .notes
            .iter()
            .any(|note| note.contains("VPN-подписка не настроена")));
    }

    #[test]
    fn fixture_dns_spoofed_recommends_dns_guard() {
        let report = run_fixture(&[("youtube-web", BlockerClass::DnsSpoofed)], "np-dns", true);
        assert_eq!(report.summary.dns_issue, 1);
        let youtube = report
            .targets
            .iter()
            .find(|target| target.id == "youtube-web")
            .unwrap();
        assert_eq!(youtube.verdict, PassportVerdict::Dns);
        assert!(report
            .recommendations
            .iter()
            .any(|item| item.contains("DNS-ответы подменяются") && item.contains("DNS-щит")));
        let failure = run_fixture(
            &[("discord-gateway", BlockerClass::DnsFailure)],
            "np-dns",
            true,
        );
        assert!(failure
            .recommendations
            .iter()
            .any(|item| item.contains("DNS не отвечает")));
    }

    #[test]
    fn fixture_ipv6_broken_recommends_prefer_ipv4() {
        let report = run_fixture(&[("youtube-web", BlockerClass::Ipv6Broken)], "np-v6", true);
        assert_eq!(report.summary.broken_ipv6, 1);
        let youtube = report
            .targets
            .iter()
            .find(|target| target.id == "youtube-web")
            .unwrap();
        assert_eq!(youtube.verdict, PassportVerdict::Ipv6Broken);
        assert!(report
            .recommendations
            .iter()
            .any(|item| item.contains("prefer_ipv4")));
    }

    #[test]
    fn fixture_captive_portal_and_geo_are_honest() {
        let specs = small_specs();
        let report = run_passport(
            &specs,
            &PassportScanContext {
                network_profile_id: "np-portal".to_owned(),
                network_label: None,
                fast: true,
                backup_configured: false,
                extra_notes: vec!["Мобильная сеть: возможен лимит трафика".to_owned()],
            },
            UNIX_EPOCH + Duration::from_millis(1_798_365_600_000),
            Duration::from_secs(5),
            |spec| {
                let class = if spec.id == "yandex-web" {
                    BlockerClass::CaptivePortal
                } else if spec.id == "instagram-web" {
                    BlockerClass::GeoOrAuth
                } else {
                    BlockerClass::SniTimeout
                };
                Ok(fixture_report(class, None))
            },
            |_, _| {},
        );
        assert_eq!(report.summary.other, 1);
        assert_eq!(report.summary.geo, 1);
        assert!(report
            .recommendations
            .iter()
            .any(|item| item.contains("captive portal")));
        assert!(report
            .recommendations
            .iter()
            .any(|item| item.contains("гео/авторизация")));
        assert!(report
            .notes
            .iter()
            .any(|note| note.contains("Мобильная сеть")));
        assert_eq!(report.summary.total, specs.len());
    }

    #[test]
    fn budget_exhaustion_and_errors_are_reported_honestly() {
        let specs = small_specs();
        let report = run_passport(
            &specs,
            &PassportScanContext {
                network_profile_id: "bad id / path".to_owned(),
                network_label: None,
                fast: false,
                backup_configured: true,
                extra_notes: Vec::new(),
            },
            UNIX_EPOCH + Duration::from_millis(1_000),
            Duration::ZERO,
            |_| Ok(fixture_report(BlockerClass::OkDirect, None)),
            |_, _| {},
        );
        assert_eq!(report.network_profile_id, PASSPORT_UNKNOWN_NETWORK_ID);
        assert_eq!(report.summary.total, specs.len());
        assert_eq!(report.summary.other, specs.len());
        assert!(report
            .targets
            .iter()
            .all(|target| target.blocker == BlockerClass::Unknown
                && target.note_ru.contains("Не проверено")));
        assert!(report
            .notes
            .iter()
            .any(|note| note.contains("не проверено целей")));
        assert!(report
            .notes
            .iter()
            .any(|note| note.contains("Профиль сети не определён")));

        let error_report = run_passport(
            &specs,
            &PassportScanContext::default(),
            UNIX_EPOCH,
            Duration::from_secs(5),
            |_| Err("секрет token=abcd1234 не должен попасть".to_owned()),
            |_, _| {},
        );
        assert_eq!(error_report.summary.other, specs.len());
        assert!(error_report
            .targets
            .iter()
            .all(|target| target.note_ru.contains("Ошибка диагностики")));
        let text = serde_json::to_string(&error_report).unwrap();
        assert!(!text.contains("token=abcd1234"));
        assert!(error_report
            .notes
            .iter()
            .any(|note| note.contains("Не удалось выполнить диагностику")));
    }

    #[test]
    fn report_size_is_bounded_and_progress_is_monotonic() {
        let custom: Vec<PassportCustomTarget> = (1..=150)
            .map(|index| PassportCustomTarget {
                id: format!("custom-{index}"),
                name: format!(
                    "Очень длинное название цели номер {index} {}",
                    "x".repeat(40)
                ),
                domain: format!("target-{index}.example.com"),
            })
            .collect();
        let specs = build_catalog(&[], &custom, true, false);
        assert_eq!(specs.len(), 150);
        let mut progress = Vec::new();
        let report = run_passport(
            &specs,
            &PassportScanContext {
                network_profile_id: "np-big".to_owned(),
                network_label: Some("Большая сеть".to_owned()),
                fast: false,
                backup_configured: true,
                extra_notes: Vec::new(),
            },
            UNIX_EPOCH,
            Duration::from_secs(30),
            |spec| {
                Ok(fixture_report(
                    if spec.id.ends_with('7') {
                        BlockerClass::SniReset
                    } else {
                        BlockerClass::OkDirect
                    },
                    Some(25),
                ))
            },
            |done, total| progress.push((done, total)),
        );
        assert!(serialized_len(&report) <= MAX_PASSPORT_REPORT_BYTES);
        assert_eq!(progress.first(), Some(&(0, specs.len())));
        assert_eq!(progress.last(), Some(&(specs.len(), specs.len())));
        assert!(progress.windows(2).all(|pair| pair[1].0 >= pair[0].0));
        assert_eq!(report.summary.total, report.targets.len());
        assert_eq!(
            report.summary.direct_ok + report.summary.dpi_bypass + report.summary.other,
            report.summary.total
        );
        let txt = perehod_common::render_passport_txt(&report);
        assert!(txt.contains("Паспорт сети Perehod"));
        assert!(!txt.contains("token"));
    }

    #[test]
    fn diagnose_limits_are_shorter_in_fast_mode() {
        let fast = diagnose_limits(true);
        let full = diagnose_limits(false);
        assert!(fast.total_budget < full.total_budget);
        assert!(fast.http_timeout < full.http_timeout);
        assert!(fast.tcp_timeout < full.tcp_timeout);
        assert!(passport_budget(true) <= Duration::from_secs(45));
        assert!(passport_budget(false) <= Duration::from_secs(115));
    }
}
