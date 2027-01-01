//! Библиотека фрагментов правил (`assets/seed/fragments/*.json`) и её загрузчик.
//!
//! Фрагмент ([`FragmentDef`]) содержит метаданные (название, описание,
//! происхождение, приоритет, теги) и фильтры в формате [`FilterSpec`] схемы v2.
//! Для валидации фрагмент превращается в синтетический [`StrategyProfile`] с
//! capture, равным объединению портов фильтров, и проверяется тем же
//! валидатором/компилятором, что и обычные профили (без `raw_args`, `ipset` и
//! protected-доменов). Дополнительно проверяются уникальность `id`, лимиты и
//! обязательные непустые метаданные.

use std::collections::BTreeSet;
use std::fs;
use std::path::Path;

use perehod_common::{
    CaptureSpec, FragmentDef, PortSpec, Protocol, StrategyProfile, FRAGMENT_SCHEMA_VERSION,
    MAX_FRAGMENTS, MAX_FRAGMENT_DESCRIPTION_CHARS, MAX_FRAGMENT_FILTERS,
    MAX_FRAGMENT_PROVENANCE_CHARS, MAX_FRAGMENT_TAGS, MAX_FRAGMENT_TAG_CHARS,
    MAX_FRAGMENT_TITLE_CHARS,
};
use thiserror::Error;

use crate::dpi::{
    canonical_ports, compile, validate_with_stem, ProfileError, ValidationContext,
    REPRESENTATIVE_ENGINE_ROOT,
};

/// Ошибки загрузки и валидации фрагментов (сообщения по-русски).
#[derive(Debug, Error)]
pub enum FragmentError {
    /// Не удалось прочитать каталог фрагментов.
    #[error("не удалось прочитать каталог фрагментов «{path}»: {source}")]
    ReadDir {
        /// Путь каталога.
        path: String,
        /// Ошибка ввода-вывода.
        #[source]
        source: std::io::Error,
    },
    /// Не удалось прочитать файл фрагмента.
    #[error("не удалось прочитать файл фрагмента «{path}»: {source}")]
    ReadFile {
        /// Путь файла.
        path: String,
        /// Ошибка ввода-вывода.
        #[source]
        source: std::io::Error,
    },
    /// Ошибка разбора JSON.
    #[error("фрагмент «{file}»: ошибка разбора JSON: {source}")]
    Parse {
        /// Имя файла/идентификатор.
        file: String,
        /// Ошибка serde.
        #[source]
        source: serde_json::Error,
    },
    /// Нарушение правил схемы/метаданных фрагмента.
    #[error("фрагмент «{file}»: {reason}")]
    Invalid {
        /// Имя файла/идентификатор.
        file: String,
        /// Причина по-русски.
        reason: String,
    },
    /// Фрагмент не прошёл валидацию профиля/компилятора.
    #[error("фрагмент «{file}»: {source}")]
    Profile {
        /// Имя файла/идентификатор.
        file: String,
        /// Ошибка валидатора/компилятора.
        #[source]
        source: Box<ProfileError>,
    },
    /// Дублирующийся `id` фрагмента.
    #[error("дублирующийся id фрагмента «{id}»")]
    DuplicateId {
        /// Повторяющийся идентификатор.
        id: String,
    },
    /// Слишком много фрагментов.
    #[error("слишком много фрагментов: {count} (лимит {max})")]
    TooManyFragments {
        /// Фактическое число.
        count: usize,
        /// Лимит.
        max: usize,
    },
}

/// Файлы встроенных seed-фрагментов (`include_str!`, порядок детерминирован).
const SEED_FRAGMENT_SOURCES: &[(&str, &str)] = &[
    (
        "discord-media-fakedsplit",
        include_str!("../../../assets/seed/fragments/discord-media-fakedsplit.json"),
    ),
    (
        "discord-media-fake-tls",
        include_str!("../../../assets/seed/fragments/discord-media-fake-tls.json"),
    ),
    (
        "discord-media-multisplit",
        include_str!("../../../assets/seed/fragments/discord-media-multisplit.json"),
    ),
    (
        "discord-voice-basic",
        include_str!("../../../assets/seed/fragments/discord-voice-basic.json"),
    ),
    (
        "discord-voice-quic-google2",
        include_str!("../../../assets/seed/fragments/discord-voice-quic-google2.json"),
    ),
    (
        "general-tls-fakedsplit-alt",
        include_str!("../../../assets/seed/fragments/general-tls-fakedsplit-alt.json"),
    ),
    (
        "general-tls-fake-tls-alt3",
        include_str!("../../../assets/seed/fragments/general-tls-fake-tls-alt3.json"),
    ),
    (
        "general-tls-ozon-tcp-md5",
        include_str!("../../../assets/seed/fragments/general-tls-ozon-tcp-md5.json"),
    ),
    (
        "general-ipv6-tls-fake",
        include_str!("../../../assets/seed/fragments/general-ipv6-tls-fake.json"),
    ),
    (
        "general-tls-simple-fake",
        include_str!("../../../assets/seed/fragments/general-tls-simple-fake.json"),
    ),
    (
        "general-tls-stun2-alt",
        include_str!("../../../assets/seed/fragments/general-tls-stun2-alt.json"),
    ),
    (
        "general-tls-zero4-multidisorder",
        include_str!("../../../assets/seed/fragments/general-tls-zero4-multidisorder.json"),
    ),
    (
        "googlevideo-alt13",
        include_str!("../../../assets/seed/fragments/googlevideo-alt13.json"),
    ),
    (
        "quic-general-alt",
        include_str!("../../../assets/seed/fragments/quic-general-alt.json"),
    ),
    (
        "quic-general-google",
        include_str!("../../../assets/seed/fragments/quic-general-google.json"),
    ),
    (
        "quic-general-rutube-upgrade",
        include_str!("../../../assets/seed/fragments/quic-general-rutube-upgrade.json"),
    ),
    (
        "quic-general-udplen-zero4",
        include_str!("../../../assets/seed/fragments/quic-general-udplen-zero4.json"),
    ),
    (
        "youtube-alt14-multidisorder",
        include_str!("../../../assets/seed/fragments/youtube-alt14-multidisorder.json"),
    ),
    (
        "youtube-faketls-auto-alt4",
        include_str!("../../../assets/seed/fragments/youtube-faketls-auto-alt4.json"),
    ),
    (
        "youtube-hostfakesplit-alt13-midhost",
        include_str!("../../../assets/seed/fragments/youtube-hostfakesplit-alt13-midhost.json"),
    ),
    (
        "youtube-multisplit-alt2",
        include_str!("../../../assets/seed/fragments/youtube-multisplit-alt2.json"),
    ),
    (
        "youtube-tls-faketls-auto-alt3",
        include_str!("../../../assets/seed/fragments/youtube-tls-faketls-auto-alt3.json"),
    ),
    (
        "youtube-tls-zero-multidisorder",
        include_str!("../../../assets/seed/fragments/youtube-tls-zero-multidisorder.json"),
    ),
    (
        "discord-media-zero4-multidisorder",
        include_str!("../../../assets/seed/fragments/discord-media-zero4-multidisorder.json"),
    ),
    (
        "general-tls-multisplit-alt2",
        include_str!("../../../assets/seed/fragments/general-tls-multisplit-alt2.json"),
    ),
    (
        "general-tls-multisplit-simple",
        include_str!("../../../assets/seed/fragments/general-tls-multisplit-simple.json"),
    ),
    (
        "general-tls-simple-fake-alt",
        include_str!("../../../assets/seed/fragments/general-tls-simple-fake-alt.json"),
    ),
    (
        "youtube-fakedsplit-faketls-auto-alt",
        include_str!("../../../assets/seed/fragments/youtube-fakedsplit-faketls-auto-alt.json"),
    ),
    (
        "youtube-faketls-hostfakesplit-alt3",
        include_str!("../../../assets/seed/fragments/youtube-faketls-hostfakesplit-alt3.json"),
    ),
    (
        "youtube-tcp-seq-simple-fake-alt",
        include_str!("../../../assets/seed/fragments/youtube-tcp-seq-simple-fake-alt.json"),
    ),
    (
        "youtube-ipv6-tls-fake",
        include_str!("../../../assets/seed/fragments/youtube-ipv6-tls-fake.json"),
    ),
    (
        "youtube-tls-multisplit-pos1",
        include_str!("../../../assets/seed/fragments/youtube-tls-multisplit-pos1.json"),
    ),
];

/// Строит синтетический `StrategyProfile` из фрагмента (capture — объединение
/// портов фильтров; `schema_version = 2`; без `app_filter` и `raw_args`).
pub fn fragment_to_profile(fragment: &FragmentDef) -> StrategyProfile {
    let mut tcp_ports: Vec<PortSpec> = Vec::new();
    let mut udp_ports: Vec<PortSpec> = Vec::new();
    for filter in &fragment.filters {
        match filter.proto {
            Protocol::Tcp => tcp_ports.extend(filter.ports.iter().copied()),
            Protocol::Udp => udp_ports.extend(filter.ports.iter().copied()),
        }
    }
    StrategyProfile {
        id: fragment.id.clone(),
        engine: "winws2".to_owned(),
        title: fragment.title.clone(),
        for_services: fragment.for_services.clone(),
        isp_hints: Vec::new(),
        capture: CaptureSpec {
            tcp_out: canonical_ports(&tcp_ports),
            udp_out: canonical_ports(&udp_ports),
        },
        filters: fragment.filters.clone(),
        raw_args: None,
        schema_version: 2,
        app_filter: None,
    }
}

/// Валидирует фрагмент против [`ValidationContext`] (списки движка и protected).
pub fn validate_fragment(
    fragment: &FragmentDef,
    ctx: &ValidationContext<'_>,
) -> Result<(), FragmentError> {
    validate_fragment_inner(fragment, None, Some(ctx))
}

fn validate_fragment_inner(
    fragment: &FragmentDef,
    file_stem: Option<&str>,
    ctx: Option<&ValidationContext<'_>>,
) -> Result<(), FragmentError> {
    let file = file_stem.unwrap_or(fragment.id.as_str()).to_owned();
    if fragment.schema_version != FRAGMENT_SCHEMA_VERSION {
        return Err(invalid(
            &file,
            format!(
                "версия схемы {} не поддерживается (ожидается {FRAGMENT_SCHEMA_VERSION})",
                fragment.schema_version
            ),
        ));
    }
    if !is_valid_fragment_id(&fragment.id) {
        return Err(invalid(
            &file,
            format!(
                "некорректный id «{}»: допустимы только [a-z0-9-]+",
                fragment.id
            ),
        ));
    }
    if let Some(stem) = file_stem {
        if fragment.id != stem {
            return Err(invalid(
                &file,
                format!("id «{}» не совпадает с именем файла «{stem}»", fragment.id),
            ));
        }
    }
    check_text_field(&file, "title", &fragment.title, MAX_FRAGMENT_TITLE_CHARS)?;
    check_text_field(
        &file,
        "description",
        &fragment.description,
        MAX_FRAGMENT_DESCRIPTION_CHARS,
    )?;
    check_text_field(
        &file,
        "provenance",
        &fragment.provenance,
        MAX_FRAGMENT_PROVENANCE_CHARS,
    )?;
    validate_tags(&file, &fragment.tags)?;
    if fragment.filters.is_empty() {
        return Err(invalid(&file, "фрагмент не содержит фильтров".to_owned()));
    }
    if fragment.filters.len() > MAX_FRAGMENT_FILTERS {
        return Err(invalid(
            &file,
            format!(
                "слишком много фильтров: {} (лимит {MAX_FRAGMENT_FILTERS})",
                fragment.filters.len()
            ),
        ));
    }
    let profile = fragment_to_profile(fragment);
    let result = match ctx {
        Some(ctx) => validate_with_stem(&profile, &fragment.id, ctx),
        None => compile(&profile, Path::new(REPRESENTATIVE_ENGINE_ROOT), None).map(|_| ()),
    };
    result.map_err(|source| FragmentError::Profile {
        file,
        source: Box::new(source),
    })
}

fn invalid(file: &str, reason: String) -> FragmentError {
    FragmentError::Invalid {
        file: file.to_owned(),
        reason,
    }
}

fn is_valid_fragment_id(id: &str) -> bool {
    !id.is_empty()
        && id
            .chars()
            .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '-')
}

fn check_text_field(
    file: &str,
    field: &str,
    value: &str,
    max_chars: usize,
) -> Result<(), FragmentError> {
    if value.trim().is_empty() {
        return Err(invalid(file, format!("поле {field} не может быть пустым")));
    }
    if value.chars().count() > max_chars {
        return Err(invalid(
            file,
            format!(
                "поле {field} длиннее {max_chars} символов ({})",
                value.chars().count()
            ),
        ));
    }
    Ok(())
}

fn validate_tags(file: &str, tags: &[String]) -> Result<(), FragmentError> {
    if tags.is_empty() {
        return Err(invalid(
            file,
            "список тегов не может быть пустым".to_owned(),
        ));
    }
    if tags.len() > MAX_FRAGMENT_TAGS {
        return Err(invalid(
            file,
            format!(
                "слишком много тегов: {} (лимит {MAX_FRAGMENT_TAGS})",
                tags.len()
            ),
        ));
    }
    let mut seen = BTreeSet::new();
    for tag in tags {
        let valid = !tag.is_empty()
            && tag.chars().count() <= MAX_FRAGMENT_TAG_CHARS
            && tag
                .chars()
                .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '-');
        if !valid {
            return Err(invalid(
                file,
                format!(
                    "недопустимый тег «{tag}»: ожидается [a-z0-9-]{{1,{MAX_FRAGMENT_TAG_CHARS}}}"
                ),
            ));
        }
        if !seen.insert(tag.as_str()) {
            return Err(invalid(file, format!("дублирующийся тег «{tag}»")));
        }
    }
    Ok(())
}

/// Загружает и валидирует все `*.json`-фрагменты из каталога `dir`.
///
/// Файлы обрабатываются в лексикографическом порядке имён. Любой битый
/// фрагмент, дублирующийся `id` или превышение лимита возвращают ошибку с
/// русским описанием (строгий режим).
pub fn load_fragments_dir(
    dir: &Path,
    ctx: &ValidationContext<'_>,
) -> Result<Vec<FragmentDef>, FragmentError> {
    let entries = fs::read_dir(dir).map_err(|source| FragmentError::ReadDir {
        path: dir.display().to_string(),
        source,
    })?;
    let mut paths = Vec::new();
    for entry in entries {
        let entry = entry.map_err(|source| FragmentError::ReadDir {
            path: dir.display().to_string(),
            source,
        })?;
        let path = entry.path();
        if path.extension().and_then(|ext| ext.to_str()) == Some("json") {
            paths.push(path);
        }
    }
    paths.sort_by(|a, b| a.file_name().cmp(&b.file_name()));
    if paths.len() > MAX_FRAGMENTS {
        return Err(FragmentError::TooManyFragments {
            count: paths.len(),
            max: MAX_FRAGMENTS,
        });
    }
    let mut seen = BTreeSet::new();
    let mut fragments = Vec::with_capacity(paths.len());
    for path in paths {
        let file = path
            .file_name()
            .and_then(|name| name.to_str())
            .unwrap_or("<файл>")
            .to_owned();
        let text = fs::read_to_string(&path).map_err(|source| FragmentError::ReadFile {
            path: path.display().to_string(),
            source,
        })?;
        let fragment: FragmentDef =
            serde_json::from_str(&text).map_err(|source| FragmentError::Parse {
                file: file.clone(),
                source,
            })?;
        let stem = path
            .file_stem()
            .and_then(|stem| stem.to_str())
            .unwrap_or_default();
        validate_fragment_inner(&fragment, Some(stem), Some(ctx))?;
        if !seen.insert(fragment.id.clone()) {
            return Err(FragmentError::DuplicateId {
                id: fragment.id.clone(),
            });
        }
        fragments.push(fragment);
    }
    Ok(fragments)
}

/// Встроенные seed-фрагменты (`include_str!` из `assets/seed/fragments/*.json`).
///
/// Разбирает и валидирует все фрагменты структурно (без проверки наличия файлов
/// списков на диске — это делает [`validate_fragment`]/[`load_fragments_dir`] с
/// [`ValidationContext`]). Возвращает `Err` при первом битом фрагменте/дубле `id`.
pub fn seed_fragments() -> Result<Vec<FragmentDef>, FragmentError> {
    if SEED_FRAGMENT_SOURCES.len() > MAX_FRAGMENTS {
        return Err(FragmentError::TooManyFragments {
            count: SEED_FRAGMENT_SOURCES.len(),
            max: MAX_FRAGMENTS,
        });
    }
    parse_fragment_sources(SEED_FRAGMENT_SOURCES)
}

fn parse_fragment_sources(sources: &[(&str, &str)]) -> Result<Vec<FragmentDef>, FragmentError> {
    if sources.len() > MAX_FRAGMENTS {
        return Err(FragmentError::TooManyFragments {
            count: sources.len(),
            max: MAX_FRAGMENTS,
        });
    }
    let mut seen = BTreeSet::new();
    let mut fragments = Vec::with_capacity(sources.len());
    for (stem, text) in sources {
        let fragment: FragmentDef =
            serde_json::from_str(text).map_err(|source| FragmentError::Parse {
                file: (*stem).to_owned(),
                source,
            })?;
        validate_fragment_inner(&fragment, Some(stem), None)?;
        if !seen.insert(fragment.id.clone()) {
            return Err(FragmentError::DuplicateId {
                id: fragment.id.clone(),
            });
        }
        fragments.push(fragment);
    }
    Ok(fragments)
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn minimal_fragment(id: &str) -> String {
        let value = json!({
            "schema_version": 2,
            "id": id,
            "title": "Тестовый фрагмент",
            "description": "Описание тестового фрагмента",
            "provenance": "unit-test",
            "priority": "normal",
            "tags": ["general"],
            "for_services": ["general"],
            "filters": [{
                "proto": "tcp",
                "ports": [443],
                "hostlist": ["lists/list-general.txt"],
                "hostlist_domains": null,
                "hostlist_exclude": ["lists/list-exclude.txt"],
                "filter_l7": null,
                "ipset": null,
                "payload": ["tls_client_hello"],
                "desync": [{"type": "fake", "opts": {"blob": "tls_google"}}]
            }]
        });
        serde_json::to_string(&value).unwrap()
    }

    #[test]
    fn parse_fragment_sources_rejects_duplicate_ids() {
        let first = minimal_fragment("dup");
        let same_stem = [("dup", first.as_str()), ("dup", first.as_str())];
        let err = parse_fragment_sources(&same_stem).unwrap_err();
        assert!(
            matches!(err, FragmentError::DuplicateId { ref id } if id == "dup"),
            "{err}"
        );
    }

    #[test]
    fn parse_fragment_sources_accepts_valid_and_rejects_broken() {
        let valid = minimal_fragment("valid");
        let ok = parse_fragment_sources(&[("valid", valid.as_str())]).unwrap();
        assert_eq!(ok.len(), 1);

        let err = parse_fragment_sources(&[("bad", "{oops")]).unwrap_err();
        assert!(matches!(err, FragmentError::Parse { .. }), "{err}");
        assert!(err.to_string().contains("ошибка разбора JSON"));

        let bad_blob = minimal_fragment("bad-blob").replace("tls_google", "not_a_blob");
        let err = parse_fragment_sources(&[("bad-blob", bad_blob.as_str())]).unwrap_err();
        assert!(matches!(err, FragmentError::Profile { .. }), "{err}");
    }
}
