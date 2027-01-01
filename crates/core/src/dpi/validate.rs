use std::path::Path;

use perehod_common::{
    AppFilter, FilterL7, FilterSpec, PayloadType, PortSpec, Protocol, StrategyProfile,
    PROFILE_MAX_FILTERS,
};
use serde_json::Value;

use super::{
    canonical_ports, format_ports, validate_list_path_syntax, CompiledCommand, ProfileError,
    ValidationContext, APP_FILTER_MAX_PROCESSES, BLOB_NAMES, DESYNC_TYPES, LIST_EXCLUDE_PATH,
    OPTS_KEYS, PROTECTED_DOMAINS, REPRESENTATIVE_ENGINE_ROOT,
};
use perehod_common::ARGV_MAX_LEN;

pub(crate) fn validate_inner(
    profile: &StrategyProfile,
    ctx: Option<&ValidationContext<'_>>,
) -> Result<(), ProfileError> {
    validate_header(profile)?;
    if profile.filters.is_empty() {
        return Err(ProfileError::NoFilters);
    }
    if let Some(app) = &profile.app_filter {
        validate_app_filter(app)?;
    }
    let preambles = profile
        .app_filter
        .as_ref()
        .map(app_filter_preamble_count)
        .unwrap_or(0);
    let total_profiles = profile.filters.len().saturating_add(preambles);
    if profile.filters.len() > PROFILE_MAX_FILTERS || total_profiles > PROFILE_MAX_FILTERS {
        return Err(ProfileError::TooManyFilters {
            count: total_profiles.max(profile.filters.len()),
            max: PROFILE_MAX_FILTERS,
        });
    }
    validate_ports_and_capture(profile)?;

    for (offset, filter) in profile.filters.iter().enumerate() {
        validate_filter(filter, offset + 1, ctx)?;
    }

    // Проверяем длину будущего argv с представительным корнем движка: в `validate`
    // реальный путь установки неизвестен (компилятор затем проверит фактический).
    let command =
        super::compile::compile_unchecked(profile, Path::new(REPRESENTATIVE_ENGINE_ROOT))?;
    check_argv_length(&command)
}

fn validate_header(profile: &StrategyProfile) -> Result<(), ProfileError> {
    if !matches!(profile.schema_version, 1 | 2) {
        return Err(ProfileError::UnsupportedSchemaVersion {
            version: profile.schema_version,
        });
    }
    if !is_valid_profile_id(&profile.id) {
        return Err(ProfileError::InvalidProfileId {
            id: profile.id.clone(),
        });
    }
    if profile.engine != "winws2" {
        return Err(ProfileError::UnsupportedEngine {
            engine: profile.engine.clone(),
        });
    }
    if profile.raw_args.is_some() {
        return Err(ProfileError::RawArgsForbidden);
    }
    if profile.for_services.is_empty() {
        return Err(ProfileError::EmptyForServices);
    }
    let services = perehod_common::seed_services();
    for service in &profile.for_services {
        if service != "general" && !services.iter().any(|s| s.id == *service) {
            return Err(ProfileError::UnknownService {
                service: service.clone(),
            });
        }
    }
    Ok(())
}

fn is_valid_profile_id(id: &str) -> bool {
    !id.is_empty()
        && id
            .chars()
            .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '-')
}

/// Число пустых преамбул, которое компилятор добавит для `app_filter`.
pub(crate) fn app_filter_preamble_count(app: &AppFilter) -> usize {
    match app.mode.as_str() {
        "only" => 2,
        _ => {
            if app.unknown.as_deref() == Some("skip") {
                2
            } else {
                1
            }
        }
    }
}

fn validate_app_filter(app: &AppFilter) -> Result<(), ProfileError> {
    let mode = match app.mode.as_str() {
        "exclude" | "only" => app.mode.as_str(),
        other => {
            return Err(ProfileError::InvalidAppFilter {
                reason: format!("режим «{other}» недопустим (ожидается exclude или only)"),
            });
        }
    };
    if let Some(unknown) = &app.unknown {
        if !matches!(unknown.as_str(), "skip" | "bypass") {
            return Err(ProfileError::InvalidAppFilter {
                reason: format!(
                    "значение unknown «{unknown}» недопустимо (ожидается skip или bypass)"
                ),
            });
        }
        if mode == "only" && unknown == "bypass" {
            return Err(ProfileError::InvalidAppFilter {
                reason: "режим only несовместим с unknown=bypass (неизвестный процесс не сопоставляется applist)".to_owned(),
            });
        }
    }
    if app.processes.is_empty() {
        return Err(ProfileError::InvalidAppFilter {
            reason: "список processes пуст".to_owned(),
        });
    }
    if app.processes.len() > APP_FILTER_MAX_PROCESSES {
        return Err(ProfileError::TooManyProcesses {
            count: app.processes.len(),
            max: APP_FILTER_MAX_PROCESSES,
        });
    }
    for process in &app.processes {
        if let Err(reason) = validate_process_name(process) {
            return Err(ProfileError::InvalidProcessName {
                process: process.clone(),
                reason,
            });
        }
    }
    Ok(())
}

/// Проверяет имя процесса: `[A-Za-z0-9._-]{1,64}\.exe` (без путей/пробелов/`:`).
fn validate_process_name(raw: &str) -> Result<(), &'static str> {
    if raw.is_empty() {
        return Err("пустое имя");
    }
    if raw.contains('/') || raw.contains('\\') || raw.contains(':') {
        return Err("пути и разделители запрещены");
    }
    if raw.chars().any(|c| c.is_whitespace() || c.is_control()) {
        return Err("пробелы и управляющие символы запрещены");
    }
    let lower = raw.to_ascii_lowercase();
    let Some(base) = lower.strip_suffix(".exe") else {
        return Err("требуется расширение .exe");
    };
    if base.is_empty() {
        return Err("пустое имя перед .exe");
    }
    if base.len() > 64 {
        return Err("имя до .exe длиннее 64 символов");
    }
    if base.contains("..") {
        return Err("«..» в имени запрещено");
    }
    if !base
        .chars()
        .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-'))
    {
        return Err("допустимы только символы [A-Za-z0-9._-]");
    }
    Ok(())
}

fn validate_ports_and_capture(profile: &StrategyProfile) -> Result<(), ProfileError> {
    for (location, ports) in [
        ("capture.tcp_out".to_owned(), &profile.capture.tcp_out),
        ("capture.udp_out".to_owned(), &profile.capture.udp_out),
    ] {
        validate_port_list(&location, ports)?;
    }
    for (offset, filter) in profile.filters.iter().enumerate() {
        let location = format!("фильтр #{}", offset + 1);
        if filter.ports.is_empty() {
            return Err(ProfileError::EmptyPorts { location });
        }
        validate_port_list(&location, &filter.ports)?;
    }

    let tcp_filters: Vec<PortSpec> = profile
        .filters
        .iter()
        .filter(|f| f.proto == Protocol::Tcp)
        .flat_map(|f| f.ports.iter().copied())
        .collect();
    let udp_filters: Vec<PortSpec> = profile
        .filters
        .iter()
        .filter(|f| f.proto == Protocol::Udp)
        .flat_map(|f| f.ports.iter().copied())
        .collect();

    for (proto, capture, filter_ports) in [
        (Protocol::Tcp, &profile.capture.tcp_out, &tcp_filters),
        (Protocol::Udp, &profile.capture.udp_out, &udp_filters),
    ] {
        let capture_norm = canonical_ports(capture);
        let filters_norm = canonical_ports(filter_ports);
        if capture_norm != filters_norm {
            return Err(ProfileError::CaptureMismatch {
                proto,
                capture: format_ports(&capture_norm),
                filters: format_ports(&filters_norm),
            });
        }
    }
    Ok(())
}

fn validate_port_list(location: &str, ports: &[PortSpec]) -> Result<(), ProfileError> {
    for port in ports {
        if !port.is_valid() {
            return Err(ProfileError::InvalidPort {
                location: location.to_owned(),
                port: *port,
            });
        }
    }
    Ok(())
}

fn validate_filter(
    filter: &FilterSpec,
    index: usize,
    ctx: Option<&ValidationContext<'_>>,
) -> Result<(), ProfileError> {
    if filter.ipset.is_some() {
        return Err(ProfileError::IpSetForbidden { index });
    }

    if let Some(hostlist) = &filter.hostlist {
        if hostlist.is_empty() {
            return Err(ProfileError::EmptyHostlist { index });
        }
        validate_list_paths(index, hostlist, ctx)?;
    }
    if let Some(excludes) = &filter.hostlist_exclude {
        if excludes.is_empty() {
            return Err(ProfileError::EmptyHostlistExclude { index });
        }
        validate_list_paths(index, excludes, ctx)?;
    }

    let protected: &[&str] = match ctx {
        Some(ctx) => ctx.protected_domains,
        None => PROTECTED_DOMAINS,
    };

    if let Some(domains) = &filter.hostlist_domains {
        if domains.is_empty() {
            return Err(ProfileError::EmptyHostlistDomains { index });
        }
        for raw in domains {
            let Some(domain) = normalize_domain(raw) else {
                return Err(ProfileError::InvalidDomain {
                    index,
                    domain: raw.clone(),
                });
            };
            if let Some(matched) = find_protected(&domain, protected) {
                return Err(ProfileError::ProtectedDomainInHostlistDomains {
                    index,
                    domain,
                    matched: matched.to_owned(),
                });
            }
        }
    }

    let has_hostlist = filter
        .hostlist
        .as_ref()
        .is_some_and(|items| !items.is_empty())
        || filter
            .hostlist_domains
            .as_ref()
            .is_some_and(|items| !items.is_empty());

    if !has_hostlist {
        if let Err(reason) = discord_voice_mismatch(filter) {
            if looks_like_discord_voice(filter) {
                return Err(ProfileError::InvalidDiscordVoice {
                    index,
                    reason: reason.to_owned(),
                });
            }
            return Err(ProfileError::FilterWithoutHostlist { index });
        }
    } else {
        let has_base_exclude = filter
            .hostlist_exclude
            .as_deref()
            .is_some_and(|items| items.iter().any(|path| path == LIST_EXCLUDE_PATH));
        if !has_base_exclude {
            return Err(ProfileError::MissingListExclude {
                index,
                expected: LIST_EXCLUDE_PATH,
            });
        }
        if let (Some(ctx), Some(hostlist)) = (ctx, &filter.hostlist) {
            for path in hostlist {
                let Some(lines) = ctx.list_contents.get(path) else {
                    continue;
                };
                for line in lines {
                    let Some(host) = extract_hostlist_domain(line) else {
                        continue;
                    };
                    if let Some(matched) = find_protected(&host, protected) {
                        return Err(ProfileError::ProtectedDomainInHostlistFile {
                            index,
                            path: path.clone(),
                            line: line.clone(),
                            domain: host,
                            matched: matched.to_owned(),
                        });
                    }
                }
            }
        }
    }

    if filter
        .filter_l7
        .as_ref()
        .is_some_and(|items| items.is_empty())
    {
        return Err(ProfileError::EmptyFilterL7 { index });
    }

    validate_payload(&filter.payload, format!("фильтр #{index}"))?;
    validate_ranges(filter, index)?;

    let l3 = match filter.l3.as_deref() {
        None | Some("any") => "any",
        Some("ipv4") => "ipv4",
        Some("ipv6") => "ipv6",
        Some(other) => {
            return Err(ProfileError::InvalidL3 {
                index,
                value: other.to_owned(),
            });
        }
    };

    if filter.desync.is_empty() {
        return Err(ProfileError::EmptyDesync { index });
    }
    for (offset, step) in filter.desync.iter().enumerate() {
        validate_step(step, index, offset + 1, l3)?;
    }
    Ok(())
}

fn validate_list_paths(
    index: usize,
    paths: &[String],
    ctx: Option<&ValidationContext<'_>>,
) -> Result<(), ProfileError> {
    for path in paths {
        if let Err(reason) = validate_list_path_syntax(path) {
            return Err(ProfileError::InvalidListPath {
                index,
                path: path.clone(),
                reason: reason.to_owned(),
            });
        }
        if let Some(ctx) = ctx {
            if !ctx.available_lists.contains(path) {
                return Err(ProfileError::ListNotFound {
                    index,
                    path: path.clone(),
                });
            }
        }
    }
    Ok(())
}

fn discord_voice_mismatch(filter: &FilterSpec) -> Result<(), &'static str> {
    let expected_ports = [PortSpec::range(19294, 19344), PortSpec::range(50000, 50100)];
    if filter.proto != Protocol::Udp {
        return Err("proto должен быть udp");
    }
    if filter.ports.as_slice() != expected_ports.as_slice() {
        return Err("порты должны быть ровно 19294-19344,50000-50100");
    }
    if filter.filter_l7.as_deref() != Some([FilterL7::Discord, FilterL7::Stun].as_slice()) {
        return Err("filter_l7 должен быть ровно [discord, stun]");
    }
    if filter.hostlist.is_some() || filter.hostlist_domains.is_some() {
        return Err("hostlist/hostlist_domains должны быть null");
    }
    if filter.hostlist_exclude.is_some() {
        return Err("hostlist_exclude должен быть null");
    }
    if filter.ipset.is_some() {
        return Err("ipset должен быть null");
    }
    if filter.payload.as_slice() != [PayloadType::DiscordIpDiscovery, PayloadType::Stun].as_slice()
    {
        return Err("payload должен быть ровно [discord_ip_discovery, stun]");
    }
    Ok(())
}

fn looks_like_discord_voice(filter: &FilterSpec) -> bool {
    filter.proto == Protocol::Udp
        && filter.filter_l7.as_ref().is_some_and(|items| {
            items
                .iter()
                .any(|item| matches!(item, FilterL7::Discord | FilterL7::Stun))
        })
}

fn validate_ranges(filter: &FilterSpec, index: usize) -> Result<(), ProfileError> {
    let location = format!("фильтр #{index}");
    if let Some(value) = &filter.out_range {
        validate_range_syntax(&location, "out_range", value)?;
    }
    if let Some(value) = &filter.in_range {
        validate_range_syntax(&location, "in_range", value)?;
    }
    Ok(())
}

fn validate_step(
    step: &perehod_common::DesyncStep,
    filter_index: usize,
    step_index: usize,
    l3: &str,
) -> Result<(), ProfileError> {
    let location = format!("фильтр #{filter_index}, шаг #{step_index}");
    if !DESYNC_TYPES.contains(&step.r#type.as_str()) {
        return Err(ProfileError::UnknownDesyncType {
            location,
            value: step.r#type.clone(),
        });
    }
    if let Some(payload) = &step.payload {
        validate_payload(payload, location.clone())?;
    }
    if let Some(value) = &step.out_range {
        validate_range_syntax(&location, "out_range", value)?;
    }
    if let Some(value) = &step.in_range {
        validate_range_syntax(&location, "in_range", value)?;
    }
    for (key, value) in step.opts.iter() {
        if !value.is_null() {
            if l3 == "ipv6" && matches!(key, "ip_id" | "ip_ttl") {
                return Err(ProfileError::IncompatibleOptWithL3 {
                    location: location.clone(),
                    key: key.to_owned(),
                    l3: l3.to_owned(),
                    reason: if key == "ip_id" {
                        "ip_id действует только на IPv4"
                    } else {
                        "ip_ttl действует только на IPv4"
                    },
                });
            }
            if l3 == "ipv4" && key == "ip6_ttl" {
                return Err(ProfileError::IncompatibleOptWithL3 {
                    location: location.clone(),
                    key: key.to_owned(),
                    l3: l3.to_owned(),
                    reason: "ip6_ttl действует только на IPv6",
                });
            }
        }
        validate_opt(&location, key, value)?;
    }
    Ok(())
}

fn validate_payload(payload: &[PayloadType], location: String) -> Result<(), ProfileError> {
    if payload.is_empty() {
        return Err(ProfileError::EmptyPayload { location });
    }
    if payload.contains(&PayloadType::All) {
        return Err(ProfileError::PayloadAllForbidden { location });
    }
    Ok(())
}

fn validate_range_syntax(
    location: &str,
    field: &'static str,
    value: &str,
) -> Result<(), ProfileError> {
    let valid = !value.is_empty()
        && value.chars().all(|c| {
            c.is_ascii_lowercase() || c.is_ascii_digit() || matches!(c, '+' | '-' | ':' | ',')
        });
    if !valid {
        return Err(ProfileError::InvalidRangeSyntax {
            location: location.to_owned(),
            field,
            value: value.to_owned(),
        });
    }
    Ok(())
}

fn validate_opt(location: &str, key: &str, value: &Value) -> Result<(), ProfileError> {
    if !OPTS_KEYS.contains(&key) {
        return Err(ProfileError::UnknownOptKey {
            location: location.to_owned(),
            key: key.to_owned(),
        });
    }
    if value.is_null() {
        return Ok(());
    }

    match key {
        "blob" | "seqovl_pattern" | "pattern" => {
            let Some(name) = value.as_str() else {
                return Err(invalid_opt(location, key, "ожидается строка"));
            };
            if !is_safe_opt_token(name) {
                return Err(invalid_opt(
                    location,
                    key,
                    "недопустимые символы в значении (запрещены : @ % # \" и пробелы)",
                ));
            }
            if !BLOB_NAMES.contains(&name) {
                return Err(ProfileError::UnknownBlob {
                    location: location.to_owned(),
                    key: key.to_owned(),
                    name: name.to_owned(),
                });
            }
            Ok(())
        }
        "host" => {
            let Some(host) = value.as_str() else {
                return Err(invalid_opt(location, key, "ожидается строка"));
            };
            if !is_valid_host(host) {
                return Err(invalid_opt(location, key, "ожидается хост [A-Za-z0-9.-]+"));
            }
            Ok(())
        }
        "tls_mod" => {
            let Some(text) = value.as_str() else {
                return Err(invalid_opt(location, key, "ожидается строка"));
            };
            validate_tls_mod(text).map_err(|reason| invalid_opt(location, key, reason))
        }
        "repeats" => validate_int_range(location, key, value, 1, 12),
        "seqovl" => validate_int_range(location, key, value, 1, 65_535),
        "min" | "max" => validate_int_range(location, key, value, 1, 65_535),
        "tcp_seq" | "tcp_ack" | "tcp_ts" | "increment" => {
            if value.as_i64().is_none() {
                return Err(invalid_opt(location, key, "ожидается целое число"));
            }
            Ok(())
        }
        "pos" => validate_pos(value).map_err(|reason| invalid_opt(location, key, reason)),
        "ip_id" => {
            let Some(text) = value.as_str() else {
                return Err(invalid_opt(location, key, "ожидается строка"));
            };
            if matches!(text, "seq" | "rnd" | "zero" | "none") {
                Ok(())
            } else {
                Err(invalid_opt(
                    location,
                    key,
                    "ожидается одно из seq|rnd|zero|none",
                ))
            }
        }
        "dir" => {
            let Some(text) = value.as_str() else {
                return Err(invalid_opt(location, key, "ожидается строка"));
            };
            if matches!(text, "in" | "out") {
                Ok(())
            } else {
                Err(invalid_opt(location, key, "ожидается in|out"))
            }
        }
        "nofake1" | "nofake2" | "nofake3" | "nofake4" | "tcp_ts_up" | "tcp_md5" => {
            if value.is_boolean() {
                Ok(())
            } else {
                Err(invalid_opt(location, key, "ожидается boolean"))
            }
        }
        "ip_ttl" | "ip6_ttl" => validate_int_range(location, key, value, 1, 255),
        "midhost" => {
            validate_pos_scalar(value).map_err(|reason| invalid_opt(location, key, reason))
        }
        _ => Err(ProfileError::UnknownOptKey {
            location: location.to_owned(),
            key: key.to_owned(),
        }),
    }
}

pub(crate) fn invalid_opt(location: &str, key: &str, reason: &str) -> ProfileError {
    ProfileError::InvalidOptValue {
        location: location.to_owned(),
        key: key.to_owned(),
        reason: reason.to_owned(),
    }
}

fn validate_int_range(
    location: &str,
    key: &str,
    value: &Value,
    min: i64,
    max: i64,
) -> Result<(), ProfileError> {
    let Some(number) = value.as_i64() else {
        return Err(invalid_opt(location, key, "ожидается целое число"));
    };
    if number < min || number > max {
        return Err(ProfileError::OptOutOfRange {
            location: location.to_owned(),
            key: key.to_owned(),
            value: number,
            min,
            max,
        });
    }
    Ok(())
}

/// Проверяет, что строка безопасна для `lua-desync` (без `:` `@` `%` `#` `"`, пробелов и
/// перевода строки); допустимы `[A-Za-z0-9_.+-]`.
fn is_safe_opt_token(text: &str) -> bool {
    !text.is_empty()
        && text
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '.' | '+' | '-'))
}

fn is_valid_host(host: &str) -> bool {
    !host.is_empty()
        && host
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '.' || c == '-')
}

fn validate_tls_mod(text: &str) -> Result<(), &'static str> {
    if text.is_empty() {
        return Err("пустое значение tls_mod");
    }
    if !text
        .chars()
        .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '-' | ',' | '='))
    {
        return Err("недопустимые символы в tls_mod (разрешены буквы, цифры, . - , =)");
    }
    for token in text.split(',') {
        if token.is_empty() {
            return Err("пустой токен tls_mod");
        }
        if matches!(token, "rnd" | "dupsid") {
            continue;
        }
        if let Some(host) = token.strip_prefix("sni=") {
            if is_valid_host(host) {
                continue;
            }
            return Err("некорректный sni-хост в tls_mod");
        }
        return Err("неизвестный модификатор tls_mod");
    }
    Ok(())
}

fn validate_pos(value: &Value) -> Result<(), &'static str> {
    match value {
        Value::Array(items) => {
            if items.is_empty() {
                return Err("пустой список pos");
            }
            for item in items {
                validate_pos_scalar(item)?;
            }
            Ok(())
        }
        _ => validate_pos_scalar(value),
    }
}

fn validate_pos_scalar(value: &Value) -> Result<(), &'static str> {
    match value {
        Value::Number(_) => match value.as_i64() {
            Some(number) if number >= 0 => Ok(()),
            Some(_) => Err("позиция pos должна быть неотрицательным целым"),
            None => Err("позиция pos должна быть целым числом"),
        },
        Value::String(text) => {
            if is_valid_pos_marker(text) {
                Ok(())
            } else {
                Err("недопустимый маркер pos")
            }
        }
        _ => Err("ожидается число или маркер pos"),
    }
}

fn is_valid_pos_marker(text: &str) -> bool {
    match text {
        "host" | "endhost" | "midhost" | "midsld" | "sld" => return true,
        _ => {}
    }
    if let Some(rest) = text.strip_prefix("sld+") {
        return is_valid_pos_offset(rest);
    }
    if let Some(rest) = text.strip_prefix("endhost-") {
        return is_valid_pos_offset(rest);
    }
    if let Some(rest) = text.strip_prefix("midsld+") {
        return is_valid_pos_offset(rest);
    }
    if let Some(rest) = text.strip_prefix("midsld-") {
        return is_valid_pos_offset(rest);
    }
    false
}

fn is_valid_pos_offset(text: &str) -> bool {
    !text.is_empty()
        && text.chars().all(|c| c.is_ascii_digit())
        && text.parse::<u32>().is_ok_and(|value| value <= 64)
}

fn normalize_domain(raw: &str) -> Option<String> {
    let stripped = raw.strip_prefix('^').unwrap_or(raw);
    if stripped.is_empty() || stripped.contains("..") {
        return None;
    }
    if !stripped
        .chars()
        .all(|c| c.is_ascii_alphanumeric() || c == '.' || c == '-')
    {
        return None;
    }
    let normalized = stripped.trim_end_matches('.').to_ascii_lowercase();
    if normalized.is_empty() {
        None
    } else {
        Some(normalized)
    }
}

fn extract_hostlist_domain(raw: &str) -> Option<String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.starts_with('#') || trimmed.starts_with('!') {
        return None;
    }
    let without_anchor = trimmed.strip_prefix('^').unwrap_or(trimmed).trim();
    if without_anchor.is_empty() {
        return None;
    }
    let after_scheme = match without_anchor.find("://") {
        Some(pos) => &without_anchor[pos + 3..],
        None => without_anchor,
    };
    let authority = after_scheme
        .split(['/', '\\', ' ', '\t'])
        .next()
        .unwrap_or("");
    let host_port = authority.rsplit('@').next().unwrap_or(authority);
    let host = host_port.split(':').next().unwrap_or(host_port);
    let host = host.trim_end_matches('.').to_ascii_lowercase();
    if host.is_empty() {
        None
    } else {
        Some(host)
    }
}

fn find_protected<'a>(entry: &str, protected: &'a [&str]) -> Option<&'a str> {
    protected.iter().copied().find(|prohibited| {
        let prohibited = prohibited.to_ascii_lowercase();
        domain_covers(entry, &prohibited)
    })
}

fn domain_covers(entry: &str, protected: &str) -> bool {
    if entry.is_empty() || protected.is_empty() {
        return false;
    }
    if let Some(rest) = entry.strip_prefix("*.") {
        return protected == rest || protected.ends_with(&format!(".{rest}"));
    }
    if let Some(base) = entry.strip_suffix(".*") {
        return protected == base || protected.starts_with(&format!("{base}."));
    }
    protected == entry
        || protected.ends_with(&format!(".{entry}"))
        || entry.ends_with(&format!(".{protected}"))
}

pub(crate) fn check_argv_length(command: &CompiledCommand) -> Result<(), ProfileError> {
    let len = argv_char_length(command);
    if len > ARGV_MAX_LEN {
        return Err(ProfileError::ArgvTooLong {
            len,
            max: ARGV_MAX_LEN,
        });
    }
    Ok(())
}

fn argv_char_length(command: &CompiledCommand) -> usize {
    let mut len = super::path_display(&command.program).chars().count();
    for arg in &command.args {
        len = len.saturating_add(1).saturating_add(arg.chars().count());
    }
    len
}
