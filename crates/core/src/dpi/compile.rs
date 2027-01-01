use std::collections::BTreeSet;
use std::path::{Path, PathBuf};

use perehod_common::{AppFilter, DesyncStep, FilterSpec, Protocol, StrategyProfile};
use serde_json::Value;

use super::{
    canonical_ports, format_canonical_ports, format_payload, format_ports, path_display,
    validate_list_path_syntax, CompiledCommand, ProfileError, PROTECTED_EXCLUDE_PATH,
};

/// Компилирует профиль в argv без проверки длины (вызывается после валидации).
pub(crate) fn compile_unchecked(
    profile: &StrategyProfile,
    engine_root: &Path,
) -> Result<CompiledCommand, ProfileError> {
    let bin_dir = engine_root.join("bin");
    let program = bin_dir.join("winws2.exe");
    let mut args: Vec<String> = Vec::new();

    let tcp_union = canonical_ports(&profile.capture.tcp_out);
    if !tcp_union.is_empty() {
        args.push(format!(
            "--wf-tcp-out={}",
            format_canonical_ports(&tcp_union)
        ));
    }
    let udp_union = canonical_ports(&profile.capture.udp_out);
    if !udp_union.is_empty() {
        args.push(format!(
            "--wf-udp-out={}",
            format_canonical_ports(&udp_union)
        ));
    }

    if let Some(app) = &profile.app_filter {
        args.push(format_applist(app)?);
    }

    if uses_blob(profile, "zero4") {
        args.push("--blob=zero4:0x00000000".to_owned());
    }

    for lua in ["blobs.lua", "zapret-lib.lua", "zapret-antidpi.lua"] {
        let path = engine_root.join("lua").join(lua);
        args.push(format!("--lua-init=@{}", path_display(&path)));
    }
    if uses_quic_upgrade(profile) {
        let path = engine_root.join("lua").join("quic-upgrade.lua");
        args.push(format!("--lua-init=@{}", path_display(&path)));
    }
    if uses_blob(profile, "zero256") {
        args.push("--lua-init=zero256=string.rep(string.char(0),256)".to_owned());
    }

    if let Some(app) = &profile.app_filter {
        compile_app_filter_preambles(&profile.id, app, &mut args)?;
    }

    // v6-фильтры идут раньше any/ipv4-правил (S1), относительный порядок остальных
    // фильтров сохраняется. Имена `--name=<id>-<n>` нумеруются в порядке компиляции.
    let mut order: Vec<usize> = (0..profile.filters.len()).collect();
    order.sort_by_key(|&i| {
        let is_v6 = profile.filters[i].l3.as_deref() == Some("ipv6");
        (if is_v6 { 0u8 } else { 1u8 }, i)
    });
    for (offset, &filter_index) in order.iter().enumerate() {
        let filter = &profile.filters[filter_index];
        let index = offset + 1;
        compile_filter(
            &profile.id,
            filter,
            index,
            engine_root,
            profile.app_filter.as_ref(),
            &mut args,
        )?;
        args.push("--new".to_owned());
    }

    let argv_for_log = args.clone();
    Ok(CompiledCommand {
        program,
        args,
        cwd: bin_dir,
        argv_for_log,
    })
}

fn compile_filter(
    profile_id: &str,
    filter: &FilterSpec,
    index: usize,
    engine_root: &Path,
    app_filter: Option<&AppFilter>,
    args: &mut Vec<String>,
) -> Result<(), ProfileError> {
    // Детерминированное ASCII-имя профиля: `<id профиля>-<номер фильтра с 1>`.
    args.push(format!("--name={profile_id}-{index}"));

    let proto_prefix = match filter.proto {
        Protocol::Tcp => "--filter-tcp=",
        Protocol::Udp => "--filter-udp=",
    };
    args.push(format!("{proto_prefix}{}", format_ports(&filter.ports)));

    match filter.l3.as_deref() {
        None | Some("any") => {}
        Some("ipv4") => args.push("--filter-l3=ipv4".to_owned()),
        Some("ipv6") => args.push("--filter-l3=ipv6".to_owned()),
        Some(other) => {
            return Err(ProfileError::InvalidL3 {
                index,
                value: other.to_owned(),
            });
        }
    }

    if let Some(l7) = &filter.filter_l7 {
        let names: Vec<&str> = l7.iter().map(|item| item.as_str()).collect();
        args.push(format!("--filter-l7={}", names.join(",")));
    }

    if app_filter.is_some_and(|app| app.mode == "only") {
        args.push("--filter-applist=only".to_owned());
    }

    if let Some(hostlist) = &filter.hostlist {
        for relative in hostlist {
            let resolved = resolve_list_path(engine_root, relative, index)?;
            args.push(format!("--hostlist={}", path_display(&resolved)));
        }
    }
    if let Some(domains) = &filter.hostlist_domains {
        args.push(format!("--hostlist-domains={}", domains.join(",")));
    }
    if let Some(excludes) = &filter.hostlist_exclude {
        for relative in excludes {
            let resolved = resolve_list_path(engine_root, relative, index)?;
            args.push(format!("--hostlist-exclude={}", path_display(&resolved)));
        }
    }

    let is_hostlist_filter = filter
        .hostlist
        .as_ref()
        .is_some_and(|items| !items.is_empty())
        || filter
            .hostlist_domains
            .as_ref()
            .is_some_and(|items| !items.is_empty());
    if is_hostlist_filter {
        let already_present = filter
            .hostlist_exclude
            .as_deref()
            .is_some_and(|items| items.iter().any(|path| path == PROTECTED_EXCLUDE_PATH));
        if !already_present {
            let resolved = resolve_list_path(engine_root, PROTECTED_EXCLUDE_PATH, index)?;
            args.push(format!("--hostlist-exclude={}", path_display(&resolved)));
        }
    }

    let mut active_payload = filter.payload.clone();
    args.push(format!("--payload={}", format_payload(&active_payload)));
    let mut active_out_range = filter.out_range.clone();
    if let Some(range) = &active_out_range {
        args.push(format!("--out-range={range}"));
    }
    let mut active_in_range = filter.in_range.clone();
    if let Some(range) = &active_in_range {
        args.push(format!("--in-range={range}"));
    }

    for (step_offset, step) in filter.desync.iter().enumerate() {
        if let Some(payload) = &step.payload {
            if *payload != active_payload {
                args.push(format!("--payload={}", format_payload(payload)));
                active_payload = payload.clone();
            }
        }
        if let Some(range) = &step.out_range {
            if active_out_range.as_deref() != Some(range.as_str()) {
                args.push(format!("--out-range={range}"));
                active_out_range = Some(range.clone());
            }
        }
        if let Some(range) = &step.in_range {
            if active_in_range.as_deref() != Some(range.as_str()) {
                args.push(format!("--in-range={range}"));
                active_in_range = Some(range.clone());
            }
        }
        let desync = format_lua_desync(step, index, step_offset + 1)?;
        args.push(format!("--lua-desync={desync}"));
    }

    Ok(())
}

fn resolve_list_path(
    engine_root: &Path,
    relative: &str,
    index: usize,
) -> Result<PathBuf, ProfileError> {
    validate_list_path_syntax(relative).map_err(|reason| ProfileError::InvalidListPath {
        index,
        path: relative.to_owned(),
        reason: reason.to_owned(),
    })?;
    // Разбиваем относительный путь на компоненты, чтобы PathBuf вставил
    // платформенный разделитель (на Windows — `\`) вместо `/` из JSON.
    let mut joined = engine_root.to_path_buf();
    for part in relative.split('/') {
        joined.push(part);
    }
    if !joined.starts_with(engine_root) {
        return Err(ProfileError::InvalidListPath {
            index,
            path: relative.to_owned(),
            reason: "путь выходит за корень движка".to_owned(),
        });
    }
    Ok(joined)
}

fn uses_blob(profile: &StrategyProfile, name: &str) -> bool {
    profile
        .filters
        .iter()
        .flat_map(|filter| filter.desync.iter())
        .flat_map(|step| step.opts.iter())
        .any(|(key, value)| {
            matches!(key, "blob" | "pattern" | "seqovl_pattern") && value.as_str() == Some(name)
        })
}

fn uses_quic_upgrade(profile: &StrategyProfile) -> bool {
    profile
        .filters
        .iter()
        .flat_map(|filter| filter.desync.iter())
        .any(|step| step.r#type == "quic_upgrade")
}

fn format_applist(app: &AppFilter) -> Result<String, ProfileError> {
    let tag = match app.mode.as_str() {
        "exclude" => "skip",
        "only" => "only",
        other => {
            return Err(ProfileError::InvalidAppFilter {
                reason: format!("режим «{other}» недопустим (ожидается exclude или only)"),
            });
        }
    };
    let mut names: BTreeSet<String> = BTreeSet::new();
    for process in &app.processes {
        let lower = process.to_ascii_lowercase();
        if !lower.is_empty() {
            names.insert(lower);
        }
    }
    if names.is_empty() {
        return Err(ProfileError::InvalidAppFilter {
            reason: "список processes пуст".to_owned(),
        });
    }
    let joined = names.into_iter().collect::<Vec<_>>().join(",");
    Ok(format!("--applist={tag}:{joined}"))
}

fn compile_app_filter_preambles(
    profile_id: &str,
    app: &AppFilter,
    args: &mut Vec<String>,
) -> Result<(), ProfileError> {
    match app.mode.as_str() {
        "exclude" => {
            args.push(format!("--name={profile_id}-skip"));
            args.push("--filter-applist=skip".to_owned());
            args.push("--new".to_owned());
            if app.unknown.as_deref() == Some("skip") {
                args.push(format!("--name={profile_id}-unknown"));
                args.push("--filter-app-status=unknown".to_owned());
                args.push("--new".to_owned());
            }
        }
        "only" => {
            args.push(format!("--name={profile_id}-not-listed"));
            args.push("--filter-applist=only".to_owned());
            args.push("--filter-applist-neg=1".to_owned());
            args.push("--new".to_owned());
            args.push(format!("--name={profile_id}-unknown"));
            args.push("--filter-app-status=unknown".to_owned());
            args.push("--new".to_owned());
        }
        other => {
            return Err(ProfileError::InvalidAppFilter {
                reason: format!("режим «{other}» недопустим (ожидается exclude или only)"),
            });
        }
    }
    Ok(())
}

fn format_lua_desync(
    step: &DesyncStep,
    filter_index: usize,
    step_index: usize,
) -> Result<String, ProfileError> {
    let location = format!("фильтр #{filter_index}, шаг #{step_index}");
    let mut out = step.r#type.clone();
    for (key, value) in step.opts.iter() {
        match value {
            Value::Null => {}
            Value::Bool(true) => {
                out.push(':');
                out.push_str(key);
            }
            Value::Bool(false) => {}
            Value::Number(number) => {
                let text =
                    format_json_integer(number).ok_or_else(|| ProfileError::InvalidOptValue {
                        location: location.clone(),
                        key: key.to_owned(),
                        reason: "ожидается целое число".to_owned(),
                    })?;
                push_opt(&mut out, key, &text);
            }
            Value::String(text) => {
                let normalized = normalize_pos_token(key, text);
                push_opt(&mut out, key, &normalized);
            }
            Value::Array(items) => {
                let mut parts = Vec::with_capacity(items.len());
                for item in items {
                    match item {
                        Value::Number(number) => {
                            let text = format_json_integer(number).ok_or_else(|| {
                                ProfileError::InvalidOptValue {
                                    location: location.clone(),
                                    key: key.to_owned(),
                                    reason: "элемент массива должен быть целым числом".to_owned(),
                                }
                            })?;
                            parts.push(text);
                        }
                        Value::String(text) => {
                            parts.push(normalize_pos_token(key, text));
                        }
                        _ => {
                            return Err(ProfileError::InvalidOptValue {
                                location,
                                key: key.to_owned(),
                                reason: "элемент массива должен быть числом или строкой".to_owned(),
                            });
                        }
                    }
                }
                push_opt(&mut out, key, &parts.join(","));
            }
            Value::Object(_) => {
                return Err(ProfileError::InvalidOptValue {
                    location,
                    key: key.to_owned(),
                    reason: "вложенные объекты в opts запрещены".to_owned(),
                });
            }
        }
    }
    Ok(out)
}

fn push_opt(out: &mut String, key: &str, value: &str) {
    out.push(':');
    out.push_str(key);
    out.push('=');
    out.push_str(value);
}

/// Канонизирует маркер `sld` в `sld+0` для `--lua-desync=...:pos=...`.
fn normalize_pos_token(key: &str, value: &str) -> String {
    if key == "pos" && value == "sld" {
        "sld+0".to_owned()
    } else {
        value.to_owned()
    }
}

fn format_json_integer(number: &serde_json::Number) -> Option<String> {
    if let Some(value) = number.as_i64() {
        Some(value.to_string())
    } else {
        number.as_u64().map(|value| value.to_string())
    }
}

/// Форматирует команду в строку для отображения/лога (без запуска через shell).
///
/// Аргументы с пробелами/кавычками заключаются в кавычки; внутренние кавычки
/// экранируются обратным слэшем. Это только человекочитаемое представление.
pub fn format_argv_for_display(command: &CompiledCommand) -> String {
    let mut parts = Vec::with_capacity(command.args.len() + 1);
    parts.push(quote_for_display(&path_display(&command.program)));
    for arg in &command.args {
        parts.push(quote_for_display(arg));
    }
    parts.join(" ")
}

fn quote_for_display(value: &str) -> String {
    if value.is_empty() || value.chars().any(|c| c.is_whitespace() || c == '"') {
        let mut out = String::with_capacity(value.len() + 2);
        out.push('"');
        for c in value.chars() {
            if c == '"' {
                out.push('\\');
            }
            out.push(c);
        }
        out.push('"');
        out
    } else {
        value.to_owned()
    }
}
