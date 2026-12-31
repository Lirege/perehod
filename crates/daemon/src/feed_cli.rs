//! CLI-операции подписанного feed (M3/M6.0): `--apply-feed`, `--rollback-feed`,
//! `--install-feed-engines`, `--feed-keygen`, `--sign-feed`, а также
//! dev-применение профильных паков (`--apply-profile-pack`,
//! `--rollback-profile-pack`).
//!
//! Использует `perehod_engines::feed::FeedStore` (Ed25519 + A/B-слоты),
//! `perehod_engines::profile_pack::ProfilePackStore` (A/B-слоты паков) и
//! `engines::install` (SHA-256 + безопасная распаковка). Сетевой URL для
//! обновлений не задан: файл feed поставляется владельцем/установщиком.

use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::Command;

use perehod_common::InstallLayout;
use perehod_engines::feed::{
    canonicalize_payload, default_feed_public_key, encode_private_seed_hex, generate_private_seed,
    parse_private_seed_hex, parse_public_key, public_key_hex_from_seed, sign_envelope,
    verify_envelope, FeedStore,
};
use perehod_engines::install::SystemCurlFetcher;
use perehod_engines::profile_pack::{ProfilePackStore, PROFILE_PACKS_DIR};

#[cfg(windows)]
use std::os::windows::process::CommandExt;

/// Флаг `CREATE_NO_WINDOW` для `std::process::Command` на Windows.
#[cfg(windows)]
const CREATE_NO_WINDOW: u32 = 0x0800_0000;

fn feed_root(data_root: &Path) -> PathBuf {
    data_root.join("feed")
}

fn profile_packs_root(data_root: &Path) -> PathBuf {
    data_root.join(PROFILE_PACKS_DIR)
}

/// Проверяет подпись feed-файла и активирует его в неактивном A/B-слоте.
pub fn apply_feed(path: &Path, data_root: &Path, out: &mut dyn Write) -> Result<(), String> {
    let key = default_feed_public_key().map_err(|error| error.to_string())?;
    apply_feed_with_key(path, data_root, &key, out)
}

/// То же, что [`apply_feed`], но с явным публичным ключом (для тестов с
/// фикстурным ключом).
pub fn apply_feed_with_key(
    path: &Path,
    data_root: &Path,
    public_key: &[u8; 32],
    out: &mut dyn Write,
) -> Result<(), String> {
    let text = fs::read_to_string(path)
        .map_err(|error| format!("не удалось прочитать {}: {error}", path.display()))?;
    let store = FeedStore::new(feed_root(data_root));
    let verified = store
        .stage_and_activate(&text, public_key)
        .map_err(|error| format!("feed отклонён: {error}"))?;
    let _ = writeln!(
        out,
        "Feed активирован: движков {}, отозвано {}, профильных паков {}, payload sha256 {}",
        verified.payload.engines.len(),
        verified.payload.revoked_engines.len(),
        verified.payload.profile_packs.len(),
        verified.payload_sha256
    );
    if let Some(active) = store.active_slot().map_err(|e| e.to_string())? {
        let _ = writeln!(out, "Активный слот: {}", active.as_str());
    }
    Ok(())
}

/// Откатывает активный feed на предыдущий слот (с проверкой подписи).
pub fn rollback_feed(data_root: &Path, out: &mut dyn Write) -> Result<(), String> {
    let key = default_feed_public_key().map_err(|error| error.to_string())?;
    rollback_feed_with_key(data_root, &key, out)
}

/// То же, что [`rollback_feed`], но с явным публичным ключом.
pub fn rollback_feed_with_key(
    data_root: &Path,
    public_key: &[u8; 32],
    out: &mut dyn Write,
) -> Result<(), String> {
    let store = FeedStore::new(feed_root(data_root));
    let verified = store
        .rollback(public_key)
        .map_err(|error| format!("откат feed не выполнен: {error}"))?;
    let _ = writeln!(
        out,
        "Feed откатан на предыдущий слот: движков {}, профильных паков {}, payload sha256 {}",
        verified.payload.engines.len(),
        verified.payload.profile_packs.len(),
        verified.payload_sha256
    );
    if let Some(active) = store.active_slot().map_err(|e| e.to_string())? {
        let _ = writeln!(out, "Активный слот: {}", active.as_str());
    }
    Ok(())
}

/// Устанавливает движки из активного проверенного feed (SHA-256, `curl.exe`).
pub fn install_feed_engines(data_root: &Path, out: &mut dyn Write) -> Result<usize, String> {
    let key = default_feed_public_key().map_err(|error| error.to_string())?;
    install_feed_engines_with_key(data_root, &key, out)
}

/// То же, что [`install_feed_engines`], но с явным публичным ключом.
pub fn install_feed_engines_with_key(
    data_root: &Path,
    public_key: &[u8; 32],
    out: &mut dyn Write,
) -> Result<usize, String> {
    let store = FeedStore::new(feed_root(data_root));
    let verified = store
        .read_active(public_key)
        .map_err(|error| format!("не удалось прочитать активный feed: {error}"))?
        .ok_or_else(|| "активный feed не установлен (сначала --apply-feed)".to_owned())?;
    let layout = InstallLayout::new(data_root);
    let mut fetcher = SystemCurlFetcher::new();
    let outcomes =
        FeedStore::install_payload_engines(&verified.payload, &layout, &mut fetcher, out)
            .map_err(|error| format!("установка движков из feed не выполнена: {error}"))?;
    for outcome in &outcomes {
        let _ = writeln!(
            out,
            "  -> {} ({}){}",
            outcome.entry_path.display(),
            outcome.sha256,
            if outcome.already_installed {
                " [уже установлен]"
            } else {
                ""
            }
        );
    }
    Ok(outcomes.len())
}

/// Генерирует новую Ed25519-пару feed: seed (32 байта) пишется в
/// `private_key_path` (hex, 64 символа + `\n`, ACL только текущий пользователь),
/// в вывод печатается **только** публичный ключ (hex).
///
/// Без `force` существующий файл не перезаписывается.
pub fn keygen(private_key_path: &Path, force: bool, out: &mut dyn Write) -> Result<(), String> {
    if private_key_path.exists() && !force {
        return Err(format!(
            "файл ключа уже существует: {} (для перезаписи используйте --force)",
            private_key_path.display()
        ));
    }
    let seed = generate_private_seed().map_err(|error| error.to_string())?;
    let public_hex = public_key_hex_from_seed(&seed).map_err(|error| error.to_string())?;
    write_private_seed_file(private_key_path, &seed, force)?;
    let _ = writeln!(out, "Публичный ключ feed (Ed25519, hex): {public_hex}");
    let _ = writeln!(
        out,
        "Приватный ключ сохранён в файл: {} (hex, 64 символа; не коммитить)",
        private_key_path.display()
    );
    Ok(())
}

fn write_private_seed_file(path: &Path, seed: &[u8; 32], force: bool) -> Result<(), String> {
    if !force && path.exists() {
        return Err(format!(
            "файл ключа уже существует: {} (для перезаписи используйте --force)",
            path.display()
        ));
    }
    let parent = path
        .parent()
        .filter(|parent| !parent.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    fs::create_dir_all(parent)
        .map_err(|error| format!("не удалось создать каталог {}: {error}", parent.display()))?;
    let file_name = path
        .file_name()
        .and_then(|name| name.to_str())
        .unwrap_or("feed-ed25519.seed");
    let temp = parent.join(format!(".{file_name}.tmp-{}", std::process::id()));
    let _ = fs::remove_file(&temp);
    let content = format!("{}\n", encode_private_seed_hex(seed));
    fs::write(&temp, content)
        .map_err(|error| format!("не удалось записать временный файл ключа: {error}"))?;
    if let Err(error) = restrict_key_file_acl(&temp) {
        let _ = fs::remove_file(&temp);
        return Err(format!("не удалось ограничить права файла ключа: {error}"));
    }
    if !force && path.exists() {
        let _ = fs::remove_file(&temp);
        return Err(format!(
            "файл ключа уже существует: {} (для перезаписи используйте --force)",
            path.display()
        ));
    }
    fs::rename(&temp, path).map_err(|error| {
        let _ = fs::remove_file(&temp);
        format!("не удалось сохранить файл ключа: {error}")
    })
}

#[cfg(windows)]
fn restrict_key_file_acl(path: &Path) -> Result<(), String> {
    let user = current_windows_user()?;
    let grant = format!("{user}:F");
    let output = Command::new("icacls")
        .arg(path)
        .arg("/inheritance:r")
        .arg("/grant:r")
        .arg(&grant)
        .creation_flags(CREATE_NO_WINDOW)
        .output()
        .map_err(|error| format!("не удалось запустить icacls: {error}"))?;
    if !output.status.success() {
        return Err(format!(
            "icacls завершился с кодом {:?}: {}",
            output.status.code(),
            String::from_utf8_lossy(&output.stderr).trim()
        ));
    }
    Ok(())
}

#[cfg(windows)]
fn current_windows_user() -> Result<String, String> {
    if let Ok(output) = Command::new("whoami")
        .creation_flags(CREATE_NO_WINDOW)
        .output()
    {
        if output.status.success() {
            let user = String::from_utf8_lossy(&output.stdout).trim().to_owned();
            if !user.is_empty() && !user.chars().any(char::is_whitespace) {
                return Ok(user);
            }
        }
    }
    if let (Ok(domain), Ok(user)) = (std::env::var("USERDOMAIN"), std::env::var("USERNAME")) {
        if !user.is_empty() {
            return Ok(if domain.is_empty() {
                user
            } else {
                format!("{domain}\\{user}")
            });
        }
    }
    Err("не удалось определить текущего пользователя Windows".to_owned())
}

#[cfg(not(windows))]
fn restrict_key_file_acl(path: &Path) -> Result<(), String> {
    use std::os::unix::fs::PermissionsExt;
    fs::set_permissions(path, fs::Permissions::from_mode(0o600)).map_err(|error| error.to_string())
}

/// Подписывает JSON-payload (канонизирует и валидирует `FeedPayload`) приватным
/// ключом из `private_key_path`.
///
/// * `out_path = Some(path)` — конверт пишется в файл, в `out` печатается сводка;
/// * `out_path = None` — конверт печатается в `out` (stdout).
///
/// Подпись всегда самопроверяется по публичному ключу, выведенному из seed.
/// Если ключ подписи не совпадает с `expected_public_key` (обычно текущий
/// `FEED_PUBLIC_KEY_HEX`), в `warn` выводится предупреждение (публичные ключи,
/// без приватного). Приватный ключ никогда не печатается.
pub fn sign_feed(
    payload_path: &Path,
    private_key_path: &Path,
    out_path: Option<&Path>,
    expected_public_key: &[u8; 32],
    out: &mut dyn Write,
    warn: &mut dyn Write,
) -> Result<(), String> {
    let key_text = fs::read_to_string(private_key_path).map_err(|error| {
        format!(
            "не удалось прочитать файл приватного ключа {}: {error}",
            private_key_path.display()
        )
    })?;
    let seed = parse_private_seed_hex(&key_text)
        .map_err(|error| format!("{}: {error}", private_key_path.display()))?;
    let payload_text = fs::read_to_string(payload_path).map_err(|error| {
        format!(
            "не удалось прочитать payload {}: {error}",
            payload_path.display()
        )
    })?;
    let canonical = canonicalize_payload(&payload_text)
        .map_err(|error| format!("payload отклонён: {error}"))?;
    let envelope = sign_envelope(&canonical, &seed).map_err(|error| error.to_string())?;
    let public_hex = public_key_hex_from_seed(&seed).map_err(|error| error.to_string())?;
    let derived_public = parse_public_key(&public_hex).map_err(|error| error.to_string())?;
    let verified = verify_envelope(&envelope, &derived_public)
        .map_err(|error| format!("самопроверка подписи не прошла: {error}"))?;
    if derived_public != *expected_public_key {
        let _ = writeln!(
            warn,
            "предупреждение: ключ подписи не совпадает с текущим публичным ключом feed \
             (текущий {}, ключ подписи {public_hex}) — такой feed не пройдёт проверку \
             текущей сборкой",
            public_key_hex_from_bytes(expected_public_key)
        );
    }
    let envelope_text = format!("{envelope}\n");
    if let Some(path) = out_path {
        write_file_atomic(path, envelope_text.as_bytes())?;
        let _ = writeln!(out, "Envelope подписан: {}", path.display());
        let _ = writeln!(out, "Публичный ключ: {public_hex}");
        let _ = writeln!(out, "SHA-256 payload: {}", verified.payload_sha256);
    } else {
        let _ = write!(out, "{envelope_text}");
        let _ = out.flush();
    }
    Ok(())
}

fn public_key_hex_from_bytes(key: &[u8; 32]) -> String {
    key.iter()
        .map(|byte| format!("{byte:02x}"))
        .collect::<String>()
}

fn write_file_atomic(path: &Path, bytes: &[u8]) -> Result<(), String> {
    let parent = path
        .parent()
        .filter(|parent| !parent.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    if !parent.is_dir() {
        return Err(format!(
            "каталог для записи не существует: {}",
            parent.display()
        ));
    }
    let file_name = path
        .file_name()
        .and_then(|name| name.to_str())
        .unwrap_or("feed-envelope.json");
    let temp = parent.join(format!(".{file_name}.tmp-{}", std::process::id()));
    fs::write(&temp, bytes)
        .map_err(|error| format!("не удалось записать временный файл: {error}"))?;
    fs::rename(&temp, path).map_err(|error| {
        let _ = fs::remove_file(&temp);
        format!("не удалось сохранить {}: {error}", path.display())
    })
}

/// Проверяет и активирует профильный пак из файла в A/B-хранилище
/// `<data_root>/profile-packs` (без сети; dev-режим).
pub fn apply_profile_pack(
    pack_path: &Path,
    data_root: &Path,
    out: &mut dyn Write,
) -> Result<(), String> {
    let text = fs::read_to_string(pack_path)
        .map_err(|error| format!("не удалось прочитать {}: {error}", pack_path.display()))?;
    let store = ProfilePackStore::new(profile_packs_root(data_root));
    let pack = store
        .stage_and_activate(&text)
        .map_err(|error| format!("профильный пак отклонён: {error}"))?;
    let _ = writeln!(
        out,
        "Профильный пак активирован: {} {} (профилей {})",
        pack.id,
        pack.version,
        pack.profiles.len()
    );
    if let Some(active) = store.active_slot().map_err(|error| error.to_string())? {
        let _ = writeln!(out, "Активный слот: {}", active.as_str());
    }
    Ok(())
}

/// Откатывает активный профильный пак на предыдущий A/B-слот.
pub fn rollback_profile_pack(data_root: &Path, out: &mut dyn Write) -> Result<(), String> {
    let store = ProfilePackStore::new(profile_packs_root(data_root));
    let pack = store
        .rollback()
        .map_err(|error| format!("откат профильного пака не выполнен: {error}"))?;
    let _ = writeln!(
        out,
        "Профильный пак откатан на предыдущий слот: {} {} (профилей {})",
        pack.id,
        pack.version,
        pack.profiles.len()
    );
    if let Some(active) = store.active_slot().map_err(|error| error.to_string())? {
        let _ = writeln!(out, "Активный слот: {}", active.as_str());
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use perehod_common::StrategyProfile;
    use perehod_engines::feed::{sign_envelope, FeedPayload, RevokedEngine};
    use perehod_engines::profile_pack::{PackSlot, ProfilePack};
    use std::sync::atomic::{AtomicU64, Ordering};

    /// Фикстурный seed только для тестов (не приватный ключ владельца).
    const FIXTURE_SEED: [u8; 32] = [0x33u8; 32];

    fn fixture_key() -> [u8; 32] {
        parse_public_key(&public_key_hex_from_seed(&FIXTURE_SEED).unwrap()).unwrap()
    }

    fn temp_dir(tag: &str) -> PathBuf {
        static NEXT: AtomicU64 = AtomicU64::new(0);
        let n = NEXT.fetch_add(1, Ordering::SeqCst);
        let path =
            std::env::temp_dir().join(format!("perehod-feed-cli-{tag}-{}-{n}", std::process::id()));
        let _ = fs::remove_dir_all(&path);
        fs::create_dir_all(&path).unwrap();
        path
    }

    fn payload(version: &str) -> FeedPayload {
        FeedPayload {
            feed_version: 1,
            generated_at: Some("2026-12-28T00:00:00Z".to_owned()),
            min_app_version: None,
            engines: Vec::new(),
            revoked_engines: vec![RevokedEngine {
                id: "zapret".to_owned(),
                version: version.to_owned(),
                reason: None,
            }],
            profile_packs: Vec::new(),
        }
    }

    fn fixture_profile(id: &str) -> StrategyProfile {
        let mut profile: StrategyProfile = serde_json::from_str(include_str!(
            "../../../assets/seed/profiles/general-simple-fake.json"
        ))
        .unwrap();
        profile.id = id.to_owned();
        profile
    }

    fn pack_json(id: &str, version: &str, profile_ids: &[&str]) -> String {
        let pack = ProfilePack {
            schema_version: 1,
            id: id.to_owned(),
            version: version.to_owned(),
            created_at: Some("2026-12-31T00:00:00Z".to_owned()),
            notes: None,
            profiles: profile_ids
                .iter()
                .map(|profile_id| fixture_profile(profile_id))
                .collect(),
        };
        serde_json::to_string_pretty(&pack).unwrap()
    }

    #[test]
    fn apply_and_rollback_feed_via_cli_functions() {
        let dir = temp_dir("apply");
        let data_root = dir.join("Perehod");
        let f1 = dir.join("feed1.json");
        let f2 = dir.join("feed2.json");
        fs::write(
            &f1,
            sign_envelope(
                &serde_json::to_string(&payload("1.0.0")).unwrap(),
                &FIXTURE_SEED,
            )
            .unwrap(),
        )
        .unwrap();
        fs::write(
            &f2,
            sign_envelope(
                &serde_json::to_string(&payload("1.0.1")).unwrap(),
                &FIXTURE_SEED,
            )
            .unwrap(),
        )
        .unwrap();
        let key = fixture_key();
        let mut out = Vec::new();
        apply_feed_with_key(&f1, &data_root, &key, &mut out).unwrap();
        apply_feed_with_key(&f2, &data_root, &key, &mut out).unwrap();
        let text = String::from_utf8(out).unwrap();
        assert!(text.contains("Feed активирован"), "{text}");
        assert!(text.contains("Активный слот: b"), "{text}");

        // Битый файл отклоняется, активный слот не меняется.
        let bad = dir.join("bad.json");
        fs::write(
            &bad,
            "{\"schema_version\":1,\"payload\":\"{}\",\"signature\":\"00\"}",
        )
        .unwrap();
        let mut out = Vec::new();
        assert!(apply_feed_with_key(&bad, &data_root, &key, &mut out).is_err());

        // Боевой ключ по умолчанию не принимает feed, подписанный фикстурным ключом.
        let mut out = Vec::new();
        let error = apply_feed(&f1, &data_root, &mut out).unwrap_err();
        assert!(error.contains("подпись"), "{error}");

        let mut out = Vec::new();
        rollback_feed_with_key(&data_root, &key, &mut out).unwrap();
        let text = String::from_utf8(out).unwrap();
        assert!(text.contains("Feed откатан"), "{text}");
        assert!(text.contains("Активный слот: a"), "{text}");

        // Повторный откат (previous теперь b) — тоже валиден.
        let mut out = Vec::new();
        rollback_feed_with_key(&data_root, &key, &mut out).unwrap();
        let text = String::from_utf8(out).unwrap();
        assert!(text.contains("Активный слот: b"), "{text}");

        // Установка движков из feed без движков — 0 (сеть не нужна).
        let mut out = Vec::new();
        let count = install_feed_engines_with_key(&data_root, &key, &mut out).unwrap();
        assert_eq!(count, 0);
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn rollback_without_feed_is_error() {
        let dir = temp_dir("empty");
        let mut out = Vec::new();
        assert!(rollback_feed(&dir.join("Perehod"), &mut out).is_err());
        assert!(install_feed_engines(&dir.join("Perehod"), &mut out).is_err());
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn keygen_writes_seed_and_prints_only_public_key() {
        let dir = temp_dir("keygen");
        let key_path = dir.join("keys").join("feed-ed25519.seed");
        let mut out = Vec::new();
        keygen(&key_path, false, &mut out).unwrap();
        assert!(key_path.is_file());
        let text = fs::read_to_string(&key_path).unwrap();
        let seed = parse_private_seed_hex(&text).unwrap();
        let seed_hex = encode_private_seed_hex(&seed);
        let public_hex = public_key_hex_from_seed(&seed).unwrap();
        let output = String::from_utf8(out).unwrap();
        assert!(output.contains(&public_hex), "{output}");
        assert!(
            !output.contains(&seed_hex),
            "приватный seed не должен печататься"
        );
        assert!(output.contains("Приватный ключ сохранён"), "{output}");

        // Без --force перезапись запрещена, файл не меняется.
        let mut out = Vec::new();
        let error = keygen(&key_path, false, &mut out).unwrap_err();
        assert!(error.contains("уже существует"), "{error}");
        assert_eq!(fs::read_to_string(&key_path).unwrap(), text);

        // С --force файл перезаписывается валидным seed, приватный не печатается.
        let mut out = Vec::new();
        keygen(&key_path, true, &mut out).unwrap();
        let new_text = fs::read_to_string(&key_path).unwrap();
        let new_seed = parse_private_seed_hex(&new_text).unwrap();
        let new_hex = encode_private_seed_hex(&new_seed);
        let output = String::from_utf8(out).unwrap();
        assert!(!output.contains(&new_hex));
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn sign_feed_keygen_sign_verify_and_warnings() {
        let dir = temp_dir("sign");
        let key_path = dir.join("keys").join("fixture.seed");
        let mut keygen_out = Vec::new();
        keygen(&key_path, false, &mut keygen_out).unwrap();
        let seed = parse_private_seed_hex(&fs::read_to_string(&key_path).unwrap()).unwrap();
        let seed_hex = encode_private_seed_hex(&seed);
        let public_hex = public_key_hex_from_seed(&seed).unwrap();
        let public = parse_public_key(&public_hex).unwrap();

        let payload_path = dir.join("payload.json");
        fs::write(
            &payload_path,
            r#"{"feed_version":2,"engines":[],"revoked_engines":[],"profile_packs":[]}"#,
        )
        .unwrap();
        let envelope_path = dir.join("envelope.json");
        let mut out = Vec::new();
        let mut warn = Vec::new();
        sign_feed(
            &payload_path,
            &key_path,
            Some(&envelope_path),
            &public,
            &mut out,
            &mut warn,
        )
        .unwrap();
        assert!(warn.is_empty());
        let output = String::from_utf8(out).unwrap();
        assert!(output.contains("Envelope подписан"), "{output}");
        assert!(output.contains(&public_hex), "{output}");
        assert!(
            !output.contains(&seed_hex),
            "приватный seed не должен печататься"
        );
        let envelope_text = fs::read_to_string(&envelope_path).unwrap();
        assert!(!envelope_text.contains(&seed_hex));
        let verified = verify_envelope(&envelope_text, &public).unwrap();
        assert_eq!(verified.payload.feed_version, 2);

        // Без --out конверт печатается в stdout и годится для verify_envelope.
        let mut out = Vec::new();
        let mut warn = Vec::new();
        sign_feed(&payload_path, &key_path, None, &public, &mut out, &mut warn).unwrap();
        let stdout_text = String::from_utf8(out).unwrap();
        assert!(!stdout_text.contains(&seed_hex));
        verify_envelope(&stdout_text, &public).unwrap();

        // Несовпадение с текущим публичным ключом: предупреждение, но подпись валидна
        // ключу, выведенному из приватного seed.
        let default_key = default_feed_public_key().unwrap();
        let mut out = Vec::new();
        let mut warn = Vec::new();
        sign_feed(
            &payload_path,
            &key_path,
            Some(&envelope_path),
            &default_key,
            &mut out,
            &mut warn,
        )
        .unwrap();
        let warning = String::from_utf8(warn).unwrap();
        assert!(warning.contains("не совпадает"), "{warning}");
        assert!(!warning.contains(&seed_hex));
        let envelope_text = fs::read_to_string(&envelope_path).unwrap();
        verify_envelope(&envelope_text, &public).unwrap();

        // Битый ключ / битый payload / невалидная ссылка пака → ошибка.
        let bad_key = dir.join("bad.seed");
        fs::write(&bad_key, "not-a-seed").unwrap();
        let mut out = Vec::new();
        let mut warn = Vec::new();
        let error =
            sign_feed(&payload_path, &bad_key, None, &public, &mut out, &mut warn).unwrap_err();
        assert!(error.contains("приватный ключ"), "{error}");
        assert!(!error.contains("not-a-seed"));

        let bad_payload = dir.join("bad.json");
        fs::write(&bad_payload, "{broken").unwrap();
        let mut out = Vec::new();
        let mut warn = Vec::new();
        let error =
            sign_feed(&bad_payload, &key_path, None, &public, &mut out, &mut warn).unwrap_err();
        assert!(error.contains("payload"), "{error}");

        let invalid_ref = dir.join("invalid-ref.json");
        fs::write(
            &invalid_ref,
            r#"{"feed_version":2,"engines":[],"profile_packs":[{"id":"p","version":"1","url":"http://example.invalid/p.json","size":1,"sha256":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"}]}"#,
        )
        .unwrap();
        let mut out = Vec::new();
        let mut warn = Vec::new();
        let error =
            sign_feed(&invalid_ref, &key_path, None, &public, &mut out, &mut warn).unwrap_err();
        assert!(error.contains("payload отклонён"), "{error}");
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn apply_and_rollback_profile_pack_via_cli_functions() {
        let dir = temp_dir("pack");
        let data_root = dir.join("Perehod");
        let p1 = dir.join("pack1.json");
        let p2 = dir.join("pack2.json");
        fs::write(&p1, pack_json("pack-one", "1.0.0", &["pack-a"])).unwrap();
        fs::write(&p2, pack_json("pack-two", "1.0.1", &["pack-b", "pack-c"])).unwrap();

        let mut out = Vec::new();
        apply_profile_pack(&p1, &data_root, &mut out).unwrap();
        let text = String::from_utf8(out).unwrap();
        assert!(
            text.contains("Профильный пак активирован: pack-one 1.0.0"),
            "{text}"
        );
        assert!(text.contains("Активный слот: a"), "{text}");

        let mut out = Vec::new();
        apply_profile_pack(&p2, &data_root, &mut out).unwrap();
        let text = String::from_utf8(out).unwrap();
        assert!(text.contains("Активный слот: b"), "{text}");

        // Невалидный пак (raw_args) отклоняется, активный слот не меняется.
        let bad = dir.join("bad-pack.json");
        fs::write(
            &bad,
            r#"{"schema_version":1,"id":"pack-bad","version":"1.0.0","profiles":[{"id":"pack-x","engine":"winws2","title":"x","for_services":["general"],"capture":{"tcp_out":[443],"udp_out":[]},"filters":[],"raw_args":["--x"]}]}"#,
        )
        .unwrap();
        let mut out = Vec::new();
        let error = apply_profile_pack(&bad, &data_root, &mut out).unwrap_err();
        assert!(error.contains("отклонён"), "{error}");
        let store = ProfilePackStore::new(profile_packs_root(&data_root));
        assert_eq!(store.active_slot().unwrap(), Some(PackSlot::B));
        assert_eq!(store.read_active().unwrap().unwrap().id, "pack-two");

        let mut out = Vec::new();
        rollback_profile_pack(&data_root, &mut out).unwrap();
        let text = String::from_utf8(out).unwrap();
        assert!(text.contains("pack-one"), "{text}");
        assert!(text.contains("Активный слот: a"), "{text}");

        // Пак с id базового seed-профиля отклоняется.
        let base_collision = dir.join("base.json");
        fs::write(
            &base_collision,
            pack_json("pack-base", "1.0.0", &["general"]),
        )
        .unwrap();
        let mut out = Vec::new();
        assert!(apply_profile_pack(&base_collision, &data_root, &mut out).is_err());

        let empty = dir.join("no-packs");
        let mut out = Vec::new();
        assert!(rollback_profile_pack(&empty, &mut out).is_err());
        assert!(apply_profile_pack(&empty.join("missing.json"), &data_root, &mut out).is_err());
        let _ = fs::remove_dir_all(&dir);
    }
}
