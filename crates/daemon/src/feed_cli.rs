//! CLI-операции подписанного feed (M3): `--apply-feed`, `--rollback-feed`,
//! `--install-feed-engines`.
//!
//! Использует `perehod_engines::feed::FeedStore` (Ed25519 + A/B-слоты) и
//! `engines::install` (SHA-256 + безопасная распаковка). Сетевой URL для
//! обновлений не задан: файл feed поставляется владельцем/установщиком.

use std::io::Write;
use std::path::Path;

use perehod_common::InstallLayout;
use perehod_engines::feed::{default_feed_public_key, FeedStore};
use perehod_engines::install::SystemCurlFetcher;

fn feed_root(data_root: &Path) -> std::path::PathBuf {
    data_root.join("feed")
}

/// Проверяет подпись feed-файла и активирует его в неактивном A/B-слоте.
pub fn apply_feed(path: &Path, data_root: &Path, out: &mut dyn Write) -> Result<(), String> {
    let text = std::fs::read_to_string(path)
        .map_err(|error| format!("не удалось прочитать {}: {error}", path.display()))?;
    let key = default_feed_public_key().map_err(|error| error.to_string())?;
    let store = FeedStore::new(feed_root(data_root));
    let verified = store
        .stage_and_activate(&text, &key)
        .map_err(|error| format!("feed отклонён: {error}"))?;
    let _ = writeln!(
        out,
        "Feed активирован: движков {}, отозвано {}, payload sha256 {}",
        verified.payload.engines.len(),
        verified.payload.revoked_engines.len(),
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
    let store = FeedStore::new(feed_root(data_root));
    let verified = store
        .rollback(&key)
        .map_err(|error| format!("откат feed не выполнен: {error}"))?;
    let _ = writeln!(
        out,
        "Feed откатан на предыдущий слот: движков {}, payload sha256 {}",
        verified.payload.engines.len(),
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
    let store = FeedStore::new(feed_root(data_root));
    let verified = store
        .read_active(&key)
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

#[cfg(test)]
mod tests {
    use super::*;
    use perehod_engines::feed::{sign_envelope, FeedPayload, RevokedEngine};
    use std::sync::atomic::{AtomicU64, Ordering};

    const DEMO_SEED: [u8; 32] = [7u8; 32];

    fn temp_dir(tag: &str) -> std::path::PathBuf {
        static NEXT: AtomicU64 = AtomicU64::new(0);
        let n = NEXT.fetch_add(1, Ordering::SeqCst);
        let path =
            std::env::temp_dir().join(format!("perehod-feed-cli-{tag}-{}-{n}", std::process::id()));
        let _ = std::fs::remove_dir_all(&path);
        std::fs::create_dir_all(&path).unwrap();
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
        }
    }

    #[test]
    fn apply_and_rollback_feed_via_cli_functions() {
        let dir = temp_dir("apply");
        let data_root = dir.join("Perehod");
        let f1 = dir.join("feed1.json");
        let f2 = dir.join("feed2.json");
        std::fs::write(
            &f1,
            sign_envelope(
                &serde_json::to_string(&payload("1.0.0")).unwrap(),
                &DEMO_SEED,
            )
            .unwrap(),
        )
        .unwrap();
        std::fs::write(
            &f2,
            sign_envelope(
                &serde_json::to_string(&payload("1.0.1")).unwrap(),
                &DEMO_SEED,
            )
            .unwrap(),
        )
        .unwrap();
        let mut out = Vec::new();
        apply_feed(&f1, &data_root, &mut out).unwrap();
        apply_feed(&f2, &data_root, &mut out).unwrap();
        let text = String::from_utf8(out).unwrap();
        assert!(text.contains("Feed активирован"), "{text}");
        assert!(text.contains("Активный слот: b"), "{text}");

        // Битый файл отклоняется, активный слот не меняется.
        let bad = dir.join("bad.json");
        std::fs::write(
            &bad,
            "{\"schema_version\":1,\"payload\":\"{}\",\"signature\":\"00\"}",
        )
        .unwrap();
        let mut out = Vec::new();
        assert!(apply_feed(&bad, &data_root, &mut out).is_err());

        let mut out = Vec::new();
        rollback_feed(&data_root, &mut out).unwrap();
        let text = String::from_utf8(out).unwrap();
        assert!(text.contains("Feed откатан"), "{text}");
        assert!(text.contains("Активный слот: a"), "{text}");

        // Повторный откат (previous теперь b) — тоже валиден.
        let mut out = Vec::new();
        rollback_feed(&data_root, &mut out).unwrap();
        let text = String::from_utf8(out).unwrap();
        assert!(text.contains("Активный слот: b"), "{text}");

        // Установка движков из feed без движков — 0 (сеть не нужна).
        let mut out = Vec::new();
        let count = install_feed_engines(&data_root, &mut out).unwrap();
        assert_eq!(count, 0);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn rollback_without_feed_is_error() {
        let dir = temp_dir("empty");
        let mut out = Vec::new();
        assert!(rollback_feed(&dir.join("Perehod"), &mut out).is_err());
        assert!(install_feed_engines(&dir.join("Perehod"), &mut out).is_err());
        let _ = std::fs::remove_dir_all(&dir);
    }
}
