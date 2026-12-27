---
name: Rust-конвенции проекта
description: "Скилл исполнителя Perehod: правила Rust-кода, структура workspace, команды проверки и запреты."
---

# Rust-конвенции Perehod

## Workspace
- Корень: `C:\Users\gents\dev\perehod`. Rust стабильный (1.100+), edition 2021+, toolchain stable-x86_64-pc-windows-msvc.
- Краты: `common` (модели/IPC/константы), `core` (чистая логика, компилятор winws2, probes), `win` (Windows API),
  `engines` (адаптеры), `daemon`, `ui`, `ctl`. Чистая логика — в `core`, без WinAPI, чтобы тестировалась без админа.
- PATH: если `cargo` не найден — `$env:Path = "$env:USERPROFILE\.cargo\bin;$env:Path"`.

## Правила кода
- Библиотеки: `thiserror` для ошибок, `anyhow` только в бинарях. `unwrap()/expect()` в прод-коде запрещены
  (кроме доказанных инвариантов с комментарием); в тестах допустимо.
- Никаких `todo!()`, `unimplemented!()`, заглушек «возвращаю Ok». Если что-то не сделано — так и напиши в отчёте.
- Асинхронность: `tokio`; блокирующие вызовы (процессы, файлы, WinAPI) — через `spawn_blocking`/отдельные потоки или
  синхронные модули. У любой сетевой операции — таймаут.
- Логи: `tracing` (`info/debug/warn/error`), без секретов. В библиотеках — без `println!`.
- Сериализация: `serde` + `serde_json`; имена полей JSON — `snake_case`.
- Зависимости: новые крейты — только с разрешения Директора (перечисли в отчёте, если нужен новый).
- Форматирование: `cargo fmt`. Предупреждения: `cargo clippy --workspace --all-targets -- -D warnings` обязателен.
- Тесты: `#[cfg(test)]` рядом с кодом; интеграционные — `tests/`. Всё, что требует сети/админа/реального DPI — `#[ignore]`
  с причиной в сообщении или отдельный manual-сценарий.

## Проверка
```powershell
$env:Path = "$env:USERPROFILE\.cargo\bin;$env:Path"
powershell -ExecutionPolicy Bypass -File scripts\check.ps1
```
Ожидаемо: fmt — ок, clippy — 0 предупреждений, все тесты прошли. Приложи в отчёт хвост вывода.
