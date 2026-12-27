# Perehod — STATE (Директор)

Обновлено: 2026-12-27

## Этап
M0 — бутстрап и спайки (в работе).

## Сделано
- Планирование завершено, план заморожен (`.director/PLAN.md`).
- Глобальный конфиг OpenCode очищен от FocusPilotRPG/CS2/Tasker, поставлен новый глобальный `AGENTS.md` (Директор Perehod).
- Репозиторий создан в `C:\Users\gents\dev\perehod`: `AGENTS.md`, `.director/*`, `.opencode/skills/*` (4 скилла Директора, 5 скиллов исполнителей).
- Тулчейн проверен: rustc/cargo 1.100.1 (stable-x86_64-pc-windows-msvc), MSVC BuildTools 2022, git 2.56.
  Cargo лежит в `C:\Users\gents\.cargo\bin` и НЕ добавлен в PATH процесса.
- T0.1 принято: workspace из 7 кратов, `rust-toolchain.toml`, `scripts/check.ps1` зелёный (fmt/clippy/test).
  В `[workspace.dependencies]` объявлены все стартовые крейты, но к кратам подключены только базовые
  (serde/serde_json/thiserror/anyhow); тяжёлые зависимости ещё не собирались — проверить при первом подключении.
  `unused_dependencies`/`unused_workspace_dependencies` временно в `allow` до M1.

## В работе
- T0.3 — Spike A: zapret/Flowseal (исполнитель-исследователь).
- T0.4 — Spike B: INCY-подписка → sing-box (исполнитель-исследователь).
- T0.5 — Spike C: tg-ws-proxy (исполнитель-исследователь).

## Следующий шаг
- Принять T0.1/T0.3–T0.5, зафиксировать факты в DECISIONS, запустить T0.6/T0.7 и M1.

## Ждём от владельца
- Пока ничего. Позже: ручные проверки на Билайн/Ростелеком/ТИС Диалог и ввод ключа INCY в UI.

## Факты окружения
- Канон: `C:\Users\gents\dev\perehod`.
- `C:\zapret` — установленный дистрибутив Flowseal (general*.bat, bin, lists) — образец для Spike A.
- `C:\Happ` — сторонний клиент, не трогаем.
- Для cargo в командах: `$env:Path = "$env:USERPROFILE\.cargo\bin;$env:Path"`.
