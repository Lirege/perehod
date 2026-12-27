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

- T0.5 принято: `docs/research/tg-ws-proxy.md` (v1.12.0 от 23.11.2026, `TgWsProxy_windows.exe` 21 843 941 байт,
  SHA-256 `859575ced2…4d67a`, MIT; tray-GUI без CLI/API, ссылка `tg://` детерминированно из `config.json`;
  конфиг portable `TgWsProxy_data`, `check_updates=false`, маркеры первого запуска создавать заранее).
  Решения Директора: запускать мост в пользовательской сессии из службы (`WTSQueryUserToken`+`CreateProcessAsUser`);
  данные и логи — `%LocalAppData%\Perehod\tg-ws-proxy\` (ACL user+SYSTEM); `secret` постоянный (хранить в DPAPI,
  ссылка не «протухает»); источник — pinned GitHub URL + SHA-256 из seed, зеркала не пинним (см. DECISIONS 2026-12-27).

- T0.3 принято: `docs/research/zapret.md`. Целевой движок — Flowseal **2.0.0** (winws2 + Lua, MIT), pin с полным
  манифестом SHA-256; `C:\zapret` (1.10.4) — только справка (в `ipset any` + `game_filter all`, не использовать).
  Схема `StrategyProfile` (§5): `capture` + `filters[]` с `payload`/`out_range`/`in_range` и упорядоченными `desync[]`;
  компилятор детерминированно разворачивает Lua/списки, сам выводит `--payload`/`--out-range`, не использует шаблоны
  и `service.bat`. Решения: Discord Voice — whitelisted L7-исключение (UDP 19294-19344/50000-50100, `discord,stun`);
  protected-exclude — компилятор сам добавляет Perehod-файл `protected-exclude.txt` (opencode.ai, GitHub, Yandex,
  Госуслуги, Steam) к каждому hostlist-фильтру и валидатор запрещает protected-домены во включающих списках;
  YouTube WS и GameFilter в MVP выключены; ipset off; `--wf-tcp-out/--wf-udp-out` только из union портов профиля.

- T0.7 принято: `assets/seed/profiles/` — 8 профилей (`general`, `general-alt`, `general-alt2`, `general-alt3`,
  `general-fake-tls-auto`, `general-fake-tls-auto-alt`, `general-simple-fake`, `general-simple-fake-alt`) +
  `SCHEMA-NOTES.md`. В каждом 5 фильтров (Domain Quic, Discord Voice, Discord Media, Youtube, Domain TLS); ipset/
  GameFilter/YouTube WS выброшены, шаблоны развёрнуты, `raw_args:null`. Требования к компилятору M1 (T1.4):
  глобальный `--blob=zero4:0x00000000` при использовании `zero4` в opts; `tls_mod` допускает `=` внутри значения;
  step-level `payload` (переопределяет фазу перед шагом); `capture` — числа или пары `[lo,hi]`; `in_range`/`out_range`
  опциональны; `fake_default_tls` — встроенный blob winws2.

- T0.4 принято: `docs/research/incy.md`. «Ключ INCY» = URL подписки (обычный или `incy://crypt1/…`,
  `incy://add/…`, `incy://import/…`). `crypt1` декодируется: AES-256-GCM, ключ K1=SHA-256(seed с публичными
  ассетами incy-link-encoder v1.3.0), fingerprint `b6bf7084…c08c`, официальный вектор проверен. Форматы тела:
  base64/plain ссылки, JSON Xray/outbounds, mixed со спецстроками, `.conf` WG. INCY отдаёт VLESS/VMess/Trojan/SS/
  Hysteria2/SOCKS/HTTP/WireGuard (TUIC/Hysteria1/SSR не парсит; AWG только мобилки → пропуск). sing-box pin
  **v1.14.11** (GPLv3+clause), `sing-box check` прошёл; transports http/ws/quic/grpc/httpupgrade, утилиты utls
  ограничены; WG только `endpoints[]`; `wintun.dll` в архиве отсутствует (пин/поставка в M2); full Xray config
  в M2 пропускаем. Решения: DPAPI machine scope + ACL SYSTEM+Administrators (`%ProgramData%\Perehod\secrets\`);
  без `x-hwid` по умолчанию (`HwidRequired` → сообщение владельцу); заголовки INCY-совместимые; HTTPS-only;
  WG endpoint поддержать, AWG/Premium API/new-url — нет; обновление подписки вручную в M2; INCY Desktop как
  внешний прокси не используем.

## Следующий шаг
- Запустить T0.6 (docs architecture/formats/testing) и T0.8 (THIRD_PARTY + seed feed), затем M1 (T1.1+).

## Ждём от владельца
- Пока ничего. Позже: ручные проверки на Билайн/Ростелеком/ТИС Диалог и ввод ключа INCY в UI.

## Факты окружения
- Канон: `C:\Users\gents\dev\perehod`.
- `C:\zapret` — установленный дистрибутив Flowseal (general*.bat, bin, lists) — образец для Spike A.
- `C:\Happ` — сторонний клиент, не трогаем.
- Для cargo в командах: `$env:Path = "$env:USERPROFILE\.cargo\bin;$env:Path"`.
