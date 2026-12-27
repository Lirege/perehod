---
name: Адаптеры движков (winws2, sing-box, tg-ws-proxy)
description: "Скилл исполнителя Perehod: правила интеграции внешних движков — пины версий и SHA-256, генерация конфигов, супервизор, teardown, лицензии."
---

# Адаптеры движков Perehod

## Общие правила
- Внешние движки не модифицируем, не коммитим в git. Храним в `%ProgramData%\Perehod\engines\<name>\<version>\`.
- Версии, URL и SHA-256 — в seed-манифесте (`assets/seed/feed.json`) и `docs/THIRD_PARTY.md` (лицензии).
- Запуск только через адаптер `perehod-engines` (за трейтом `Engine`), из `perehod-win` job supervisor
  (kill-on-close, `CREATE_NO_WINDOW`), stdout/stderr → лог с префиксом движка.
- Готовность: процесс жив + признак готовности (порт/API/первый контрольный ответ) с таймаутом; ошибки — типизированные.
- Остановка: kill job → wait → проверка отсутствия процессов. Идемпотентно; повторный вызов безопасен.
- Никаких `raw`-команд из сети/UI; аргументы собирает компилятор профиля из валидированных полей.
- Для тестов — mock-движок (trait): тесты не зависят от реальных бинарей, сети и админа.

## DPI (winws2 / zapret, Flowseal)
- Профиль стратегии — JSON (PLAN §5.2); компилятор `perehod-core` → аргументы winws2 строго по результатам Spike A
  (`docs/research/zapret.md`): точный синтаксис, имена lua/списков, пути к `--...`-файлам.
- ipset-фильтры по умолчанию ВЫКЛ (hostlist-first); широкие Cloudflare/Google/AWS ipset запрещены без явного разрешения.
- Пути к спискам — относительно каталога движка (`lists/...`).
- Валидатор: профиль без hostlist-фильтра для целевых сервисов отклоняется; фильтры на protected-домены запрещены.

## Proxy (sing-box)
- Конфиг генерирует `core`/`engines::proxy` (JSON): outbounds из подписки (VLESS Reality/Hysteria2/TUIC/SS/Trojan),
  TUN (wintun) + правила (DPI-цели → direct, proxy-цели → outbound, protected/RU → direct), DNS DoH.
- Подписка: стандартный URL/список ссылок; INCY-ключ — по результатам Spike B (`docs/research/incy.md`).
  Секрет живёт только в DPAPI-хранилище; в логи/конфиг-дампы не попадает.
- Проверка готовности — по Clash API/порту/пробе с таймаутом.
- Падение sing-box → откат в DPI/Direct, ошибка в UI; DPI-режим от прокси не зависит.

## Telegram (tg-ws-proxy)
- Скачивание по pinned URL из seed/feed, проверка SHA-256, распаковка в `engines\tg-ws-proxy\<version>\`.
- Запуск, извлечение `tg://`-ссылки (по Spike C), открытие Telegram, watchdog; статус в UI.
- Фолбэк — CIDR Telegram через proxy-outbound (если подписка есть).
