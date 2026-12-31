/*
 * perehod-mobile-core — C ABI мобильного ядра Perehod.
 *
 * Все строки — UTF-8 в C-строках (NUL-терминатор). Каждая функция возвращает
 * строку, выделенную крейтом; освобождайте её только через
 * perehod_mobile_free_string(). NULL допустим для free_string.
 *
 * Формат ответов: JSON. Успех/ошибка для JSON-функций:
 *   {"ok":true,...} | {"ok":false,"error":"..."}
 * Ошибки не содержат секретов/пользовательского ввода; паника не пересекает FFI.
 *
 * Лицензия: GPL-3.0 (см. LICENSE). libbox/sing-box в этот крейт не входит.
 */
#ifndef PEREHOD_MOBILE_H
#define PEREHOD_MOBILE_H

#ifdef __cplusplus
extern "C" {
#endif

/* Версия perehod-mobile-core, например "0.3.0". */
char *perehod_mobile_version(void);

/* Освобождает строку, возвращённую любой функцией perehod_mobile_*. */
void perehod_mobile_free_string(char *ptr);

/*
 * Редактирует секреты в тексте (ссылки, UUID, токены).
 * Возвращает отредактированный текст; NULL/не-UTF-8 -> {"ok":false,"error":"..."}.
 */
char *perehod_mobile_redact(const char *text);

/*
 * Декодирует incy://crypt1/... локально без сети.
 * Вход: "incy://..." или JSON {"incy_key":"incy://..."}.
 * Выход: {"ok":true,"kind":"crypt1","url":"https://...","name":null|"...",
 *         "masked":"incy://crypt1/••••"}.
 */
char *perehod_mobile_decode_incy(const char *input);

/*
 * Разбор локальной подписки без сети.
 * Вход: JSON {"incy_key":...}|{"links":[...]}|{"singbox_json":{...}}|
 *       {"response":{"url":"...","status":200,"headers":{...},"body":"..."}}
 *       (также incy_key + response).
 * Выход: {"ok":true,"view":{...},"servers":[{...ProxyServer...}]} |
 *        {"ok":false,"error":"..."}. Секреты — только в servers; view безопасен.
 */
char *perehod_mobile_parse_subscription(const char *input_json);

/*
 * Сборка мобильного конфига sing-box 1.14.11.
 * Вход: JSON {"servers":[{...ProxyServer...}],"options":{...MobileOptions...}}.
 * Выход: сам JSON-конфиг {"log":...,"dns":...,"inbounds":...,...} при успехе;
 *        {"ok":false,"error":"..."} при ошибке.
 */
char *perehod_mobile_build_config(const char *input_json);

#ifdef __cplusplus
}
#endif

#endif /* PEREHOD_MOBILE_H */
