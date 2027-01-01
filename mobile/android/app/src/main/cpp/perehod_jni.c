/*
 * perehod_jni.c — тонкий JNI-shim над C ABI perehod-mobile-core.
 *
 * Соответствие методов (package com.lirege.perehod, object NativeCore):
 *   version()           -> perehod_mobile_version()
 *   decodeIncy(key)     -> perehod_mobile_decode_incy()
 *   parseSubscription() -> perehod_mobile_parse_subscription()
 *   buildConfig()       -> perehod_mobile_build_config()
 *   redact(text)        -> perehod_mobile_redact()
 *
 * Строки C ABI — обычный UTF-8 (std C string). JNI GetStringUTFChars/NewStringUTF
 * работают с modified UTF-8 (CESU-8 для суррогатных пар), поэтому здесь
 * выполняется явная конвертация UTF-16 <-> UTF-8 (NewString/GetStringChars).
 * Каждая malloc-строка ядра освобождается perehod_mobile_free_string сразу после
 * копирования в jstring; Kotlin не управляет памятью вручную.
 *
 * Лицензия: GPL-3.0 (см. корень репозитория).
 */

#include <jni.h>
#include <stddef.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>

#include "perehod_mobile.h"

#define PEREHOD_OOM_JSON "{\"ok\":false,\"error\":\"недостаточно памяти\"}"

/* UTF-16 (jstring) -> стандартный UTF-8 (malloc, NUL-терминатор). */
static char *jstring_to_utf8(JNIEnv *env, jstring input) {
    jsize len = 0;
    const jchar *chars = NULL;
    char *out = NULL;
    size_t capacity;
    size_t pos = 0;
    jsize i;

    if (input == NULL) {
        out = (char *) malloc(1);
        if (out != NULL) {
            out[0] = '\0';
        }
        return out;
    }

    len = (*env)->GetStringLength(env, input);
    if (len <= 0) {
        out = (char *) malloc(1);
        if (out != NULL) {
            out[0] = '\0';
        }
        return out;
    }
    chars = (*env)->GetStringChars(env, input, NULL);
    if (chars == NULL) {
        return NULL;
    }
    capacity = (size_t) len * 3u + 1u;
    out = (char *) malloc(capacity);
    if (out == NULL) {
        (*env)->ReleaseStringChars(env, input, chars);
        return NULL;
    }

    for (i = 0; i < len; i++) {
        uint32_t cp = (uint32_t) chars[i];
        if (cp >= 0xD800u && cp <= 0xDBFFu && i + 1 < len) {
            uint32_t low = (uint32_t) chars[i + 1];
            if (low >= 0xDC00u && low <= 0xDFFFu) {
                cp = 0x10000u + ((cp - 0xD800u) << 10) + (low - 0xDC00u);
                i++;
            }
        }
        if (cp < 0x80u) {
            out[pos++] = (char) cp;
        } else if (cp < 0x800u) {
            out[pos++] = (char) (0xC0u | (cp >> 6));
            out[pos++] = (char) (0x80u | (cp & 0x3Fu));
        } else if (cp < 0x10000u) {
            out[pos++] = (char) (0xE0u | (cp >> 12));
            out[pos++] = (char) (0x80u | ((cp >> 6) & 0x3Fu));
            out[pos++] = (char) (0x80u | (cp & 0x3Fu));
        } else {
            out[pos++] = (char) (0xF0u | (cp >> 18));
            out[pos++] = (char) (0x80u | ((cp >> 12) & 0x3Fu));
            out[pos++] = (char) (0x80u | ((cp >> 6) & 0x3Fu));
            out[pos++] = (char) (0x80u | (cp & 0x3Fu));
        }
    }
    out[pos] = '\0';
    (*env)->ReleaseStringChars(env, input, chars);
    return out;
}

/* Стандартный UTF-8 (NUL-терминатор) -> jstring (UTF-16). */
static jstring utf8_to_jstring(JNIEnv *env, const char *input) {
    size_t len;
    size_t i = 0;
    size_t out_len = 0;
    jchar *units = NULL;
    jstring result = NULL;

    if (input == NULL) {
        return NULL;
    }
    len = strlen(input);
    units = (jchar *) malloc((len + 1u) * sizeof(jchar));
    if (units == NULL) {
        return NULL;
    }

    while (i < len) {
        unsigned char b0 = (unsigned char) input[i];
        uint32_t cp = 0xFFFDu;
        size_t extra = 0;

        if (b0 < 0x80u) {
            cp = b0;
        } else if ((b0 & 0xE0u) == 0xC0u) {
            cp = (uint32_t) (b0 & 0x1Fu);
            extra = 1;
        } else if ((b0 & 0xF0u) == 0xE0u) {
            cp = (uint32_t) (b0 & 0x0Fu);
            extra = 2;
        } else if ((b0 & 0xF8u) == 0xF0u) {
            cp = (uint32_t) (b0 & 0x07u);
            extra = 3;
        }

        if (extra > 0) {
            size_t k;
            int valid = 1;
            if (i + extra >= len) {
                valid = 0;
            } else {
                for (k = 1; k <= extra; k++) {
                    unsigned char bk = (unsigned char) input[i + k];
                    if ((bk & 0xC0u) != 0x80u) {
                        valid = 0;
                        break;
                    }
                    cp = (cp << 6) | (uint32_t) (bk & 0x3Fu);
                }
            }
            if (!valid ||
                (extra == 1 && cp < 0x80u) ||
                (extra == 2 && cp < 0x800u) ||
                (extra == 3 && cp < 0x10000u) ||
                cp > 0x10FFFFu ||
                (cp >= 0xD800u && cp <= 0xDFFFu)) {
                cp = 0xFFFDu;
                extra = 0;
            }
        }
        i += 1u + extra;

        if (cp <= 0xFFFFu) {
            units[out_len++] = (jchar) cp;
        } else {
            cp -= 0x10000u;
            units[out_len++] = (jchar) (0xD800u + (cp >> 10));
            units[out_len++] = (jchar) (0xDC00u + (cp & 0x3FFu));
        }
    }

    result = (*env)->NewString(env, units, (jsize) out_len);
    free(units);
    return result;
}

static jstring fallback_jstring(JNIEnv *env, const char *ascii) {
    jstring out = utf8_to_jstring(env, ascii);
    if (out == NULL) {
        /* Последний шанс: строка только ASCII, modified UTF-8 совпадает с UTF-8. */
        out = (*env)->NewStringUTF(env, ascii);
    }
    return out;
}

static jstring call_json_function(JNIEnv *env, char *(*function)(const char *), jstring input) {
    char *argument = jstring_to_utf8(env, input);
    char *result = NULL;
    jstring output = NULL;

    if (argument == NULL) {
        return fallback_jstring(env, PEREHOD_OOM_JSON);
    }
    result = function(argument);
    free(argument);
    if (result == NULL) {
        return fallback_jstring(env, PEREHOD_OOM_JSON);
    }
    output = utf8_to_jstring(env, result);
    perehod_mobile_free_string(result);
    if (output == NULL) {
        return fallback_jstring(env, PEREHOD_OOM_JSON);
    }
    return output;
}

JNIEXPORT jstring JNICALL
Java_com_lirege_perehod_NativeCore_version(JNIEnv *env, jobject thiz) {
    char *result;
    jstring output;

    (void) thiz;
    result = perehod_mobile_version();
    if (result == NULL) {
        return fallback_jstring(env, "unknown");
    }
    output = utf8_to_jstring(env, result);
    perehod_mobile_free_string(result);
    if (output == NULL) {
        return fallback_jstring(env, "unknown");
    }
    return output;
}

JNIEXPORT jstring JNICALL
Java_com_lirege_perehod_NativeCore_decodeIncy(JNIEnv *env, jobject thiz, jstring key) {
    (void) thiz;
    return call_json_function(env, perehod_mobile_decode_incy, key);
}

JNIEXPORT jstring JNICALL
Java_com_lirege_perehod_NativeCore_parseSubscription(JNIEnv *env, jobject thiz, jstring json) {
    (void) thiz;
    return call_json_function(env, perehod_mobile_parse_subscription, json);
}

JNIEXPORT jstring JNICALL
Java_com_lirege_perehod_NativeCore_buildConfig(JNIEnv *env, jobject thiz, jstring json) {
    (void) thiz;
    return call_json_function(env, perehod_mobile_build_config, json);
}

JNIEXPORT jstring JNICALL
Java_com_lirege_perehod_NativeCore_redact(JNIEnv *env, jobject thiz, jstring text) {
    (void) thiz;
    return call_json_function(env, perehod_mobile_redact, text);
}
