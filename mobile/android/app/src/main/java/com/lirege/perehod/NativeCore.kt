package com.lirege.perehod

/**
 * JNI-обёртка над C ABI `perehod-mobile-core` (`libperehod_mobile_core.so`).
 *
 * Нативная библиотека `libperehod_jni.so` (app/src/main/cpp/perehod_jni.c)
 * вызывает `perehod_mobile_*`, копирует результат в jstring и сама освобождает
 * malloc-строку через `perehod_mobile_free_string` — в Kotlin ручного free нет.
 * Все JSON-функции возвращают строку JSON; ошибки — `{"ok":false,"error":"…"}`.
 */
object NativeCore {
    init {
        System.loadLibrary("perehod_jni")
    }

    external fun version(): String

    external fun decodeIncy(key: String): String

    external fun parseSubscription(json: String): String

    external fun buildConfig(json: String): String

    external fun redact(text: String): String
}
