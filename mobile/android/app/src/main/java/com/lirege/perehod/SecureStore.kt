package com.lirege.perehod

import android.content.Context
import android.content.SharedPreferences
import androidx.security.crypto.EncryptedSharedPreferences
import androidx.security.crypto.MasterKey

/**
 * Хранилище секретов подписки: EncryptedSharedPreferences (AES-256-GCM для
 * значений, AES-256-SIV для ключей) поверх MasterKey в Android Keystore.
 * Файл исключён из бэкапа/переноса (allowBackup=false + dataExtractionRules).
 */
class SecureStore(context: Context) {
    private val appContext = context.applicationContext
    @Volatile
    private var prefs: SharedPreferences? = null

    private fun open(): SharedPreferences {
        prefs?.let { return it }
        val created = try {
            create(appContext)
        } catch (first: Exception) {
            // Повреждённый ключ/файл: удаляем только зашифрованный файл и создаём заново.
            appContext.deleteSharedPreferences(FILE_NAME)
            create(appContext)
        }
        prefs = created
        return created
    }

    private fun create(context: Context): SharedPreferences {
        val masterKey = MasterKey.Builder(context)
            .setKeyScheme(MasterKey.KeyScheme.AES256_GCM)
            .build()
        return EncryptedSharedPreferences.create(
            context,
            FILE_NAME,
            masterKey,
            EncryptedSharedPreferences.PrefKeyEncryptionScheme.AES256_SIV,
            EncryptedSharedPreferences.PrefValueEncryptionScheme.AES256_GCM,
        )
    }

    fun getString(key: String): String? {
        return try {
            open().getString(key, null)
        } catch (e: Exception) {
            null
        }
    }

    fun putString(key: String, value: String) {
        open().edit().putString(key, value).apply()
    }

    fun remove(vararg keys: String) {
        val editor = open().edit()
        for (key in keys) {
            editor.remove(key)
        }
        editor.apply()
    }

    companion object {
        private const val FILE_NAME = "perehod_secrets"
    }
}
