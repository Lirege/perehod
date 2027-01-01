// Perehod Mobile (Android 0.8.0-dev).
// Стабильная связка: AGP 8.7.3 + Kotlin 2.0.21 + Gradle 8.9 + JDK 17 + compileSdk 35.
// compileSdk 35 выбран вместо 37 из S9 как стабильно доступный в AGP 8.7.3;
// libbox.aar (minSdk 24) и NDK r28 (28.0.13004108) с ней совместимы.
plugins {
    id("com.android.application") version "8.7.3" apply false
    id("org.jetbrains.kotlin.android") version "2.0.21" apply false
    id("org.jetbrains.kotlin.plugin.compose") version "2.0.21" apply false
}
