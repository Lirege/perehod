import java.io.File

plugins {
    id("com.android.application")
    id("org.jetbrains.kotlin.android")
    id("org.jetbrains.kotlin.plugin.compose")
}

// libbox.aar собирается из тега sing-box v1.14.11 (см. mobile/README.md и CI)
// и кладётся в app/libs/libbox.aar. Без него приложение не компилируется:
// исходники не содержат заглушек libbox.
val libboxAar: File = file("libs/libbox.aar")
if (!libboxAar.exists()) {
    throw GradleException(
        "Не найден ${libboxAar.path}. Соберите libbox.aar из sing-box v1.14.11 " +
            "(см. mobile/README.md, раздел «Сборка libbox.aar») и положите его в app/libs/.",
    )
}

android {
    namespace = "com.lirege.perehod"
    compileSdk = 35
    ndkVersion = "28.0.13004108"

    defaultConfig {
        applicationId = "com.lirege.perehod"
        minSdk = 26
        targetSdk = 35
        versionCode = 1
        versionName = "0.8.0-dev"

        ndk {
            abiFilters += listOf("arm64-v8a", "armeabi-v7a", "x86_64")
        }
        externalNativeBuild {
            cmake {
                cFlags += listOf("-Wall", "-Wextra")
            }
        }
    }

    externalNativeBuild {
        cmake {
            path = file("src/main/cpp/CMakeLists.txt")
            version = "3.22.1"
        }
    }

    buildTypes {
        debug {
            isMinifyEnabled = false
        }
        release {
            isMinifyEnabled = false
        }
    }

    compileOptions {
        sourceCompatibility = JavaVersion.VERSION_17
        targetCompatibility = JavaVersion.VERSION_17
    }
    kotlinOptions {
        jvmTarget = "17"
    }
    buildFeatures {
        compose = true
        buildConfig = true
    }
    packaging {
        resources {
            excludes += "/META-INF/{AL2.0,LGPL2.1}"
        }
        jniLibs {
            // Как в SFA: сжатые .so в APK (extract при установке) заметно
            // уменьшают размер debug-APK с тремя ABI libbox.
            useLegacyPackaging = true
        }
    }
}

dependencies {
    // libbox (sing-box v1.14.11): Java-классы io.nekohasekai.libbox + jni/*/libgojni.so
    implementation(files(libboxAar))

    implementation(platform("androidx.compose:compose-bom:2024.12.01"))
    implementation("androidx.compose.ui:ui")
    implementation("androidx.compose.foundation:foundation")
    implementation("androidx.compose.material3:material3")
    implementation("androidx.compose.material:material-icons-core")
    implementation("androidx.compose.ui:ui-tooling-preview")
    debugImplementation("androidx.compose.ui:ui-tooling")

    implementation("androidx.activity:activity-compose:1.9.3")
    implementation("androidx.core:core-ktx:1.15.0")
    implementation("androidx.lifecycle:lifecycle-runtime-ktx:2.8.7")
    implementation("androidx.lifecycle:lifecycle-viewmodel-ktx:2.8.7")
    implementation("androidx.lifecycle:lifecycle-viewmodel-compose:2.8.7")
    implementation("androidx.security:security-crypto:1.1.0-alpha06")
    implementation("org.jetbrains.kotlinx:kotlinx-coroutines-android:1.9.0")

    testImplementation("junit:junit:4.13.2")
}
