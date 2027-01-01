cmake_minimum_required(VERSION 3.22.1)
project(perehod_jni LANGUAGES C)

set(CMAKE_C_STANDARD 11)
set(CMAKE_C_STANDARD_REQUIRED ON)

# perehod_jni.so — тонкий JNI-shim над C ABI perehod-mobile-core.
# libperehod_mobile_core.so собирается из crates/mobile-core (cargo build --release
# --target <android-target>) и кладётся в app/src/main/jniLibs/<abi>/ (CI/README).
get_filename_component(PEREHOD_REPO_ROOT "${CMAKE_CURRENT_SOURCE_DIR}/../../../../../.." ABSOLUTE)
set(PEREHOD_CORE_INCLUDE_DIR "${PEREHOD_REPO_ROOT}/crates/mobile-core/include")
set(PEREHOD_CORE_LIB "${CMAKE_CURRENT_SOURCE_DIR}/../jniLibs/${ANDROID_ABI}/libperehod_mobile_core.so")

if(NOT EXISTS "${PEREHOD_CORE_LIB}")
    message(FATAL_ERROR "Не найден ${PEREHOD_CORE_LIB}. Соберите perehod-mobile-core под ${ANDROID_ABI} и положите .so в app/src/main/jniLibs/${ANDROID_ABI}/ (см. mobile/README.md).")
endif()

add_library(perehod_mobile_core SHARED IMPORTED)
set_target_properties(perehod_mobile_core PROPERTIES
    IMPORTED_LOCATION "${PEREHOD_CORE_LIB}"
    # Линкуем как -lperehod_mobile_core, чтобы DT_NEEDED содержал только имя
    # библиотеки (она лежит рядом в APK), а не абсолютный путь раннера.
    IMPORTED_NO_SONAME TRUE
)

add_library(perehod_jni SHARED perehod_jni.c)
target_include_directories(perehod_jni PRIVATE "${PEREHOD_CORE_INCLUDE_DIR}")
target_compile_options(perehod_jni PRIVATE -Wall -Wextra -Werror=implicit-function-declaration)
target_link_libraries(perehod_jni PRIVATE perehod_mobile_core log)
