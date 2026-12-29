cmake_minimum_required(VERSION 3.22.1)
project(canopus_host C)

set(CANOPUS_ROOT "${CMAKE_CURRENT_SOURCE_DIR}/../..")
set(SDL2_SRC "${CANOPUS_ROOT}/third_party/SDL2" CACHE PATH "Path to libsdl-org/SDL release-2.32.2")
set(SDL2_PREBUILT_DIR "${CANOPUS_ROOT}/build/android-sdl2/libs/${ANDROID_ABI}" CACHE PATH "Path to built libSDL2.so dir")
set(SDL2_MIXER_SRC "${CANOPUS_ROOT}/third_party/SDL2_mixer" CACHE PATH "Path to libsdl-org/SDL_mixer release-2.8.1")
set(SDL2_MIXER_PREBUILT_DIR "${CANOPUS_ROOT}/build/android-sdl2-mixer/libs/${ANDROID_ABI}" CACHE PATH "Path to built libSDL2_mixer.so dir")
option(CANOPUS_ENABLE_WIN32_RT "Link unified Win32/UCRT runtime into canopus_host" ON)
option(CANOPUS_ENABLE_SDL2_MIXER "Link native arm64-v8a libSDL2_mixer.so into canopus_host" ON)

add_library(SDL2 SHARED IMPORTED)
set_target_properties(SDL2 PROPERTIES IMPORTED_LOCATION "${SDL2_PREBUILT_DIR}/libSDL2.so")

set(CANOPUS_HOST_SRCS
    "${CANOPUS_ROOT}/runtime/android/chimera_sdl2_bridge.c"
    "${CANOPUS_ROOT}/runtime/android/chimera_sdl_entry.c"
)
if(CANOPUS_ENABLE_WIN32_RT)
    list(APPEND CANOPUS_HOST_SRCS
        "${CANOPUS_ROOT}/runtime/win32/chimera_win32_rt.c"
        "${CANOPUS_ROOT}/runtime/win32/chimera_win32_ucrt_ext.c"
    )
endif()

add_library(canopus_host SHARED ${CANOPUS_HOST_SRCS})

target_compile_definitions(canopus_host PRIVATE CHIMERA_SDL2_DYNAMIC_RT=1)
target_include_directories(canopus_host PRIVATE
    "${CANOPUS_ROOT}/rust/crates/chimera-codegen/include"
    "${CANOPUS_ROOT}/runtime/android"
    "${CANOPUS_ROOT}/runtime/win32"
    "${SDL2_SRC}/include"
)
target_compile_options(canopus_host PRIVATE -O2 -Wall -Wextra -Werror=implicit-function-declaration)
target_link_options(canopus_host PRIVATE -Wl,-z,max-page-size=16384 -Wl,-z,common-page-size=16384 -Wl,-z,noexecstack -Wl,--no-undefined)
target_link_libraries(canopus_host SDL2 dl log android m)

if(CANOPUS_ENABLE_SDL2_MIXER)
    add_library(SDL2_mixer SHARED IMPORTED)
    set_target_properties(SDL2_mixer PROPERTIES IMPORTED_LOCATION "${SDL2_MIXER_PREBUILT_DIR}/libSDL2_mixer.so")
    target_compile_definitions(canopus_host PRIVATE CHIMERA_ENABLE_SDL2_MIXER=1 CHIMERA_HAVE_SDL2_MIXER=1)
    target_include_directories(canopus_host PRIVATE "${SDL2_MIXER_SRC}/include")
    target_link_libraries(canopus_host SDL2_mixer)
endif()
