cmake_minimum_required(VERSION 3.22.1)
project(canopus_host C)

set(CANOPUS_ROOT "${CMAKE_CURRENT_SOURCE_DIR}/../..")
set(SDL2_SRC "${CANOPUS_EXTERNAL_SDL2}" CACHE PATH "Path to libsdl-org/SDL release-2.32.2")
set(SDL2_PREBUILT_DIR "${CANOPUS_ROOT}/build/android-sdl2/libs/${ANDROID_ABI}" CACHE PATH "Path to built libSDL2.so dir")

add_library(SDL2 SHARED IMPORTED)
set_target_properties(SDL2 PROPERTIES IMPORTED_LOCATION "${SDL2_PREBUILT_DIR}/libSDL2.so")

add_library(canopus_host SHARED
    "${CANOPUS_ROOT}/runtime/android/chimera_sdl2_bridge.c"
    "${CANOPUS_ROOT}/runtime/android/chimera_sdl_entry.c"
)

target_compile_definitions(canopus_host PRIVATE CHIMERA_SDL2_DYNAMIC_RT=1)
target_include_directories(canopus_host PRIVATE
    "${CANOPUS_ROOT}/rust/crates/chimera-codegen/include"
    "${CANOPUS_ROOT}/runtime/android"
    "${SDL2_SRC}/include"
)
target_compile_options(canopus_host PRIVATE -O2 -Wall -Wextra -Werror=implicit-function-declaration)
target_link_options(canopus_host PRIVATE -Wl,-z,max-page-size=16384 -Wl,-z,noexecstack -Wl,--no-undefined)
target_link_libraries(canopus_host SDL2 dl log android)
