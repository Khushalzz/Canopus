cmake_minimum_required(VERSION 3.22.1)
project(chimera_host C)

add_library(chimera_host SHARED
    src/main/cpp/chimera_host.c
)

target_compile_options(chimera_host PRIVATE -O2 -Wall -Wextra)
target_link_options(chimera_host PRIVATE -Wl,-z,max-page-size=16384)

target_link_libraries(chimera_host
    android
    log
    aaudio
    EGL
    GLESv3
    vulkan
)
