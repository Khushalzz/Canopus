LOCAL_PATH := $(call my-dir)
CANOPUS_ROOT := $(LOCAL_PATH)/../..
SDL2_SRC ?= /home/etamania/canopus-external/sdl2
SDL2_PREBUILT_SO ?= $(CANOPUS_ROOT)/build/android-sdl2/libs/arm64-v8a/libSDL2.so

include $(CLEAR_VARS)
LOCAL_MODULE := SDL2
LOCAL_SRC_FILES := $(SDL2_PREBUILT_SO)
LOCAL_EXPORT_C_INCLUDES := $(SDL2_SRC)/include
include $(PREBUILT_SHARED_LIBRARY)

include $(CLEAR_VARS)
LOCAL_MODULE := canopus_host
LOCAL_SRC_FILES := \
    $(CANOPUS_ROOT)/runtime/android/chimera_sdl2_bridge.c \
    $(CANOPUS_ROOT)/runtime/android/chimera_sdl_entry.c
LOCAL_CFLAGS := -O2 -Wall -Wextra -DCHIMERA_SDL2_DYNAMIC_RT=1
LOCAL_C_INCLUDES := \
    $(CANOPUS_ROOT)/rust/crates/chimera-codegen/include \
    $(CANOPUS_ROOT)/runtime/android \
    $(SDL2_SRC)/include
LOCAL_SHARED_LIBRARIES := SDL2
LOCAL_LDLIBS := -ldl -llog -landroid
LOCAL_LDFLAGS := -Wl,-z,max-page-size=16384 -Wl,-z,noexecstack -Wl,--no-undefined
include $(BUILD_SHARED_LIBRARY)
