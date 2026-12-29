LOCAL_PATH := $(call my-dir)
CANOPUS_ROOT := $(LOCAL_PATH)/../..
SDL2_SRC ?= $(CANOPUS_ROOT)/third_party/SDL2
SDL2_PREBUILT_SO ?= $(CANOPUS_ROOT)/build/android-sdl2/libs/arm64-v8a/libSDL2.so
SDL2_MIXER_SRC ?= $(CANOPUS_ROOT)/third_party/SDL2_mixer
SDL2_MIXER_PREBUILT_SO ?= $(CANOPUS_ROOT)/build/android-sdl2-mixer/libs/arm64-v8a/libSDL2_mixer.so
ENABLE_WIN32_RT ?= 1
ENABLE_SDL2_MIXER ?= 1

include $(CLEAR_VARS)
LOCAL_MODULE := SDL2
LOCAL_SRC_FILES := $(SDL2_PREBUILT_SO)
LOCAL_EXPORT_C_INCLUDES := $(SDL2_SRC)/include
include $(PREBUILT_SHARED_LIBRARY)

ifeq ($(ENABLE_SDL2_MIXER),1)
include $(CLEAR_VARS)
LOCAL_MODULE := SDL2_mixer
LOCAL_SRC_FILES := $(SDL2_MIXER_PREBUILT_SO)
LOCAL_EXPORT_C_INCLUDES := $(SDL2_MIXER_SRC)/include
include $(PREBUILT_SHARED_LIBRARY)
endif

include $(CLEAR_VARS)
LOCAL_MODULE := canopus_host
LOCAL_SRC_FILES := \
    $(CANOPUS_ROOT)/runtime/android/chimera_sdl2_bridge.c \
    $(CANOPUS_ROOT)/runtime/android/chimera_sdl_entry.c
ifeq ($(ENABLE_WIN32_RT),1)
LOCAL_SRC_FILES += \
    $(CANOPUS_ROOT)/runtime/win32/chimera_win32_rt.c \
    $(CANOPUS_ROOT)/runtime/win32/chimera_win32_ucrt_ext.c
endif
LOCAL_CFLAGS := -O2 -Wall -Wextra -DCHIMERA_SDL2_DYNAMIC_RT=1
LOCAL_C_INCLUDES := \
    $(CANOPUS_ROOT)/rust/crates/chimera-codegen/include \
    $(CANOPUS_ROOT)/runtime/android \
    $(CANOPUS_ROOT)/runtime/win32 \
    $(SDL2_SRC)/include
LOCAL_SHARED_LIBRARIES := SDL2
ifeq ($(ENABLE_SDL2_MIXER),1)
LOCAL_CFLAGS += -DCHIMERA_ENABLE_SDL2_MIXER=1 -DCHIMERA_HAVE_SDL2_MIXER=1
LOCAL_C_INCLUDES += $(SDL2_MIXER_SRC)/include
LOCAL_SHARED_LIBRARIES += SDL2_mixer
endif
LOCAL_LDLIBS := -ldl -llog -landroid -lm
LOCAL_LDFLAGS := -Wl,-z,max-page-size=16384 -Wl,-z,common-page-size=16384 -Wl,-z,noexecstack -Wl,--no-undefined
include $(BUILD_SHARED_LIBRARY)
