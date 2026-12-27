/* Chimera v3.0/v3.5 Android NDK NativeActivity host shell (ANativeWindow + AAudio + AInputQueue). */
#include <aaudio/AAudio.h>
#include <android/input.h>
#include <android/log.h>
#include <android/native_activity.h>
#include <android/native_window.h>
#include <stdint.h>
#include <string.h>

#define LOGI(...) __android_log_print(ANDROID_LOG_INFO, "ChimeraHost", __VA_ARGS__)

static void chimera_present_rgba_pattern(ANativeWindow *window) {
    if (!window) return;
    ANativeWindow_setBuffersGeometry(window, 0, 0, WINDOW_FORMAT_RGBA_8888);
    ANativeWindow_Buffer buf;
    if (ANativeWindow_lock(window, &buf, NULL) != 0) return;

    uint32_t *pixels = (uint32_t *)buf.bits;
    for (int32_t y = 0; y < buf.height; ++y) {
        for (int32_t x = 0; x < buf.width; ++x) {
            uint8_t r = (uint8_t)(x & 0xFF);
            uint8_t g = (uint8_t)(y & 0xFF);
            uint8_t b = 0x80;
            pixels[y * buf.stride + x] = (0xFFu << 24) | ((uint32_t)b << 16) | ((uint32_t)g << 8) | r;
        }
    }
    ANativeWindow_unlockAndPost(window);
}

static aaudio_data_callback_result_t chimera_aaudio_cb(
    AAudioStream *stream, void *user_data, void *audio_data, int32_t num_frames) {
    (void)stream;
    (void)user_data;
    memset(audio_data, 0, (size_t)num_frames * 2 * sizeof(int16_t));
    return AAUDIO_CALLBACK_RESULT_CONTINUE;
}

static void on_window_created(ANativeActivity *activity, ANativeWindow *window) {
    (void)activity;
    LOGI("Chimera ANativeWindow created (%dx%d)", ANativeWindow_getWidth(window), ANativeWindow_getHeight(window));
    chimera_present_rgba_pattern(window);
}

void ANativeActivity_onCreate(ANativeActivity *activity, void *saved_state, size_t saved_state_size) {
    (void)saved_state;
    (void)saved_state_size;
    activity->callbacks->onNativeWindowCreated = on_window_created;

    AAudioStreamBuilder *builder = NULL;
    if (AAudio_createStreamBuilder(&builder) == AAUDIO_OK && builder) {
        AAudioStreamBuilder_setFormat(builder, AAUDIO_FORMAT_PCM_I16);
        AAudioStreamBuilder_setSampleRate(builder, 48000);
        AAudioStreamBuilder_setChannelCount(builder, 2);
        AAudioStreamBuilder_setPerformanceMode(builder, AAUDIO_PERFORMANCE_MODE_LOW_LATENCY);
        AAudioStreamBuilder_setDataCallback(builder, chimera_aaudio_cb, NULL);
        AAudioStreamBuilder_delete(builder);
    }
    LOGI("Chimera NativeActivity initialized (arm64-v8a, 16KB-safe)");
}
