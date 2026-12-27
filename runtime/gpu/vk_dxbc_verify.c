/* Standalone Android ARM64 Vulkan 1.1 verification harness.
 *
 * Loads SPIR-V vertex + fragment shader binaries produced from real SM5 DXBC
 * by `chimera-shader` (`dxbc2spv`), runs an indexed gradient triangle draw call
 * with a real uniform buffer (`cb0`) on hardware GPU, reads back RGBA8 pixels,
 * prints samples + FNV-1a hash + GPU properties, and optionally writes a PPM.
 */
#include "chimera_vk_backend.h"

#include <math.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static uint32_t *read_spv_file(const char *path, size_t *out_words) {
    *out_words = 0;
    FILE *fp = fopen(path, "rb");
    if (!fp) {
        fprintf(stderr, "error: cannot open %s\n", path);
        return NULL;
    }
    if (fseek(fp, 0, SEEK_END) != 0) {
        fclose(fp);
        return NULL;
    }
    long size = ftell(fp);
    if (size < 20 || (size % 4) != 0) {
        fprintf(stderr, "error: invalid SPIR-V size %ld in %s\n", size, path);
        fclose(fp);
        return NULL;
    }
    rewind(fp);
    uint32_t *words = (uint32_t *)malloc((size_t)size);
    if (!words) {
        fclose(fp);
        return NULL;
    }
    if (fread(words, 1, (size_t)size, fp) != (size_t)size) {
        free(words);
        fclose(fp);
        return NULL;
    }
    fclose(fp);
    *out_words = (size_t)size / 4u;
    return words;
}

static void print_pixel(const char *label, const uint8_t *rgba, uint32_t w, uint32_t x, uint32_t y) {
    const uint8_t *p = rgba + ((size_t)y * w + x) * 4u;
    printf("  %-14s (%3u,%3u): RGBA=(%3u, %3u, %3u, %3u)\n", label, x, y, p[0], p[1], p[2], p[3]);
}

static int abs_diff_u8(uint8_t a, uint8_t b) {
    return (a > b) ? (int)(a - b) : (int)(b - a);
}

int main(int argc, char **argv) {
    if (argc < 3 || argc > 6) {
        fprintf(stderr, "usage: %s <tri_vs.spv> <tri_ps.spv> [width=256] [height=256] [out.ppm]\n", argv[0]);
        return 2;
    }
    const char *vs_path = argv[1];
    const char *ps_path = argv[2];
    uint32_t width = (argc >= 4) ? (uint32_t)strtoul(argv[3], NULL, 10) : 256u;
    uint32_t height = (argc >= 5) ? (uint32_t)strtoul(argv[4], NULL, 10) : 256u;
    const char *ppm_path = (argc == 6) ? argv[5] : NULL;
    if (width == 0 || height == 0 || width > 4096 || height > 4096) {
        fprintf(stderr, "error: invalid dimensions %ux%u\n", width, height);
        return 2;
    }

    size_t vs_words_n = 0, ps_words_n = 0;
    uint32_t *vs_words = read_spv_file(vs_path, &vs_words_n);
    uint32_t *ps_words = read_spv_file(ps_path, &ps_words_n);
    if (!vs_words || !ps_words) {
        free(vs_words);
        free(ps_words);
        return 1;
    }

    ChimeraVkContext ctx;
    if (chimera_vk_init(&ctx) != 0) {
        free(vs_words);
        free(ps_words);
        return 1;
    }

    uint32_t api = ctx.phys_props.apiVersion;
    printf("GPU: %s\n", ctx.phys_props.deviceName);
    printf(
        "Vulkan API: %u.%u.%u (vendor=0x%04x device=0x%04x driver=0x%08x)\n",
        VK_VERSION_MAJOR(api),
        VK_VERSION_MINOR(api),
        VK_VERSION_PATCH(api),
        ctx.phys_props.vendorID,
        ctx.phys_props.deviceID,
        ctx.phys_props.driverVersion);

    ChimeraVkRenderTarget rt = {0};
    ChimeraVkBuffer vb = {0}, ib = {0}, cb = {0};
    ChimeraVkPipeline pipe = {0};
    uint8_t *pixels = NULL;
    int rc = 1;

    if (chimera_vk_create_render_target(&ctx, width, height, &rt) != 0) {
        goto cleanup;
    }

    /* Triangle vertices in Vulkan NDC (Y=-1 top, Y=+1 bottom, Z=0.5 strictly inside [0,1]). */
    const ChimeraVkVertex verts[3] = {
        {{-0.6f,  0.6f, 0.5f, 1.0f}, {1.0f, 0.0f, 0.0f, 1.0f}}, /* bottom-left red */
        {{ 0.6f,  0.6f, 0.5f, 1.0f}, {0.0f, 1.0f, 0.0f, 1.0f}}, /* bottom-right green */
        {{ 0.0f, -0.6f, 0.5f, 1.0f}, {0.0f, 0.0f, 1.0f, 1.0f}}, /* top blue */
    };
    const uint16_t indices[3] = {0, 1, 2};
    const ChimeraVkUniforms uniforms = {
        .mvp = {
            1.0f, 0.0f, 0.0f, 0.0f,
            0.0f, 1.0f, 0.0f, 0.0f,
            0.0f, 0.0f, 1.0f, 0.0f,
            0.0f, 0.0f, 0.0f, 1.0f,
        },
        .tint = {1.0f, 0.9f, 0.8f, 1.0f},
        .params = {0.8f, 0.1f, 0.0f, 1.0f},
    };

    if (chimera_vk_create_buffer(&ctx, sizeof(verts), VK_BUFFER_USAGE_VERTEX_BUFFER_BIT, verts, &vb) != 0 ||
        chimera_vk_create_buffer(&ctx, sizeof(indices), VK_BUFFER_USAGE_INDEX_BUFFER_BIT, indices, &ib) != 0 ||
        chimera_vk_create_buffer(&ctx, sizeof(uniforms), VK_BUFFER_USAGE_UNIFORM_BUFFER_BIT, &uniforms, &cb) != 0) {
        goto cleanup;
    }

    if (chimera_vk_create_pipeline(&ctx, &rt, vs_words, vs_words_n, ps_words, ps_words_n, &cb, &pipe) != 0) {
        goto cleanup;
    }

    pixels = (uint8_t *)malloc((size_t)rt.readback_size);
    if (!pixels) {
        goto cleanup;
    }

    const float clear_rgba[4] = {0.05f, 0.08f, 0.15f, 1.0f};
    if (chimera_vk_render_indexed(&ctx, &rt, &pipe, &vb, &ib, 3, clear_rgba, pixels) != 0) {
        goto cleanup;
    }

    uint32_t cx = width / 2, cy = height / 2;
    uint32_t tx = width / 2, ty = height / 4;
    uint32_t blx = (width * 28u) / 100u, bly = (height * 75u) / 100u;
    uint32_t brx = (width * 72u) / 100u, bry = (height * 75u) / 100u;

    printf("Rendered %ux%u RGBA8 samples:\n", width, height);
    print_pixel("corner", pixels, width, 0, 0);
    print_pixel("center", pixels, width, cx, cy);
    print_pixel("top", pixels, width, tx, ty);
    print_pixel("bottom_left", pixels, width, blx, bly);
    print_pixel("bottom_right", pixels, width, brx, bry);

    const uint8_t *bg = pixels;
    size_t non_clear = 0;
    size_t total = (size_t)width * (size_t)height;
    for (size_t i = 0; i < total; i++) {
        const uint8_t *p = pixels + i * 4u;
        if (abs_diff_u8(p[0], bg[0]) > 2 || abs_diff_u8(p[1], bg[1]) > 2 || abs_diff_u8(p[2], bg[2]) > 2) {
            non_clear++;
        }
    }
    uint64_t hash = chimera_vk_fnv1a64(pixels, (size_t)rt.readback_size);
    double cov = 100.0 * (double)non_clear / (double)total;
    printf("Coverage: %zu/%zu pixels (%.2f%%)\n", non_clear, total, cov);
    printf("fnv1a64=0x%016llx\n", (unsigned long long)hash);

    if (ppm_path) {
        if (chimera_vk_write_ppm(ppm_path, pixels, width, height) == 0) {
            printf("Wrote PPM: %s\n", ppm_path);
        } else {
            fprintf(stderr, "warning: failed to write PPM %s\n", ppm_path);
        }
    }

    const uint8_t *pc = pixels + ((size_t)cy * width + cx) * 4u;
    const uint8_t *pt = pixels + ((size_t)ty * width + tx) * 4u;
    const uint8_t *pbl = pixels + ((size_t)bly * width + blx) * 4u;
    const uint8_t *pbr = pixels + ((size_t)bry * width + brx) * 4u;

    int ok = 1;
    /* Expected clear: (13, 20, 38, 255). Expected center: (77, 71, 107, 255). */
    if (abs_diff_u8(bg[0], 13) > 3 || abs_diff_u8(bg[1], 20) > 3 || abs_diff_u8(bg[2], 38) > 3 || bg[3] != 255) {
        fprintf(stderr, "FAIL: clear color mismatch\n");
        ok = 0;
    }
    if (abs_diff_u8(pc[0], 77) > 6 || abs_diff_u8(pc[1], 71) > 6 || abs_diff_u8(pc[2], 107) > 6 || pc[3] != 255) {
        fprintf(stderr, "FAIL: center pixel mismatch (expected ~(77,71,107,255))\n");
        ok = 0;
    }
    if (!(pt[2] > pt[0] && pt[2] > pt[1])) {
        fprintf(stderr, "FAIL: top vertex region is not blue-dominant\n");
        ok = 0;
    }
    if (!(pbl[0] > pbl[1] && pbl[0] > pbl[2])) {
        fprintf(stderr, "FAIL: bottom-left region is not red-dominant\n");
        ok = 0;
    }
    if (!(pbr[1] > pbr[0] && pbr[1] > pbr[2])) {
        fprintf(stderr, "FAIL: bottom-right region is not green-dominant\n");
        ok = 0;
    }
    /* Exact triangle area in NDC [-1,1]^2 is 0.5*1.2*1.2/4.0 = 18.0%. */
    if (cov < 16.0 || cov > 20.0) {
        fprintf(stderr, "FAIL: unexpected triangle coverage %.2f%% (expected ~18.0%%)\n", cov);
        ok = 0;
    }

    if (ok) {
        printf("PASS: DXBC SM5 -> SPIR-V 1.3 -> Vulkan 1.1 hardware render verified!\n");
        rc = 0;
    }

cleanup:
    free(pixels);
    chimera_vk_destroy_pipeline(&ctx, &pipe);
    chimera_vk_destroy_buffer(&ctx, &cb);
    chimera_vk_destroy_buffer(&ctx, &ib);
    chimera_vk_destroy_buffer(&ctx, &vb);
    chimera_vk_destroy_render_target(&ctx, &rt);
    chimera_vk_destroy(&ctx);
    free(vs_words);
    free(ps_words);
    return rc;
}
