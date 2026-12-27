/* Canopus v2.5 Vulkan 1.1 hardware backend and DXBC->SPIR-V offscreen runner. */
#ifndef CHIMERA_VK_BACKEND_H
#define CHIMERA_VK_BACKEND_H

#include <stddef.h>
#include <stdint.h>
#include <vulkan/vulkan.h>

#include "chimera_vm.h"

#ifdef __cplusplus
extern "C" {
#endif

typedef struct {
    float pos[4];
    float color[4];
} ChimeraVkVertex;

typedef struct {
    float mvp[16];    /* cb0[0..3]: row-major 4x4 matrix for dp4 transform */
    float tint[4];    /* cb0[4]: per-channel RGBA tint */
    float params[4];  /* cb0[5]: (scale, bias, clamp_lo, clamp_hi) */
} ChimeraVkUniforms;

typedef struct {
    VkInstance                       instance;
    VkPhysicalDevice                 physical_device;
    VkDevice                         device;
    VkQueue                          graphics_queue;
    uint32_t                         queue_family_index;
    VkCommandPool                    command_pool;
    VkPhysicalDeviceProperties       phys_props;
    VkPhysicalDeviceMemoryProperties mem_props;
} ChimeraVkContext;

typedef struct {
    uint32_t       width;
    uint32_t       height;
    VkImage        color_image;
    VkDeviceMemory color_memory;
    VkImageView    color_view;
    VkRenderPass   render_pass;
    VkFramebuffer  framebuffer;
    VkBuffer       readback_buffer;
    VkDeviceMemory readback_memory;
    VkDeviceSize   readback_size;
    int            readback_coherent;
} ChimeraVkRenderTarget;

typedef struct {
    VkBuffer       buffer;
    VkDeviceMemory memory;
    VkDeviceSize   size;
    int            coherent;
} ChimeraVkBuffer;

typedef struct {
    VkShaderModule        vs_module;
    VkShaderModule        ps_module;
    VkDescriptorSetLayout desc_set_layout;
    VkDescriptorPool      desc_pool;
    VkDescriptorSet       desc_set;
    VkPipelineLayout      pipeline_layout;
    VkPipeline            pipeline;
} ChimeraVkPipeline;

int  chimera_vk_init(ChimeraVkContext *ctx);
void chimera_vk_destroy(ChimeraVkContext *ctx);

int  chimera_vk_create_render_target(
    const ChimeraVkContext *ctx,
    uint32_t width,
    uint32_t height,
    ChimeraVkRenderTarget *rt);
void chimera_vk_destroy_render_target(
    const ChimeraVkContext *ctx,
    ChimeraVkRenderTarget *rt);

int  chimera_vk_create_buffer(
    const ChimeraVkContext *ctx,
    VkDeviceSize size,
    VkBufferUsageFlags usage,
    const void *initial_data,
    ChimeraVkBuffer *out_buf);
void chimera_vk_destroy_buffer(const ChimeraVkContext *ctx, ChimeraVkBuffer *buf);

int  chimera_vk_create_shader_module(
    const ChimeraVkContext *ctx,
    const uint32_t *words,
    size_t word_count,
    VkShaderModule *out_module);

int  chimera_vk_create_pipeline(
    const ChimeraVkContext *ctx,
    const ChimeraVkRenderTarget *rt,
    const uint32_t *vs_words,
    size_t vs_word_count,
    const uint32_t *ps_words,
    size_t ps_word_count,
    const ChimeraVkBuffer *uniform_buf,
    ChimeraVkPipeline *out_pipe);
void chimera_vk_destroy_pipeline(const ChimeraVkContext *ctx, ChimeraVkPipeline *pipe);

int  chimera_vk_render_indexed(
    const ChimeraVkContext *ctx,
    const ChimeraVkRenderTarget *rt,
    const ChimeraVkPipeline *pipe,
    const ChimeraVkBuffer *vertex_buf,
    const ChimeraVkBuffer *index_buf,
    uint32_t index_count,
    const float clear_rgba[4],
    uint8_t *out_rgba_bytes);

uint64_t chimera_vk_fnv1a64(const uint8_t *data, size_t len);
int      chimera_vk_write_ppm(const char *path, const uint8_t *rgba, uint32_t width, uint32_t height);

/* Guest thunk bridge hook matching chimera_vm.h conventions for Vulkan/D3D11 calls. */
int chimera_vulkan_thunk(
    ChimeraVm *vm,
    const ChimeraExtStub *stub,
    uint64_t pc,
    uint64_t *next_pc_out);

#ifdef __cplusplus
}
#endif

#endif /* CHIMERA_VK_BACKEND_H */
