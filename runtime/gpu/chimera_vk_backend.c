/* Canopus v2.5 real Vulkan 1.1 offscreen backend and VM thunk bridge. */
#include "chimera_vk_backend.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#ifdef __ANDROID__
#include <android/log.h>
#define VK_LOGE(...) __android_log_print(ANDROID_LOG_ERROR, "chimera_vk", __VA_ARGS__)
#else
#define VK_LOGE(...) do { fprintf(stderr, "[chimera_vk] " __VA_ARGS__); fputc('\n', stderr); } while (0)
#endif

static int find_memory_type(
    const ChimeraVkContext *ctx,
    uint32_t type_filter,
    VkMemoryPropertyFlags required,
    uint32_t *out_index) {
    for (uint32_t i = 0; i < ctx->mem_props.memoryTypeCount; i++) {
        if ((type_filter & (1u << i)) &&
            (ctx->mem_props.memoryTypes[i].propertyFlags & required) == required) {
            *out_index = i;
            return 1;
        }
    }
    return 0;
}

int chimera_vk_init(ChimeraVkContext *ctx) {
    memset(ctx, 0, sizeof(*ctx));

    VkApplicationInfo app_info = {0};
    app_info.sType = VK_STRUCTURE_TYPE_APPLICATION_INFO;
    app_info.pApplicationName = "canopus_vk_dxbc";
    app_info.applicationVersion = VK_MAKE_VERSION(2, 5, 0);
    app_info.pEngineName = "chimera-gpu";
    app_info.engineVersion = VK_MAKE_VERSION(2, 5, 0);
    app_info.apiVersion = VK_API_VERSION_1_1;

    VkInstanceCreateInfo inst_ci = {0};
    inst_ci.sType = VK_STRUCTURE_TYPE_INSTANCE_CREATE_INFO;
    inst_ci.pApplicationInfo = &app_info;

    VkResult res = vkCreateInstance(&inst_ci, NULL, &ctx->instance);
    if (res != VK_SUCCESS) {
        VK_LOGE("vkCreateInstance failed: %d", (int)res);
        return -1;
    }

    uint32_t gpu_count = 0;
    res = vkEnumeratePhysicalDevices(ctx->instance, &gpu_count, NULL);
    if (res != VK_SUCCESS || gpu_count == 0) {
        VK_LOGE("vkEnumeratePhysicalDevices returned %d (count=%u)", (int)res, gpu_count);
        chimera_vk_destroy(ctx);
        return -1;
    }

    VkPhysicalDevice *gpus = (VkPhysicalDevice *)calloc(gpu_count, sizeof(VkPhysicalDevice));
    if (!gpus) {
        chimera_vk_destroy(ctx);
        return -1;
    }
    res = vkEnumeratePhysicalDevices(ctx->instance, &gpu_count, gpus);
    if (res != VK_SUCCESS) {
        free(gpus);
        chimera_vk_destroy(ctx);
        return -1;
    }

    int chosen_gpu = -1;
    uint32_t chosen_qf = 0;
    for (uint32_t i = 0; i < gpu_count; i++) {
        VkPhysicalDeviceProperties props;
        vkGetPhysicalDeviceProperties(gpus[i], &props);
        uint32_t qf_count = 0;
        vkGetPhysicalDeviceQueueFamilyProperties(gpus[i], &qf_count, NULL);
        if (qf_count == 0) {
            continue;
        }
        VkQueueFamilyProperties *qfs =
            (VkQueueFamilyProperties *)calloc(qf_count, sizeof(VkQueueFamilyProperties));
        if (!qfs) {
            continue;
        }
        vkGetPhysicalDeviceQueueFamilyProperties(gpus[i], &qf_count, qfs);
        for (uint32_t q = 0; q < qf_count; q++) {
            if (qfs[q].queueFlags & VK_QUEUE_GRAPHICS_BIT) {
                int is_hw = (props.deviceType == VK_PHYSICAL_DEVICE_TYPE_DISCRETE_GPU ||
                             props.deviceType == VK_PHYSICAL_DEVICE_TYPE_INTEGRATED_GPU);
                if (chosen_gpu < 0 || is_hw) {
                    chosen_gpu = (int)i;
                    chosen_qf = q;
                    if (is_hw) {
                        break;
                    }
                }
            }
        }
        free(qfs);
        if (chosen_gpu == (int)i &&
            (props.deviceType == VK_PHYSICAL_DEVICE_TYPE_DISCRETE_GPU ||
             props.deviceType == VK_PHYSICAL_DEVICE_TYPE_INTEGRATED_GPU)) {
            break;
        }
    }

    if (chosen_gpu < 0) {
        VK_LOGE("No Vulkan graphics queue family found");
        free(gpus);
        chimera_vk_destroy(ctx);
        return -1;
    }

    ctx->physical_device = gpus[chosen_gpu];
    ctx->queue_family_index = chosen_qf;
    free(gpus);

    vkGetPhysicalDeviceProperties(ctx->physical_device, &ctx->phys_props);
    vkGetPhysicalDeviceMemoryProperties(ctx->physical_device, &ctx->mem_props);

    float queue_prio = 1.0f;
    VkDeviceQueueCreateInfo q_ci = {0};
    q_ci.sType = VK_STRUCTURE_TYPE_DEVICE_QUEUE_CREATE_INFO;
    q_ci.queueFamilyIndex = ctx->queue_family_index;
    q_ci.queueCount = 1;
    q_ci.pQueuePriorities = &queue_prio;

    VkDeviceCreateInfo dev_ci = {0};
    dev_ci.sType = VK_STRUCTURE_TYPE_DEVICE_CREATE_INFO;
    dev_ci.queueCreateInfoCount = 1;
    dev_ci.pQueueCreateInfos = &q_ci;

    res = vkCreateDevice(ctx->physical_device, &dev_ci, NULL, &ctx->device);
    if (res != VK_SUCCESS) {
        VK_LOGE("vkCreateDevice failed: %d", (int)res);
        chimera_vk_destroy(ctx);
        return -1;
    }

    vkGetDeviceQueue(ctx->device, ctx->queue_family_index, 0, &ctx->graphics_queue);

    VkCommandPoolCreateInfo pool_ci = {0};
    pool_ci.sType = VK_STRUCTURE_TYPE_COMMAND_POOL_CREATE_INFO;
    pool_ci.queueFamilyIndex = ctx->queue_family_index;
    pool_ci.flags = VK_COMMAND_POOL_CREATE_RESET_COMMAND_BUFFER_BIT;

    res = vkCreateCommandPool(ctx->device, &pool_ci, NULL, &ctx->command_pool);
    if (res != VK_SUCCESS) {
        VK_LOGE("vkCreateCommandPool failed: %d", (int)res);
        chimera_vk_destroy(ctx);
        return -1;
    }

    return 0;
}

void chimera_vk_destroy(ChimeraVkContext *ctx) {
    if (!ctx) {
        return;
    }
    if (ctx->device) {
        vkDeviceWaitIdle(ctx->device);
        if (ctx->command_pool) {
            vkDestroyCommandPool(ctx->device, ctx->command_pool, NULL);
        }
        vkDestroyDevice(ctx->device, NULL);
    }
    if (ctx->instance) {
        vkDestroyInstance(ctx->instance, NULL);
    }
    memset(ctx, 0, sizeof(*ctx));
}

int chimera_vk_create_render_target(
    const ChimeraVkContext *ctx,
    uint32_t width,
    uint32_t height,
    ChimeraVkRenderTarget *rt) {
    memset(rt, 0, sizeof(*rt));
    if (width == 0 || height == 0) {
        return -1;
    }
    rt->width = width;
    rt->height = height;
    rt->readback_size = (VkDeviceSize)width * (VkDeviceSize)height * 4u;

    VkImageCreateInfo img_ci = {0};
    img_ci.sType = VK_STRUCTURE_TYPE_IMAGE_CREATE_INFO;
    img_ci.imageType = VK_IMAGE_TYPE_2D;
    img_ci.format = VK_FORMAT_R8G8B8A8_UNORM;
    img_ci.extent.width = width;
    img_ci.extent.height = height;
    img_ci.extent.depth = 1;
    img_ci.mipLevels = 1;
    img_ci.arrayLayers = 1;
    img_ci.samples = VK_SAMPLE_COUNT_1_BIT;
    img_ci.tiling = VK_IMAGE_TILING_OPTIMAL;
    img_ci.usage = VK_IMAGE_USAGE_COLOR_ATTACHMENT_BIT | VK_IMAGE_USAGE_TRANSFER_SRC_BIT;
    img_ci.sharingMode = VK_SHARING_MODE_EXCLUSIVE;
    img_ci.initialLayout = VK_IMAGE_LAYOUT_UNDEFINED;

    VkResult res = vkCreateImage(ctx->device, &img_ci, NULL, &rt->color_image);
    if (res != VK_SUCCESS) {
        VK_LOGE("vkCreateImage failed: %d", (int)res);
        goto fail;
    }

    VkMemoryRequirements img_req;
    vkGetImageMemoryRequirements(ctx->device, rt->color_image, &img_req);
    uint32_t img_mem_idx = 0;
    if (!find_memory_type(ctx, img_req.memoryTypeBits, VK_MEMORY_PROPERTY_DEVICE_LOCAL_BIT, &img_mem_idx) &&
        !find_memory_type(ctx, img_req.memoryTypeBits, 0, &img_mem_idx)) {
        VK_LOGE("No memory type for color image");
        goto fail;
    }
    VkMemoryAllocateInfo img_alloc = {0};
    img_alloc.sType = VK_STRUCTURE_TYPE_MEMORY_ALLOCATE_INFO;
    img_alloc.allocationSize = img_req.size;
    img_alloc.memoryTypeIndex = img_mem_idx;
    res = vkAllocateMemory(ctx->device, &img_alloc, NULL, &rt->color_memory);
    if (res != VK_SUCCESS) {
        VK_LOGE("vkAllocateMemory(color) failed: %d", (int)res);
        goto fail;
    }
    res = vkBindImageMemory(ctx->device, rt->color_image, rt->color_memory, 0);
    if (res != VK_SUCCESS) {
        VK_LOGE("vkBindImageMemory failed: %d", (int)res);
        goto fail;
    }

    VkImageViewCreateInfo view_ci = {0};
    view_ci.sType = VK_STRUCTURE_TYPE_IMAGE_VIEW_CREATE_INFO;
    view_ci.image = rt->color_image;
    view_ci.viewType = VK_IMAGE_VIEW_TYPE_2D;
    view_ci.format = VK_FORMAT_R8G8B8A8_UNORM;
    view_ci.subresourceRange.aspectMask = VK_IMAGE_ASPECT_COLOR_BIT;
    view_ci.subresourceRange.levelCount = 1;
    view_ci.subresourceRange.layerCount = 1;
    res = vkCreateImageView(ctx->device, &view_ci, NULL, &rt->color_view);
    if (res != VK_SUCCESS) {
        VK_LOGE("vkCreateImageView failed: %d", (int)res);
        goto fail;
    }

    VkAttachmentDescription color_att = {0};
    color_att.format = VK_FORMAT_R8G8B8A8_UNORM;
    color_att.samples = VK_SAMPLE_COUNT_1_BIT;
    color_att.loadOp = VK_ATTACHMENT_LOAD_OP_CLEAR;
    color_att.storeOp = VK_ATTACHMENT_STORE_OP_STORE;
    color_att.stencilLoadOp = VK_ATTACHMENT_LOAD_OP_DONT_CARE;
    color_att.stencilStoreOp = VK_ATTACHMENT_STORE_OP_DONT_CARE;
    color_att.initialLayout = VK_IMAGE_LAYOUT_UNDEFINED;
    color_att.finalLayout = VK_IMAGE_LAYOUT_COLOR_ATTACHMENT_OPTIMAL;

    VkAttachmentReference color_ref = {0};
    color_ref.attachment = 0;
    color_ref.layout = VK_IMAGE_LAYOUT_COLOR_ATTACHMENT_OPTIMAL;

    VkSubpassDescription subpass = {0};
    subpass.pipelineBindPoint = VK_PIPELINE_BIND_POINT_GRAPHICS;
    subpass.colorAttachmentCount = 1;
    subpass.pColorAttachments = &color_ref;

    VkSubpassDependency deps[2] = {0};
    deps[0].srcSubpass = VK_SUBPASS_EXTERNAL;
    deps[0].dstSubpass = 0;
    deps[0].srcStageMask = VK_PIPELINE_STAGE_COLOR_ATTACHMENT_OUTPUT_BIT;
    deps[0].srcAccessMask = 0;
    deps[0].dstStageMask = VK_PIPELINE_STAGE_COLOR_ATTACHMENT_OUTPUT_BIT;
    deps[0].dstAccessMask =
        VK_ACCESS_COLOR_ATTACHMENT_READ_BIT | VK_ACCESS_COLOR_ATTACHMENT_WRITE_BIT;

    deps[1].srcSubpass = 0;
    deps[1].dstSubpass = VK_SUBPASS_EXTERNAL;
    deps[1].srcStageMask = VK_PIPELINE_STAGE_COLOR_ATTACHMENT_OUTPUT_BIT;
    deps[1].srcAccessMask = VK_ACCESS_COLOR_ATTACHMENT_WRITE_BIT;
    deps[1].dstStageMask = VK_PIPELINE_STAGE_TRANSFER_BIT;
    deps[1].dstAccessMask = VK_ACCESS_TRANSFER_READ_BIT;

    VkRenderPassCreateInfo rp_ci = {0};
    rp_ci.sType = VK_STRUCTURE_TYPE_RENDER_PASS_CREATE_INFO;
    rp_ci.attachmentCount = 1;
    rp_ci.pAttachments = &color_att;
    rp_ci.subpassCount = 1;
    rp_ci.pSubpasses = &subpass;
    rp_ci.dependencyCount = 2;
    rp_ci.pDependencies = deps;
    res = vkCreateRenderPass(ctx->device, &rp_ci, NULL, &rt->render_pass);
    if (res != VK_SUCCESS) {
        VK_LOGE("vkCreateRenderPass failed: %d", (int)res);
        goto fail;
    }

    VkFramebufferCreateInfo fb_ci = {0};
    fb_ci.sType = VK_STRUCTURE_TYPE_FRAMEBUFFER_CREATE_INFO;
    fb_ci.renderPass = rt->render_pass;
    fb_ci.attachmentCount = 1;
    fb_ci.pAttachments = &rt->color_view;
    fb_ci.width = width;
    fb_ci.height = height;
    fb_ci.layers = 1;
    res = vkCreateFramebuffer(ctx->device, &fb_ci, NULL, &rt->framebuffer);
    if (res != VK_SUCCESS) {
        VK_LOGE("vkCreateFramebuffer failed: %d", (int)res);
        goto fail;
    }

    VkBufferCreateInfo buf_ci = {0};
    buf_ci.sType = VK_STRUCTURE_TYPE_BUFFER_CREATE_INFO;
    buf_ci.size = rt->readback_size;
    buf_ci.usage = VK_BUFFER_USAGE_TRANSFER_DST_BIT;
    buf_ci.sharingMode = VK_SHARING_MODE_EXCLUSIVE;
    res = vkCreateBuffer(ctx->device, &buf_ci, NULL, &rt->readback_buffer);
    if (res != VK_SUCCESS) {
        VK_LOGE("vkCreateBuffer(readback) failed: %d", (int)res);
        goto fail;
    }

    VkMemoryRequirements buf_req;
    vkGetBufferMemoryRequirements(ctx->device, rt->readback_buffer, &buf_req);
    uint32_t rb_mem_idx = 0;
    VkMemoryPropertyFlags coh =
        VK_MEMORY_PROPERTY_HOST_VISIBLE_BIT | VK_MEMORY_PROPERTY_HOST_COHERENT_BIT;
    if (find_memory_type(ctx, buf_req.memoryTypeBits, coh | VK_MEMORY_PROPERTY_HOST_CACHED_BIT, &rb_mem_idx) ||
        find_memory_type(ctx, buf_req.memoryTypeBits, coh, &rb_mem_idx)) {
        rt->readback_coherent = 1;
    } else if (find_memory_type(ctx, buf_req.memoryTypeBits, VK_MEMORY_PROPERTY_HOST_VISIBLE_BIT, &rb_mem_idx)) {
        rt->readback_coherent = 0;
    } else {
        VK_LOGE("No host-visible memory type for readback buffer");
        goto fail;
    }

    VkMemoryAllocateInfo rb_alloc = {0};
    rb_alloc.sType = VK_STRUCTURE_TYPE_MEMORY_ALLOCATE_INFO;
    rb_alloc.allocationSize = buf_req.size;
    rb_alloc.memoryTypeIndex = rb_mem_idx;
    res = vkAllocateMemory(ctx->device, &rb_alloc, NULL, &rt->readback_memory);
    if (res != VK_SUCCESS) {
        VK_LOGE("vkAllocateMemory(readback) failed: %d", (int)res);
        goto fail;
    }
    res = vkBindBufferMemory(ctx->device, rt->readback_buffer, rt->readback_memory, 0);
    if (res != VK_SUCCESS) {
        VK_LOGE("vkBindBufferMemory(readback) failed: %d", (int)res);
        goto fail;
    }
    return 0;

fail:
    chimera_vk_destroy_render_target(ctx, rt);
    return -1;
}

void chimera_vk_destroy_render_target(const ChimeraVkContext *ctx, ChimeraVkRenderTarget *rt) {
    if (!ctx || !ctx->device || !rt) {
        return;
    }
    if (rt->readback_buffer) {
        vkDestroyBuffer(ctx->device, rt->readback_buffer, NULL);
    }
    if (rt->readback_memory) {
        vkFreeMemory(ctx->device, rt->readback_memory, NULL);
    }
    if (rt->framebuffer) {
        vkDestroyFramebuffer(ctx->device, rt->framebuffer, NULL);
    }
    if (rt->render_pass) {
        vkDestroyRenderPass(ctx->device, rt->render_pass, NULL);
    }
    if (rt->color_view) {
        vkDestroyImageView(ctx->device, rt->color_view, NULL);
    }
    if (rt->color_image) {
        vkDestroyImage(ctx->device, rt->color_image, NULL);
    }
    if (rt->color_memory) {
        vkFreeMemory(ctx->device, rt->color_memory, NULL);
    }
    memset(rt, 0, sizeof(*rt));
}

int chimera_vk_create_buffer(
    const ChimeraVkContext *ctx,
    VkDeviceSize size,
    VkBufferUsageFlags usage,
    const void *initial_data,
    ChimeraVkBuffer *out_buf) {
    memset(out_buf, 0, sizeof(*out_buf));
    out_buf->size = size;

    VkBufferCreateInfo ci = {0};
    ci.sType = VK_STRUCTURE_TYPE_BUFFER_CREATE_INFO;
    ci.size = size;
    ci.usage = usage;
    ci.sharingMode = VK_SHARING_MODE_EXCLUSIVE;

    VkResult res = vkCreateBuffer(ctx->device, &ci, NULL, &out_buf->buffer);
    if (res != VK_SUCCESS) {
        VK_LOGE("vkCreateBuffer failed: %d", (int)res);
        return -1;
    }

    VkMemoryRequirements req;
    vkGetBufferMemoryRequirements(ctx->device, out_buf->buffer, &req);
    uint32_t mem_idx = 0;
    VkMemoryPropertyFlags coh =
        VK_MEMORY_PROPERTY_HOST_VISIBLE_BIT | VK_MEMORY_PROPERTY_HOST_COHERENT_BIT;
    if (find_memory_type(ctx, req.memoryTypeBits, coh, &mem_idx)) {
        out_buf->coherent = 1;
    } else if (find_memory_type(ctx, req.memoryTypeBits, VK_MEMORY_PROPERTY_HOST_VISIBLE_BIT, &mem_idx)) {
        out_buf->coherent = 0;
    } else {
        VK_LOGE("No host-visible memory type for buffer");
        chimera_vk_destroy_buffer(ctx, out_buf);
        return -1;
    }

    VkMemoryAllocateInfo ai = {0};
    ai.sType = VK_STRUCTURE_TYPE_MEMORY_ALLOCATE_INFO;
    ai.allocationSize = req.size;
    ai.memoryTypeIndex = mem_idx;
    res = vkAllocateMemory(ctx->device, &ai, NULL, &out_buf->memory);
    if (res != VK_SUCCESS) {
        VK_LOGE("vkAllocateMemory(buffer) failed: %d", (int)res);
        chimera_vk_destroy_buffer(ctx, out_buf);
        return -1;
    }

    res = vkBindBufferMemory(ctx->device, out_buf->buffer, out_buf->memory, 0);
    if (res != VK_SUCCESS) {
        VK_LOGE("vkBindBufferMemory failed: %d", (int)res);
        chimera_vk_destroy_buffer(ctx, out_buf);
        return -1;
    }

    if (initial_data && size > 0) {
        void *mapped = NULL;
        res = vkMapMemory(ctx->device, out_buf->memory, 0, size, 0, &mapped);
        if (res != VK_SUCCESS) {
            VK_LOGE("vkMapMemory(upload) failed: %d", (int)res);
            chimera_vk_destroy_buffer(ctx, out_buf);
            return -1;
        }
        memcpy(mapped, initial_data, (size_t)size);
        if (!out_buf->coherent) {
            VkMappedMemoryRange range = {0};
            range.sType = VK_STRUCTURE_TYPE_MAPPED_MEMORY_RANGE;
            range.memory = out_buf->memory;
            range.offset = 0;
            range.size = VK_WHOLE_SIZE;
            vkFlushMappedMemoryRanges(ctx->device, 1, &range);
        }
        vkUnmapMemory(ctx->device, out_buf->memory);
    }
    return 0;
}

void chimera_vk_destroy_buffer(const ChimeraVkContext *ctx, ChimeraVkBuffer *buf) {
    if (!ctx || !ctx->device || !buf) {
        return;
    }
    if (buf->buffer) {
        vkDestroyBuffer(ctx->device, buf->buffer, NULL);
    }
    if (buf->memory) {
        vkFreeMemory(ctx->device, buf->memory, NULL);
    }
    memset(buf, 0, sizeof(*buf));
}

int chimera_vk_create_shader_module(
    const ChimeraVkContext *ctx,
    const uint32_t *words,
    size_t word_count,
    VkShaderModule *out_module) {
    *out_module = VK_NULL_HANDLE;
    if (!words || word_count < 5 || words[0] != 0x07230203u) {
        VK_LOGE("Invalid SPIR-V header");
        return -1;
    }
    VkShaderModuleCreateInfo ci = {0};
    ci.sType = VK_STRUCTURE_TYPE_SHADER_MODULE_CREATE_INFO;
    ci.codeSize = word_count * sizeof(uint32_t);
    ci.pCode = words;
    VkResult res = vkCreateShaderModule(ctx->device, &ci, NULL, out_module);
    if (res != VK_SUCCESS) {
        VK_LOGE("vkCreateShaderModule failed: %d", (int)res);
        return -1;
    }
    return 0;
}

int chimera_vk_create_pipeline(
    const ChimeraVkContext *ctx,
    const ChimeraVkRenderTarget *rt,
    const uint32_t *vs_words,
    size_t vs_word_count,
    const uint32_t *ps_words,
    size_t ps_word_count,
    const ChimeraVkBuffer *uniform_buf,
    ChimeraVkPipeline *out_pipe) {
    memset(out_pipe, 0, sizeof(*out_pipe));
    if (chimera_vk_create_shader_module(ctx, vs_words, vs_word_count, &out_pipe->vs_module) != 0 ||
        chimera_vk_create_shader_module(ctx, ps_words, ps_word_count, &out_pipe->ps_module) != 0) {
        goto fail;
    }

    VkDescriptorSetLayoutBinding ubo_binding = {0};
    ubo_binding.binding = 0;
    ubo_binding.descriptorType = VK_DESCRIPTOR_TYPE_UNIFORM_BUFFER;
    ubo_binding.descriptorCount = 1;
    ubo_binding.stageFlags = VK_SHADER_STAGE_VERTEX_BIT | VK_SHADER_STAGE_FRAGMENT_BIT;

    VkDescriptorSetLayoutCreateInfo dsl_ci = {0};
    dsl_ci.sType = VK_STRUCTURE_TYPE_DESCRIPTOR_SET_LAYOUT_CREATE_INFO;
    dsl_ci.bindingCount = 1;
    dsl_ci.pBindings = &ubo_binding;
    VkResult res = vkCreateDescriptorSetLayout(ctx->device, &dsl_ci, NULL, &out_pipe->desc_set_layout);
    if (res != VK_SUCCESS) {
        VK_LOGE("vkCreateDescriptorSetLayout failed: %d", (int)res);
        goto fail;
    }

    VkDescriptorPoolSize pool_size = {0};
    pool_size.type = VK_DESCRIPTOR_TYPE_UNIFORM_BUFFER;
    pool_size.descriptorCount = 1;

    VkDescriptorPoolCreateInfo dp_ci = {0};
    dp_ci.sType = VK_STRUCTURE_TYPE_DESCRIPTOR_POOL_CREATE_INFO;
    dp_ci.maxSets = 1;
    dp_ci.poolSizeCount = 1;
    dp_ci.pPoolSizes = &pool_size;
    res = vkCreateDescriptorPool(ctx->device, &dp_ci, NULL, &out_pipe->desc_pool);
    if (res != VK_SUCCESS) {
        VK_LOGE("vkCreateDescriptorPool failed: %d", (int)res);
        goto fail;
    }

    VkDescriptorSetAllocateInfo ds_ai = {0};
    ds_ai.sType = VK_STRUCTURE_TYPE_DESCRIPTOR_SET_ALLOCATE_INFO;
    ds_ai.descriptorPool = out_pipe->desc_pool;
    ds_ai.descriptorSetCount = 1;
    ds_ai.pSetLayouts = &out_pipe->desc_set_layout;
    res = vkAllocateDescriptorSets(ctx->device, &ds_ai, &out_pipe->desc_set);
    if (res != VK_SUCCESS) {
        VK_LOGE("vkAllocateDescriptorSets failed: %d", (int)res);
        goto fail;
    }

    VkDescriptorBufferInfo buf_info = {0};
    buf_info.buffer = uniform_buf->buffer;
    buf_info.offset = 0;
    buf_info.range = uniform_buf->size;

    VkWriteDescriptorSet write_ds = {0};
    write_ds.sType = VK_STRUCTURE_TYPE_WRITE_DESCRIPTOR_SET;
    write_ds.dstSet = out_pipe->desc_set;
    write_ds.dstBinding = 0;
    write_ds.descriptorCount = 1;
    write_ds.descriptorType = VK_DESCRIPTOR_TYPE_UNIFORM_BUFFER;
    write_ds.pBufferInfo = &buf_info;
    vkUpdateDescriptorSets(ctx->device, 1, &write_ds, 0, NULL);

    VkPipelineLayoutCreateInfo pl_ci = {0};
    pl_ci.sType = VK_STRUCTURE_TYPE_PIPELINE_LAYOUT_CREATE_INFO;
    pl_ci.setLayoutCount = 1;
    pl_ci.pSetLayouts = &out_pipe->desc_set_layout;
    res = vkCreatePipelineLayout(ctx->device, &pl_ci, NULL, &out_pipe->pipeline_layout);
    if (res != VK_SUCCESS) {
        VK_LOGE("vkCreatePipelineLayout failed: %d", (int)res);
        goto fail;
    }

    VkPipelineShaderStageCreateInfo stages[2] = {0};
    stages[0].sType = VK_STRUCTURE_TYPE_PIPELINE_SHADER_STAGE_CREATE_INFO;
    stages[0].stage = VK_SHADER_STAGE_VERTEX_BIT;
    stages[0].module = out_pipe->vs_module;
    stages[0].pName = "main";
    stages[1].sType = VK_STRUCTURE_TYPE_PIPELINE_SHADER_STAGE_CREATE_INFO;
    stages[1].stage = VK_SHADER_STAGE_FRAGMENT_BIT;
    stages[1].module = out_pipe->ps_module;
    stages[1].pName = "main";

    VkVertexInputBindingDescription binding_desc = {0};
    binding_desc.binding = 0;
    binding_desc.stride = sizeof(ChimeraVkVertex);
    binding_desc.inputRate = VK_VERTEX_INPUT_RATE_VERTEX;

    VkVertexInputAttributeDescription attrs[2] = {0};
    attrs[0].location = 0;
    attrs[0].binding = 0;
    attrs[0].format = VK_FORMAT_R32G32B32A32_SFLOAT;
    attrs[0].offset = (uint32_t)offsetof(ChimeraVkVertex, pos);
    attrs[1].location = 1;
    attrs[1].binding = 0;
    attrs[1].format = VK_FORMAT_R32G32B32A32_SFLOAT;
    attrs[1].offset = (uint32_t)offsetof(ChimeraVkVertex, color);

    VkPipelineVertexInputStateCreateInfo vi = {0};
    vi.sType = VK_STRUCTURE_TYPE_PIPELINE_VERTEX_INPUT_STATE_CREATE_INFO;
    vi.vertexBindingDescriptionCount = 1;
    vi.pVertexBindingDescriptions = &binding_desc;
    vi.vertexAttributeDescriptionCount = 2;
    vi.pVertexAttributeDescriptions = attrs;

    VkPipelineInputAssemblyStateCreateInfo ia = {0};
    ia.sType = VK_STRUCTURE_TYPE_PIPELINE_INPUT_ASSEMBLY_STATE_CREATE_INFO;
    ia.topology = VK_PRIMITIVE_TOPOLOGY_TRIANGLE_LIST;

    VkViewport vp = {0};
    vp.x = 0.0f;
    vp.y = 0.0f;
    vp.width = (float)rt->width;
    vp.height = (float)rt->height;
    vp.minDepth = 0.0f;
    vp.maxDepth = 1.0f;

    VkRect2D scissor = {0};
    scissor.extent.width = rt->width;
    scissor.extent.height = rt->height;

    VkPipelineViewportStateCreateInfo vps = {0};
    vps.sType = VK_STRUCTURE_TYPE_PIPELINE_VIEWPORT_STATE_CREATE_INFO;
    vps.viewportCount = 1;
    vps.pViewports = &vp;
    vps.scissorCount = 1;
    vps.pScissors = &scissor;

    VkPipelineRasterizationStateCreateInfo rs = {0};
    rs.sType = VK_STRUCTURE_TYPE_PIPELINE_RASTERIZATION_STATE_CREATE_INFO;
    rs.polygonMode = VK_POLYGON_MODE_FILL;
    rs.cullMode = VK_CULL_MODE_NONE;
    rs.frontFace = VK_FRONT_FACE_COUNTER_CLOCKWISE;
    rs.lineWidth = 1.0f;

    VkPipelineMultisampleStateCreateInfo ms = {0};
    ms.sType = VK_STRUCTURE_TYPE_PIPELINE_MULTISAMPLE_STATE_CREATE_INFO;
    ms.rasterizationSamples = VK_SAMPLE_COUNT_1_BIT;

    VkPipelineDepthStencilStateCreateInfo ds = {0};
    ds.sType = VK_STRUCTURE_TYPE_PIPELINE_DEPTH_STENCIL_STATE_CREATE_INFO;
    ds.depthTestEnable = VK_FALSE;
    ds.depthWriteEnable = VK_FALSE;
    ds.depthCompareOp = VK_COMPARE_OP_ALWAYS;
    ds.stencilTestEnable = VK_FALSE;

    VkPipelineColorBlendAttachmentState cb_att = {0};
    cb_att.colorWriteMask = VK_COLOR_COMPONENT_R_BIT | VK_COLOR_COMPONENT_G_BIT |
                            VK_COLOR_COMPONENT_B_BIT | VK_COLOR_COMPONENT_A_BIT;
    cb_att.blendEnable = VK_FALSE;

    VkPipelineColorBlendStateCreateInfo cb = {0};
    cb.sType = VK_STRUCTURE_TYPE_PIPELINE_COLOR_BLEND_STATE_CREATE_INFO;
    cb.attachmentCount = 1;
    cb.pAttachments = &cb_att;

    VkDynamicState dyn_states[2] = {VK_DYNAMIC_STATE_VIEWPORT, VK_DYNAMIC_STATE_SCISSOR};
    VkPipelineDynamicStateCreateInfo dyn = {0};
    dyn.sType = VK_STRUCTURE_TYPE_PIPELINE_DYNAMIC_STATE_CREATE_INFO;
    dyn.dynamicStateCount = 2;
    dyn.pDynamicStates = dyn_states;

    VkGraphicsPipelineCreateInfo gp_ci = {0};
    gp_ci.sType = VK_STRUCTURE_TYPE_GRAPHICS_PIPELINE_CREATE_INFO;
    gp_ci.stageCount = 2;
    gp_ci.pStages = stages;
    gp_ci.pVertexInputState = &vi;
    gp_ci.pInputAssemblyState = &ia;
    gp_ci.pViewportState = &vps;
    gp_ci.pRasterizationState = &rs;
    gp_ci.pMultisampleState = &ms;
    gp_ci.pDepthStencilState = &ds;
    gp_ci.pColorBlendState = &cb;
    gp_ci.pDynamicState = &dyn;
    gp_ci.layout = out_pipe->pipeline_layout;
    gp_ci.renderPass = rt->render_pass;
    gp_ci.subpass = 0;

    res = vkCreateGraphicsPipelines(ctx->device, VK_NULL_HANDLE, 1, &gp_ci, NULL, &out_pipe->pipeline);
    if (res != VK_SUCCESS) {
        VK_LOGE("vkCreateGraphicsPipelines failed: %d", (int)res);
        goto fail;
    }
    return 0;

fail:
    chimera_vk_destroy_pipeline(ctx, out_pipe);
    return -1;
}

void chimera_vk_destroy_pipeline(const ChimeraVkContext *ctx, ChimeraVkPipeline *pipe) {
    if (!ctx || !ctx->device || !pipe) {
        return;
    }
    if (pipe->pipeline) {
        vkDestroyPipeline(ctx->device, pipe->pipeline, NULL);
    }
    if (pipe->pipeline_layout) {
        vkDestroyPipelineLayout(ctx->device, pipe->pipeline_layout, NULL);
    }
    if (pipe->desc_pool) {
        vkDestroyDescriptorPool(ctx->device, pipe->desc_pool, NULL);
    }
    if (pipe->desc_set_layout) {
        vkDestroyDescriptorSetLayout(ctx->device, pipe->desc_set_layout, NULL);
    }
    if (pipe->vs_module) {
        vkDestroyShaderModule(ctx->device, pipe->vs_module, NULL);
    }
    if (pipe->ps_module) {
        vkDestroyShaderModule(ctx->device, pipe->ps_module, NULL);
    }
    memset(pipe, 0, sizeof(*pipe));
}

int chimera_vk_render_indexed(
    const ChimeraVkContext *ctx,
    const ChimeraVkRenderTarget *rt,
    const ChimeraVkPipeline *pipe,
    const ChimeraVkBuffer *vertex_buf,
    const ChimeraVkBuffer *index_buf,
    uint32_t index_count,
    const float clear_rgba[4],
    uint8_t *out_rgba_bytes) {
    VkCommandBufferAllocateInfo cb_ai = {0};
    cb_ai.sType = VK_STRUCTURE_TYPE_COMMAND_BUFFER_ALLOCATE_INFO;
    cb_ai.commandPool = ctx->command_pool;
    cb_ai.level = VK_COMMAND_BUFFER_LEVEL_PRIMARY;
    cb_ai.commandBufferCount = 1;

    VkCommandBuffer cmd = VK_NULL_HANDLE;
    VkResult res = vkAllocateCommandBuffers(ctx->device, &cb_ai, &cmd);
    if (res != VK_SUCCESS) {
        VK_LOGE("vkAllocateCommandBuffers failed: %d", (int)res);
        return -1;
    }

    VkCommandBufferBeginInfo begin_info = {0};
    begin_info.sType = VK_STRUCTURE_TYPE_COMMAND_BUFFER_BEGIN_INFO;
    begin_info.flags = VK_COMMAND_BUFFER_USAGE_ONE_TIME_SUBMIT_BIT;
    res = vkBeginCommandBuffer(cmd, &begin_info);
    if (res != VK_SUCCESS) {
        vkFreeCommandBuffers(ctx->device, ctx->command_pool, 1, &cmd);
        return -1;
    }

    VkClearValue clear_val = {0};
    clear_val.color.float32[0] = clear_rgba[0];
    clear_val.color.float32[1] = clear_rgba[1];
    clear_val.color.float32[2] = clear_rgba[2];
    clear_val.color.float32[3] = clear_rgba[3];

    VkRenderPassBeginInfo rp_bi = {0};
    rp_bi.sType = VK_STRUCTURE_TYPE_RENDER_PASS_BEGIN_INFO;
    rp_bi.renderPass = rt->render_pass;
    rp_bi.framebuffer = rt->framebuffer;
    rp_bi.renderArea.extent.width = rt->width;
    rp_bi.renderArea.extent.height = rt->height;
    rp_bi.clearValueCount = 1;
    rp_bi.pClearValues = &clear_val;

    vkCmdBeginRenderPass(cmd, &rp_bi, VK_SUBPASS_CONTENTS_INLINE);
    vkCmdBindPipeline(cmd, VK_PIPELINE_BIND_POINT_GRAPHICS, pipe->pipeline);
    VkViewport dyn_vp = {0.0f, 0.0f, (float)rt->width, (float)rt->height, 0.0f, 1.0f};
    VkRect2D dyn_sc = {{0, 0}, {rt->width, rt->height}};
    vkCmdSetViewport(cmd, 0, 1, &dyn_vp);
    vkCmdSetScissor(cmd, 0, 1, &dyn_sc);
    vkCmdBindDescriptorSets(
        cmd, VK_PIPELINE_BIND_POINT_GRAPHICS, pipe->pipeline_layout, 0, 1, &pipe->desc_set, 0, NULL);
    VkDeviceSize vb_offset = 0;
    vkCmdBindVertexBuffers(cmd, 0, 1, &vertex_buf->buffer, &vb_offset);
    vkCmdBindIndexBuffer(cmd, index_buf->buffer, 0, VK_INDEX_TYPE_UINT16);
    vkCmdDrawIndexed(cmd, index_count, 1, 0, 0, 0);
    vkCmdEndRenderPass(cmd);

    /* Explicit GMEM resolve / layout barrier avoids Adreno fast-clear-only optimization. */
    VkImageMemoryBarrier imb = {0};
    imb.sType = VK_STRUCTURE_TYPE_IMAGE_MEMORY_BARRIER;
    imb.srcAccessMask = VK_ACCESS_COLOR_ATTACHMENT_WRITE_BIT;
    imb.dstAccessMask = VK_ACCESS_TRANSFER_READ_BIT;
    imb.oldLayout = VK_IMAGE_LAYOUT_COLOR_ATTACHMENT_OPTIMAL;
    imb.newLayout = VK_IMAGE_LAYOUT_TRANSFER_SRC_OPTIMAL;
    imb.srcQueueFamilyIndex = VK_QUEUE_FAMILY_IGNORED;
    imb.dstQueueFamilyIndex = VK_QUEUE_FAMILY_IGNORED;
    imb.image = rt->color_image;
    imb.subresourceRange.aspectMask = VK_IMAGE_ASPECT_COLOR_BIT;
    imb.subresourceRange.levelCount = 1;
    imb.subresourceRange.layerCount = 1;
    vkCmdPipelineBarrier(
        cmd,
        VK_PIPELINE_STAGE_COLOR_ATTACHMENT_OUTPUT_BIT,
        VK_PIPELINE_STAGE_TRANSFER_BIT,
        0,
        0, NULL,
        0, NULL,
        1, &imb);

    VkBufferImageCopy region = {0};
    region.imageSubresource.aspectMask = VK_IMAGE_ASPECT_COLOR_BIT;
    region.imageSubresource.layerCount = 1;
    region.imageExtent.width = rt->width;
    region.imageExtent.height = rt->height;
    region.imageExtent.depth = 1;
    vkCmdCopyImageToBuffer(
        cmd, rt->color_image, VK_IMAGE_LAYOUT_TRANSFER_SRC_OPTIMAL, rt->readback_buffer, 1, &region);

    VkBufferMemoryBarrier bmb = {0};
    bmb.sType = VK_STRUCTURE_TYPE_BUFFER_MEMORY_BARRIER;
    bmb.srcAccessMask = VK_ACCESS_TRANSFER_WRITE_BIT;
    bmb.dstAccessMask = VK_ACCESS_HOST_READ_BIT;
    bmb.srcQueueFamilyIndex = VK_QUEUE_FAMILY_IGNORED;
    bmb.dstQueueFamilyIndex = VK_QUEUE_FAMILY_IGNORED;
    bmb.buffer = rt->readback_buffer;
    bmb.offset = 0;
    bmb.size = rt->readback_size;
    vkCmdPipelineBarrier(
        cmd,
        VK_PIPELINE_STAGE_TRANSFER_BIT,
        VK_PIPELINE_STAGE_HOST_BIT,
        0,
        0, NULL,
        1, &bmb,
        0, NULL);

    res = vkEndCommandBuffer(cmd);
    if (res != VK_SUCCESS) {
        VK_LOGE("vkEndCommandBuffer failed: %d", (int)res);
        vkFreeCommandBuffers(ctx->device, ctx->command_pool, 1, &cmd);
        return -1;
    }

    VkFenceCreateInfo fence_ci = {0};
    fence_ci.sType = VK_STRUCTURE_TYPE_FENCE_CREATE_INFO;
    VkFence fence = VK_NULL_HANDLE;
    res = vkCreateFence(ctx->device, &fence_ci, NULL, &fence);
    if (res != VK_SUCCESS) {
        vkFreeCommandBuffers(ctx->device, ctx->command_pool, 1, &cmd);
        return -1;
    }

    VkSubmitInfo submit = {0};
    submit.sType = VK_STRUCTURE_TYPE_SUBMIT_INFO;
    submit.commandBufferCount = 1;
    submit.pCommandBuffers = &cmd;
    res = vkQueueSubmit(ctx->graphics_queue, 1, &submit, fence);
    if (res != VK_SUCCESS) {
        VK_LOGE("vkQueueSubmit failed: %d", (int)res);
        vkDestroyFence(ctx->device, fence, NULL);
        vkFreeCommandBuffers(ctx->device, ctx->command_pool, 1, &cmd);
        return -1;
    }

    res = vkWaitForFences(ctx->device, 1, &fence, VK_TRUE, 5000000000ULL);
    vkQueueWaitIdle(ctx->graphics_queue);
    vkDestroyFence(ctx->device, fence, NULL);
    vkFreeCommandBuffers(ctx->device, ctx->command_pool, 1, &cmd);
    if (res != VK_SUCCESS) {
        VK_LOGE("vkWaitForFences failed: %d", (int)res);
        return -1;
    }

    void *mapped = NULL;
    res = vkMapMemory(ctx->device, rt->readback_memory, 0, rt->readback_size, 0, &mapped);
    if (res != VK_SUCCESS) {
        VK_LOGE("vkMapMemory(readback) failed: %d", (int)res);
        return -1;
    }
    if (!rt->readback_coherent) {
        VkMappedMemoryRange range = {0};
        range.sType = VK_STRUCTURE_TYPE_MAPPED_MEMORY_RANGE;
        range.memory = rt->readback_memory;
        range.offset = 0;
        range.size = VK_WHOLE_SIZE;
        vkInvalidateMappedMemoryRanges(ctx->device, 1, &range);
    }
    memcpy(out_rgba_bytes, mapped, (size_t)rt->readback_size);
    vkUnmapMemory(ctx->device, rt->readback_memory);
    return 0;
}

uint64_t chimera_vk_fnv1a64(const uint8_t *data, size_t len) {
    uint64_t hash = 14695981039346656037ULL;
    for (size_t i = 0; i < len; i++) {
        hash ^= (uint64_t)data[i];
        hash *= 1099511628211ULL;
    }
    return hash;
}

int chimera_vk_write_ppm(const char *path, const uint8_t *rgba, uint32_t width, uint32_t height) {
    FILE *fp = fopen(path, "wb");
    if (!fp) {
        return -1;
    }
    fprintf(fp, "P6\n%u %u\n255\n", width, height);
    for (uint32_t i = 0; i < width * height; i++) {
        uint8_t rgb[3] = {rgba[i * 4 + 0], rgba[i * 4 + 1], rgba[i * 4 + 2]};
        if (fwrite(rgb, 1, 3, fp) != 3) {
            fclose(fp);
            return -1;
        }
    }
    fclose(fp);
    return 0;
}

/* Future D3D11/Vulkan guest thunk hook callable from chimera_host_thunk(). */
int chimera_vulkan_thunk(
    ChimeraVm *vm,
    const ChimeraExtStub *stub,
    uint64_t pc,
    uint64_t *next_pc_out) {
    if (!vm || !stub || !stub->symbol || !next_pc_out) {
        return 0;
    }
    (void)pc;
    if (strcmp(stub->symbol, "vkEnumerateInstanceVersion") == 0) {
        uint32_t api_ver = VK_API_VERSION_1_1;
        uint64_t arg0 = (stub->abi == CHIMERA_ABI_WIN64)
                            ? vm->regs[CHIMERA_REG_RCX][0]
                            : vm->regs[CHIMERA_REG_RDI][0];
#ifdef CHIMERA_VK_LINK_VM_RT
        uint8_t *ptr = chimera_rt_host_ptr(vm, arg0, sizeof(uint32_t), 1, pc);
        if (ptr) {
            memcpy(ptr, &api_ver, sizeof(uint32_t));
        }
        *next_pc_out = chimera_rt_pop64(vm, CHIMERA_REG_RSP, pc);
#else
        if (arg0 != 0 && arg0 >= CHIMERA_ARENA_BASE &&
            (arg0 - CHIMERA_ARENA_BASE) + sizeof(uint32_t) <= CHIMERA_ARENA_SIZE &&
            vm->arena_mem) {
            memcpy(vm->arena_mem + (arg0 - CHIMERA_ARENA_BASE), &api_ver, sizeof(uint32_t));
        }
        *next_pc_out = 0;
#endif
        vm->regs[CHIMERA_REG_RAX][0] = VK_SUCCESS;
        vm->regs[CHIMERA_REG_RAX][1] = 1;
        return 1;
    }
    return 0;
}
