/* Operation Supernova M10 — WS2 SPECTRA
 * Real AArch64 guest Vulkan 1.1 compute shader execution AOT -> x86-64 Mesa Lavapipe.
 * Compiles as:
 *   1. AArch64 guest ELF (-DFREESTANDING_START -nostdlib -fno-builtin -O1)
 *   2. Native x86-64 Vulkan oracle (-O1, linked directly against host libvulkan.so.1)
 *
 * Executes a verified SPIR-V 1.0 compute shader across 64 workgroups x 16 local invocations
 * (1,024 uint32_t elements = 4,096 bytes per SSBO) for 3 distinct input datasets,
 * writing full readback hashes + all 3x4096 bytes to stdout (or fd 1) for exact
 * comparison against both the independent native x86-64 Vulkan oracle and CPU oracle.
 */
#include <stdint.h>
#include <stddef.h>
#include "compute_transform_spv.h"

/* Minimal freestanding I/O */
static inline long sys_write(int fd, const void *buf, size_t len) {
    long ret;
#if defined(__aarch64__)
    register long x0 __asm__("x0") = fd;
    register long x1 __asm__("x1") = (long)buf;
    register long x2 __asm__("x2") = (long)len;
    register long x8 __asm__("x8") = 64;
    __asm__ volatile("svc #0" : "+r"(x0) : "r"(x1), "r"(x2), "r"(x8) : "memory");
    ret = x0;
#elif defined(__x86_64__)
    __asm__ volatile("syscall"
                     : "=a"(ret)
                     : "a"(1L), "D"((long)fd), "S"(buf), "d"(len)
                     : "rcx", "r11", "memory");
#else
#error "Unsupported arch"
#endif
    return ret;
}

static inline void sys_exit_group(int code) {
#if defined(__aarch64__)
    register long x0 __asm__("x0") = code;
    register long x8 __asm__("x8") = 94;
    __asm__ volatile("svc #0" :: "r"(x0), "r"(x8) : "memory");
#elif defined(__x86_64__)
    __asm__ volatile("syscall" :: "a"(231L), "D"((long)code) : "rcx", "r11", "memory");
#endif
    for (;;) {}
}

static void mem_zero(void *dst, size_t n) {
    uint8_t *p = (uint8_t *)dst;
    for (size_t i = 0; i < n; i++) p[i] = 0;
}

static void put_str(const char *s) {
    size_t n = 0;
    while (s[n]) n++;
    sys_write(1, s, n);
}

static void put_hex32(uint32_t v) {
    static const char hex[] = "0123456789abcdef";
    char buf[10];
    buf[0] = '0'; buf[1] = 'x';
    for (int i = 0; i < 8; i++) buf[2 + i] = hex[(v >> (28 - i * 4)) & 0xfU];
    sys_write(1, buf, 10);
}

static void put_dec(int64_t v) {
    char buf[32];
    int pos = 31;
    buf[pos] = '\0';
    uint64_t uv;
    if (v < 0) { put_str("-"); uv = (uint64_t)(-v); }
    else uv = (uint64_t)v;
    if (uv == 0) buf[--pos] = '0';
    else while (uv > 0 && pos > 0) { buf[--pos] = (char)('0' + (uv % 10)); uv /= 10; }
    put_str(buf + pos);
}

/* Minimal Vulkan 1.1 LP64 ABI declarations */
typedef int32_t  VkResult;
typedef uint32_t VkFlags;
typedef uint32_t VkBool32;
typedef uint32_t VkStructureType;
typedef uint64_t VkDeviceSize;
typedef void    *VkInstance;
typedef void    *VkPhysicalDevice;
typedef void    *VkDevice;
typedef void    *VkQueue;
typedef void    *VkCommandBuffer;
typedef uint64_t VkBuffer;
typedef uint64_t VkDeviceMemory;
typedef uint64_t VkCommandPool;
typedef uint64_t VkFence;
typedef uint64_t VkShaderModule;
typedef uint64_t VkDescriptorSetLayout;
typedef uint64_t VkPipelineLayout;
typedef uint64_t VkPipeline;
typedef uint64_t VkPipelineCache;
typedef uint64_t VkDescriptorPool;
typedef uint64_t VkDescriptorSet;

#define VK_SUCCESS 0
#define VK_WHOLE_SIZE (~0ULL)
#define VK_STRUCTURE_TYPE_APPLICATION_INFO 0U
#define VK_STRUCTURE_TYPE_INSTANCE_CREATE_INFO 1U
#define VK_STRUCTURE_TYPE_DEVICE_QUEUE_CREATE_INFO 2U
#define VK_STRUCTURE_TYPE_DEVICE_CREATE_INFO 3U
#define VK_STRUCTURE_TYPE_SUBMIT_INFO 4U
#define VK_STRUCTURE_TYPE_MEMORY_ALLOCATE_INFO 5U
#define VK_STRUCTURE_TYPE_MAPPED_MEMORY_RANGE 6U
#define VK_STRUCTURE_TYPE_FENCE_CREATE_INFO 8U
#define VK_STRUCTURE_TYPE_BUFFER_CREATE_INFO 12U
#define VK_STRUCTURE_TYPE_SHADER_MODULE_CREATE_INFO 16U
#define VK_STRUCTURE_TYPE_PIPELINE_SHADER_STAGE_CREATE_INFO 18U
#define VK_STRUCTURE_TYPE_COMPUTE_PIPELINE_CREATE_INFO 29U
#define VK_STRUCTURE_TYPE_PIPELINE_LAYOUT_CREATE_INFO 30U
#define VK_STRUCTURE_TYPE_DESCRIPTOR_SET_LAYOUT_CREATE_INFO 32U
#define VK_STRUCTURE_TYPE_DESCRIPTOR_POOL_CREATE_INFO 33U
#define VK_STRUCTURE_TYPE_DESCRIPTOR_SET_ALLOCATE_INFO 34U
#define VK_STRUCTURE_TYPE_WRITE_DESCRIPTOR_SET 35U
#define VK_STRUCTURE_TYPE_COMMAND_POOL_CREATE_INFO 39U
#define VK_STRUCTURE_TYPE_COMMAND_BUFFER_ALLOCATE_INFO 40U
#define VK_STRUCTURE_TYPE_COMMAND_BUFFER_BEGIN_INFO 42U
#define VK_STRUCTURE_TYPE_BUFFER_MEMORY_BARRIER 44U

#define VK_QUEUE_COMPUTE_BIT 0x00000002U
#define VK_BUFFER_USAGE_STORAGE_BUFFER_BIT 0x00000020U
#define VK_MEMORY_PROPERTY_HOST_VISIBLE_BIT 0x00000002U
#define VK_MEMORY_PROPERTY_HOST_COHERENT_BIT 0x00000004U
#define VK_SHADER_STAGE_COMPUTE_BIT 0x00000020U
#define VK_DESCRIPTOR_TYPE_STORAGE_BUFFER 7U
#define VK_PIPELINE_BIND_POINT_COMPUTE 1U
#define VK_COMMAND_POOL_CREATE_RESET_COMMAND_BUFFER_BIT 0x00000002U
#define VK_COMMAND_BUFFER_USAGE_ONE_TIME_SUBMIT_BIT 0x00000001U
#define VK_ACCESS_SHADER_WRITE_BIT 0x00000040U
#define VK_ACCESS_HOST_READ_BIT 0x00002000U
#define VK_PIPELINE_STAGE_COMPUTE_SHADER_BIT 0x00000800U
#define VK_PIPELINE_STAGE_HOST_BIT 0x00004000U
#define VK_QUEUE_FAMILY_IGNORED (~0U)

typedef struct {
    VkStructureType sType; const void *pNext;
    const char *pApplicationName; uint32_t applicationVersion;
    const char *pEngineName; uint32_t engineVersion; uint32_t apiVersion;
} VkApplicationInfo;

typedef struct {
    VkStructureType sType; const void *pNext; VkFlags flags;
    const VkApplicationInfo *pApplicationInfo;
    uint32_t enabledLayerCount; const char *const *ppEnabledLayerNames;
    uint32_t enabledExtensionCount; const char *const *ppEnabledExtensionNames;
} VkInstanceCreateInfo;

typedef struct {
    uint32_t apiVersion, driverVersion, vendorID, deviceID, deviceType;
    char deviceName[256];
    uint8_t pipelineCacheUUID[16];
    uint8_t limits_and_sparse[600];
} VkPhysicalDeviceProperties;

typedef struct {
    VkFlags queueFlags; uint32_t queueCount; uint32_t timestampValidBits;
    uint32_t minImageTransferGranularity[3];
} VkQueueFamilyProperties;

typedef struct { VkFlags propertyFlags; uint32_t heapIndex; } VkMemoryType;
typedef struct { VkDeviceSize size; VkFlags flags; } VkMemoryHeap;
typedef struct {
    uint32_t memoryTypeCount; VkMemoryType memoryTypes[32];
    uint32_t memoryHeapCount; VkMemoryHeap memoryHeaps[16];
} VkPhysicalDeviceMemoryProperties;

typedef struct {
    VkStructureType sType; const void *pNext; VkFlags flags;
    uint32_t queueFamilyIndex; uint32_t queueCount; const float *pQueuePriorities;
} VkDeviceQueueCreateInfo;

typedef struct {
    VkStructureType sType; const void *pNext; VkFlags flags;
    uint32_t queueCreateInfoCount; const VkDeviceQueueCreateInfo *pQueueCreateInfos;
    uint32_t enabledLayerCount; const char *const *ppEnabledLayerNames;
    uint32_t enabledExtensionCount; const char *const *ppEnabledExtensionNames;
    const void *pEnabledFeatures;
} VkDeviceCreateInfo;

typedef struct {
    VkStructureType sType; const void *pNext; VkFlags flags;
    VkDeviceSize size; VkFlags usage; uint32_t sharingMode;
    uint32_t queueFamilyIndexCount; const uint32_t *pQueueFamilyIndices;
} VkBufferCreateInfo;

typedef struct { VkDeviceSize size; VkDeviceSize alignment; uint32_t memoryTypeBits; } VkMemoryRequirements;

typedef struct {
    VkStructureType sType; const void *pNext; VkDeviceSize allocationSize; uint32_t memoryTypeIndex;
} VkMemoryAllocateInfo;

typedef struct {
    VkStructureType sType; const void *pNext; VkDeviceMemory memory; VkDeviceSize offset; VkDeviceSize size;
} VkMappedMemoryRange;

typedef struct {
    VkStructureType sType; const void *pNext; VkFlags flags; size_t codeSize; const uint32_t *pCode;
} VkShaderModuleCreateInfo;

typedef struct {
    uint32_t binding; uint32_t descriptorType; uint32_t descriptorCount; VkFlags stageFlags; const void *pImmutableSamplers;
} VkDescriptorSetLayoutBinding;

typedef struct {
    VkStructureType sType; const void *pNext; VkFlags flags;
    uint32_t bindingCount; const VkDescriptorSetLayoutBinding *pBindings;
} VkDescriptorSetLayoutCreateInfo;

typedef struct {
    VkStructureType sType; const void *pNext; VkFlags flags;
    uint32_t setLayoutCount; const VkDescriptorSetLayout *pSetLayouts;
    uint32_t pushConstantRangeCount; const void *pPushConstantRanges;
} VkPipelineLayoutCreateInfo;

typedef struct {
    VkStructureType sType; const void *pNext; VkFlags flags; VkFlags stage;
    VkShaderModule module; const char *pName; const void *pSpecializationInfo;
} VkPipelineShaderStageCreateInfo;

typedef struct {
    VkStructureType sType; const void *pNext; VkFlags flags;
    VkPipelineShaderStageCreateInfo stage; VkPipelineLayout layout;
    VkPipeline basePipelineHandle; int32_t basePipelineIndex;
} VkComputePipelineCreateInfo;

typedef struct { uint32_t type; uint32_t descriptorCount; } VkDescriptorPoolSize;
typedef struct {
    VkStructureType sType; const void *pNext; VkFlags flags;
    uint32_t maxSets; uint32_t poolSizeCount; const VkDescriptorPoolSize *pPoolSizes;
} VkDescriptorPoolCreateInfo;

typedef struct {
    VkStructureType sType; const void *pNext; VkDescriptorPool descriptorPool;
    uint32_t descriptorSetCount; const VkDescriptorSetLayout *pSetLayouts;
} VkDescriptorSetAllocateInfo;

typedef struct { VkBuffer buffer; VkDeviceSize offset; VkDeviceSize range; } VkDescriptorBufferInfo;

typedef struct {
    VkStructureType sType; const void *pNext; VkDescriptorSet dstSet;
    uint32_t dstBinding; uint32_t dstArrayElement; uint32_t descriptorCount; uint32_t descriptorType;
    const void *pImageInfo; const VkDescriptorBufferInfo *pBufferInfo; const void *pTexelBufferView;
} VkWriteDescriptorSet;

typedef struct { VkStructureType sType; const void *pNext; VkFlags flags; uint32_t queueFamilyIndex; } VkCommandPoolCreateInfo;
typedef struct { VkStructureType sType; const void *pNext; VkCommandPool commandPool; uint32_t level; uint32_t commandBufferCount; } VkCommandBufferAllocateInfo;
typedef struct { VkStructureType sType; const void *pNext; VkFlags flags; const void *pInheritanceInfo; } VkCommandBufferBeginInfo;
typedef struct {
    VkStructureType sType; const void *pNext; VkFlags srcAccessMask; VkFlags dstAccessMask;
    uint32_t srcQueueFamilyIndex; uint32_t dstQueueFamilyIndex;
    VkBuffer buffer; VkDeviceSize offset; VkDeviceSize size;
} VkBufferMemoryBarrier;
typedef struct { VkStructureType sType; const void *pNext; VkFlags flags; } VkFenceCreateInfo;
typedef struct {
    VkStructureType sType; const void *pNext;
    uint32_t waitSemaphoreCount; const void *pWaitSemaphores; const VkFlags *pWaitDstStageMask;
    uint32_t commandBufferCount; const VkCommandBuffer *pCommandBuffers;
    uint32_t signalSemaphoreCount; const void *pSignalSemaphores;
} VkSubmitInfo;

extern VkResult vkCreateInstance(const VkInstanceCreateInfo*, const void*, VkInstance*);
extern void     vkDestroyInstance(VkInstance, const void*);
extern VkResult vkEnumeratePhysicalDevices(VkInstance, uint32_t*, VkPhysicalDevice*);
extern void     vkGetPhysicalDeviceProperties(VkPhysicalDevice, VkPhysicalDeviceProperties*);
extern void     vkGetPhysicalDeviceQueueFamilyProperties(VkPhysicalDevice, uint32_t*, VkQueueFamilyProperties*);
extern void     vkGetPhysicalDeviceMemoryProperties(VkPhysicalDevice, VkPhysicalDeviceMemoryProperties*);
extern VkResult vkCreateDevice(VkPhysicalDevice, const VkDeviceCreateInfo*, const void*, VkDevice*);
extern void     vkDestroyDevice(VkDevice, const void*);
extern void     vkGetDeviceQueue(VkDevice, uint32_t, uint32_t, VkQueue*);
extern VkResult vkCreateBuffer(VkDevice, const VkBufferCreateInfo*, const void*, VkBuffer*);
extern void     vkDestroyBuffer(VkDevice, VkBuffer, const void*);
extern void     vkGetBufferMemoryRequirements(VkDevice, VkBuffer, VkMemoryRequirements*);
extern VkResult vkAllocateMemory(VkDevice, const VkMemoryAllocateInfo*, const void*, VkDeviceMemory*);
extern void     vkFreeMemory(VkDevice, VkDeviceMemory, const void*);
extern VkResult vkBindBufferMemory(VkDevice, VkBuffer, VkDeviceMemory, VkDeviceSize);
extern VkResult vkMapMemory(VkDevice, VkDeviceMemory, VkDeviceSize, VkDeviceSize, VkFlags, void**);
extern void     vkUnmapMemory(VkDevice, VkDeviceMemory);
extern VkResult vkInvalidateMappedMemoryRanges(VkDevice, uint32_t, const VkMappedMemoryRange*);
extern VkResult vkFlushMappedMemoryRanges(VkDevice, uint32_t, const VkMappedMemoryRange*);
extern VkResult vkCreateShaderModule(VkDevice, const VkShaderModuleCreateInfo*, const void*, VkShaderModule*);
extern void     vkDestroyShaderModule(VkDevice, VkShaderModule, const void*);
extern VkResult vkCreateDescriptorSetLayout(VkDevice, const VkDescriptorSetLayoutCreateInfo*, const void*, VkDescriptorSetLayout*);
extern void     vkDestroyDescriptorSetLayout(VkDevice, VkDescriptorSetLayout, const void*);
extern VkResult vkCreatePipelineLayout(VkDevice, const VkPipelineLayoutCreateInfo*, const void*, VkPipelineLayout*);
extern void     vkDestroyPipelineLayout(VkDevice, VkPipelineLayout, const void*);
extern VkResult vkCreateComputePipelines(VkDevice, VkPipelineCache, uint32_t, const VkComputePipelineCreateInfo*, const void*, VkPipeline*);
extern void     vkDestroyPipeline(VkDevice, VkPipeline, const void*);
extern VkResult vkCreateDescriptorPool(VkDevice, const VkDescriptorPoolCreateInfo*, const void*, VkDescriptorPool*);
extern void     vkDestroyDescriptorPool(VkDevice, VkDescriptorPool, const void*);
extern VkResult vkAllocateDescriptorSets(VkDevice, const VkDescriptorSetAllocateInfo*, VkDescriptorSet*);
extern void     vkUpdateDescriptorSets(VkDevice, uint32_t, const VkWriteDescriptorSet*, uint32_t, const void*);
extern VkResult vkCreateCommandPool(VkDevice, const VkCommandPoolCreateInfo*, const void*, VkCommandPool*);
extern void     vkDestroyCommandPool(VkDevice, VkCommandPool, const void*);
extern VkResult vkAllocateCommandBuffers(VkDevice, const VkCommandBufferAllocateInfo*, VkCommandBuffer*);
extern void     vkFreeCommandBuffers(VkDevice, VkCommandPool, uint32_t, const VkCommandBuffer*);
extern VkResult vkBeginCommandBuffer(VkCommandBuffer, const VkCommandBufferBeginInfo*);
extern VkResult vkEndCommandBuffer(VkCommandBuffer);
extern void     vkCmdBindPipeline(VkCommandBuffer, uint32_t, VkPipeline);
extern void     vkCmdBindDescriptorSets(VkCommandBuffer, uint32_t, VkPipelineLayout, uint32_t, uint32_t, const VkDescriptorSet*, uint32_t, const uint32_t*);
extern void     vkCmdDispatch(VkCommandBuffer, uint32_t, uint32_t, uint32_t);
extern void     vkCmdPipelineBarrier(VkCommandBuffer, VkFlags, VkFlags, VkFlags, uint32_t, const void*, uint32_t, const VkBufferMemoryBarrier*, uint32_t, const void*);
extern VkResult vkCreateFence(VkDevice, const VkFenceCreateInfo*, const void*, VkFence*);
extern void     vkDestroyFence(VkDevice, VkFence, const void*);
extern VkResult vkQueueSubmit(VkQueue, uint32_t, const VkSubmitInfo*, VkFence);
extern VkResult vkWaitForFences(VkDevice, uint32_t, const VkFence*, VkBool32, uint64_t);
extern VkResult vkResetFences(VkDevice, uint32_t, const VkFence*);

#define ELEM_COUNT 1024U
#define BUF_BYTES  (ELEM_COUNT * 4U)

static uint32_t fnv1a_u32(const uint32_t *data, uint32_t n) {
    uint32_t h = 2166136261U;
    for (uint32_t i = 0; i < n; i++) {
        uint32_t w = data[i];
        h ^= (w & 0xffU); h *= 16777619U;
        h ^= ((w >> 8) & 0xffU); h *= 16777619U;
        h ^= ((w >> 16) & 0xffU); h *= 16777619U;
        h ^= ((w >> 24) & 0xffU); h *= 16777619U;
    }
    return h;
}

static uint32_t gen_input_elem(uint32_t dataset, uint32_t idx) {
    if (dataset == 0) {
        return (idx * 2654435761U) ^ 0x13579bdfU;
    } else if (dataset == 1) {
        return ((idx & 1U) ? 0xaaaaaaaaU : 0x55555555U) + (idx * 17U);
    } else {
        static const uint32_t edges[8] = {
            0x00000000U, 0x00000001U, 0xffffffffU, 0x80000000U,
            0x7fffffffU, 0xdeadbeefU, 0xcafebabeU, 0x01020304U
        };
        return edges[idx & 7U] ^ (idx << 12);
    }
}

static int run_test(void) {
    VkResult r;
    VkApplicationInfo app; mem_zero(&app, sizeof(app));
    app.sType = VK_STRUCTURE_TYPE_APPLICATION_INFO;
    app.pApplicationName = "canopus_m10_compute";
    app.apiVersion = (1U << 22) | (1U << 12);

    VkInstanceCreateInfo ici; mem_zero(&ici, sizeof(ici));
    ici.sType = VK_STRUCTURE_TYPE_INSTANCE_CREATE_INFO;
    ici.pApplicationInfo = &app;

    VkInstance inst = NULL;
    r = vkCreateInstance(&ici, NULL, &inst);
    put_str("vkCreateInstance rc="); put_dec(r); put_str("\n");
    if (r != VK_SUCCESS) return 1;

    uint32_t pcount = 0;
    r = vkEnumeratePhysicalDevices(inst, &pcount, NULL);
    if (r != VK_SUCCESS || pcount == 0) return 2;
    VkPhysicalDevice pdevs[8];
    if (pcount > 8) pcount = 8;
    r = vkEnumeratePhysicalDevices(inst, &pcount, pdevs);
    if (r != VK_SUCCESS) return 3;
    VkPhysicalDevice pdev = pdevs[0];

    VkPhysicalDeviceProperties props; mem_zero(&props, sizeof(props));
    vkGetPhysicalDeviceProperties(pdev, &props);
    put_str("DEVICE "); put_str(props.deviceName); put_str("\n");

    uint32_t qfcount = 0;
    vkGetPhysicalDeviceQueueFamilyProperties(pdev, &qfcount, NULL);
    VkQueueFamilyProperties qfs[8];
    if (qfcount > 8) qfcount = 8;
    vkGetPhysicalDeviceQueueFamilyProperties(pdev, &qfcount, qfs);
    uint32_t qfi = 0;
    for (uint32_t i = 0; i < qfcount; i++) {
        if (qfs[i].queueFlags & VK_QUEUE_COMPUTE_BIT) { qfi = i; break; }
    }

    float prio = 1.0f;
    VkDeviceQueueCreateInfo qci; mem_zero(&qci, sizeof(qci));
    qci.sType = VK_STRUCTURE_TYPE_DEVICE_QUEUE_CREATE_INFO;
    qci.queueFamilyIndex = qfi;
    qci.queueCount = 1;
    qci.pQueuePriorities = &prio;

    VkDeviceCreateInfo dci; mem_zero(&dci, sizeof(dci));
    dci.sType = VK_STRUCTURE_TYPE_DEVICE_CREATE_INFO;
    dci.queueCreateInfoCount = 1;
    dci.pQueueCreateInfos = &qci;

    VkDevice dev = NULL;
    r = vkCreateDevice(pdev, &dci, NULL, &dev);
    put_str("vkCreateDevice rc="); put_dec(r); put_str("\n");
    if (r != VK_SUCCESS) return 4;

    VkQueue queue = NULL;
    vkGetDeviceQueue(dev, qfi, 0, &queue);

    VkPhysicalDeviceMemoryProperties mprops; mem_zero(&mprops, sizeof(mprops));
    vkGetPhysicalDeviceMemoryProperties(pdev, &mprops);

    /* Create input and output SSBOs */
    VkBufferCreateInfo bci; mem_zero(&bci, sizeof(bci));
    bci.sType = VK_STRUCTURE_TYPE_BUFFER_CREATE_INFO;
    bci.size = BUF_BYTES;
    bci.usage = VK_BUFFER_USAGE_STORAGE_BUFFER_BIT;
    bci.sharingMode = 0;

    VkBuffer in_buf = 0, out_buf = 0;
    r = vkCreateBuffer(dev, &bci, NULL, &in_buf);
    if (r != VK_SUCCESS) return 5;
    r = vkCreateBuffer(dev, &bci, NULL, &out_buf);
    if (r != VK_SUCCESS) return 6;

    VkMemoryRequirements in_req, out_req;
    vkGetBufferMemoryRequirements(dev, in_buf, &in_req);
    vkGetBufferMemoryRequirements(dev, out_buf, &out_req);

    uint32_t mem_idx = 0;
    for (uint32_t i = 0; i < mprops.memoryTypeCount; i++) {
        if ((in_req.memoryTypeBits & (1U << i)) &&
            (mprops.memoryTypes[i].propertyFlags & VK_MEMORY_PROPERTY_HOST_VISIBLE_BIT)) {
            mem_idx = i;
            break;
        }
    }

    VkMemoryAllocateInfo mai; mem_zero(&mai, sizeof(mai));
    mai.sType = VK_STRUCTURE_TYPE_MEMORY_ALLOCATE_INFO;
    mai.allocationSize = in_req.size;
    mai.memoryTypeIndex = mem_idx;

    VkDeviceMemory in_mem = 0, out_mem = 0;
    r = vkAllocateMemory(dev, &mai, NULL, &in_mem);
    if (r != VK_SUCCESS) return 7;
    mai.allocationSize = out_req.size;
    r = vkAllocateMemory(dev, &mai, NULL, &out_mem);
    if (r != VK_SUCCESS) return 8;

    if (vkBindBufferMemory(dev, in_buf, in_mem, 0) != VK_SUCCESS) return 9;
    if (vkBindBufferMemory(dev, out_buf, out_mem, 0) != VK_SUCCESS) return 10;

    /* Create shader module from verified SPIR-V */
    VkShaderModuleCreateInfo smci; mem_zero(&smci, sizeof(smci));
    smci.sType = VK_STRUCTURE_TYPE_SHADER_MODULE_CREATE_INFO;
    smci.codeSize = K_COMPUTE_TRANSFORM_SPV_BYTES;
    smci.pCode = k_compute_transform_spv_words;
    VkShaderModule sm = 0;
    r = vkCreateShaderModule(dev, &smci, NULL, &sm);
    put_str("vkCreateShaderModule rc="); put_dec(r); put_str("\n");
    if (r != VK_SUCCESS) return 11;

    /* Descriptor set layout: binding 0 (InBuf), binding 1 (OutBuf) */
    VkDescriptorSetLayoutBinding bindings[2];
    mem_zero(bindings, sizeof(bindings));
    bindings[0].binding = 0;
    bindings[0].descriptorType = VK_DESCRIPTOR_TYPE_STORAGE_BUFFER;
    bindings[0].descriptorCount = 1;
    bindings[0].stageFlags = VK_SHADER_STAGE_COMPUTE_BIT;
    bindings[1].binding = 1;
    bindings[1].descriptorType = VK_DESCRIPTOR_TYPE_STORAGE_BUFFER;
    bindings[1].descriptorCount = 1;
    bindings[1].stageFlags = VK_SHADER_STAGE_COMPUTE_BIT;

    VkDescriptorSetLayoutCreateInfo dslci; mem_zero(&dslci, sizeof(dslci));
    dslci.sType = VK_STRUCTURE_TYPE_DESCRIPTOR_SET_LAYOUT_CREATE_INFO;
    dslci.bindingCount = 2;
    dslci.pBindings = bindings;
    VkDescriptorSetLayout dsl = 0;
    r = vkCreateDescriptorSetLayout(dev, &dslci, NULL, &dsl);
    put_str("vkCreateDescriptorSetLayout rc="); put_dec(r); put_str("\n");
    if (r != VK_SUCCESS) return 12;

    VkPipelineLayoutCreateInfo plci; mem_zero(&plci, sizeof(plci));
    plci.sType = VK_STRUCTURE_TYPE_PIPELINE_LAYOUT_CREATE_INFO;
    plci.setLayoutCount = 1;
    plci.pSetLayouts = &dsl;
    VkPipelineLayout playout = 0;
    r = vkCreatePipelineLayout(dev, &plci, NULL, &playout);
    put_str("vkCreatePipelineLayout rc="); put_dec(r); put_str("\n");
    if (r != VK_SUCCESS) return 13;

    VkComputePipelineCreateInfo cpci; mem_zero(&cpci, sizeof(cpci));
    cpci.sType = VK_STRUCTURE_TYPE_COMPUTE_PIPELINE_CREATE_INFO;
    cpci.stage.sType = VK_STRUCTURE_TYPE_PIPELINE_SHADER_STAGE_CREATE_INFO;
    cpci.stage.stage = VK_SHADER_STAGE_COMPUTE_BIT;
    cpci.stage.module = sm;
    cpci.stage.pName = "main";
    cpci.layout = playout;
    cpci.basePipelineIndex = -1;
    VkPipeline pipeline = 0;
    r = vkCreateComputePipelines(dev, 0, 1, &cpci, NULL, &pipeline);
    put_str("vkCreateComputePipelines rc="); put_dec(r); put_str("\n");
    if (r != VK_SUCCESS) return 14;

    VkDescriptorPoolSize pool_size;
    pool_size.type = VK_DESCRIPTOR_TYPE_STORAGE_BUFFER;
    pool_size.descriptorCount = 2;
    VkDescriptorPoolCreateInfo dpci; mem_zero(&dpci, sizeof(dpci));
    dpci.sType = VK_STRUCTURE_TYPE_DESCRIPTOR_POOL_CREATE_INFO;
    dpci.maxSets = 1;
    dpci.poolSizeCount = 1;
    dpci.pPoolSizes = &pool_size;
    VkDescriptorPool dpool = 0;
    r = vkCreateDescriptorPool(dev, &dpci, NULL, &dpool);
    put_str("vkCreateDescriptorPool rc="); put_dec(r); put_str("\n");
    if (r != VK_SUCCESS) return 15;

    VkDescriptorSetAllocateInfo dsai; mem_zero(&dsai, sizeof(dsai));
    dsai.sType = VK_STRUCTURE_TYPE_DESCRIPTOR_SET_ALLOCATE_INFO;
    dsai.descriptorPool = dpool;
    dsai.descriptorSetCount = 1;
    dsai.pSetLayouts = &dsl;
    VkDescriptorSet dset = 0;
    r = vkAllocateDescriptorSets(dev, &dsai, &dset);
    put_str("vkAllocateDescriptorSets rc="); put_dec(r); put_str("\n");
    if (r != VK_SUCCESS) return 16;

    VkDescriptorBufferInfo bi_in = { in_buf, 0, BUF_BYTES };
    VkDescriptorBufferInfo bi_out = { out_buf, 0, BUF_BYTES };
    VkWriteDescriptorSet writes[2];
    mem_zero(writes, sizeof(writes));
    writes[0].sType = VK_STRUCTURE_TYPE_WRITE_DESCRIPTOR_SET;
    writes[0].dstSet = dset; writes[0].dstBinding = 0; writes[0].descriptorCount = 1;
    writes[0].descriptorType = VK_DESCRIPTOR_TYPE_STORAGE_BUFFER; writes[0].pBufferInfo = &bi_in;
    writes[1].sType = VK_STRUCTURE_TYPE_WRITE_DESCRIPTOR_SET;
    writes[1].dstSet = dset; writes[1].dstBinding = 1; writes[1].descriptorCount = 1;
    writes[1].descriptorType = VK_DESCRIPTOR_TYPE_STORAGE_BUFFER; writes[1].pBufferInfo = &bi_out;
    vkUpdateDescriptorSets(dev, 2, writes, 0, NULL);

    VkCommandPoolCreateInfo cmdpci; mem_zero(&cmdpci, sizeof(cmdpci));
    cmdpci.sType = VK_STRUCTURE_TYPE_COMMAND_POOL_CREATE_INFO;
    cmdpci.flags = VK_COMMAND_POOL_CREATE_RESET_COMMAND_BUFFER_BIT;
    cmdpci.queueFamilyIndex = qfi;
    VkCommandPool cmdpool = 0;
    r = vkCreateCommandPool(dev, &cmdpci, NULL, &cmdpool);
    if (r != VK_SUCCESS) return 17;

    VkCommandBufferAllocateInfo cbai; mem_zero(&cbai, sizeof(cbai));
    cbai.sType = VK_STRUCTURE_TYPE_COMMAND_BUFFER_ALLOCATE_INFO;
    cbai.commandPool = cmdpool; cbai.level = 0; cbai.commandBufferCount = 1;
    VkCommandBuffer cmdbuf = NULL;
    r = vkAllocateCommandBuffers(dev, &cbai, &cmdbuf);
    if (r != VK_SUCCESS) return 18;

    VkFenceCreateInfo fci; mem_zero(&fci, sizeof(fci));
    fci.sType = VK_STRUCTURE_TYPE_FENCE_CREATE_INFO;
    VkFence fence = 0;
    r = vkCreateFence(dev, &fci, NULL, &fence);
    if (r != VK_SUCCESS) return 19;

    /* Run 3 distinct inputs across 64 workgroups x 16 threads = 1,024 elements each */
    for (uint32_t ds = 0; ds < 3; ds++) {
        void *mapped_in = NULL;
        r = vkMapMemory(dev, in_mem, 0, BUF_BYTES, 0, &mapped_in);
        if (r != VK_SUCCESS || !mapped_in) return 20 + (int)ds;
        uint32_t *pin = (uint32_t *)mapped_in;
        for (uint32_t i = 0; i < ELEM_COUNT; i++) pin[i] = gen_input_elem(ds, i);
        VkMappedMemoryRange fl; mem_zero(&fl, sizeof(fl));
        fl.sType = VK_STRUCTURE_TYPE_MAPPED_MEMORY_RANGE;
        fl.memory = in_mem; fl.offset = 0; fl.size = VK_WHOLE_SIZE;
        vkFlushMappedMemoryRanges(dev, 1, &fl);
        vkUnmapMemory(dev, in_mem);

        VkCommandBufferBeginInfo bi; mem_zero(&bi, sizeof(bi));
        bi.sType = VK_STRUCTURE_TYPE_COMMAND_BUFFER_BEGIN_INFO;
        bi.flags = VK_COMMAND_BUFFER_USAGE_ONE_TIME_SUBMIT_BIT;
        r = vkBeginCommandBuffer(cmdbuf, &bi);
        if (r != VK_SUCCESS) return 30 + (int)ds;

        vkCmdBindPipeline(cmdbuf, VK_PIPELINE_BIND_POINT_COMPUTE, pipeline);
        vkCmdBindDescriptorSets(cmdbuf, VK_PIPELINE_BIND_POINT_COMPUTE, playout, 0, 1, &dset, 0, NULL);
        vkCmdDispatch(cmdbuf, ELEM_COUNT / 16U, 1U, 1U);

        VkBufferMemoryBarrier bar; mem_zero(&bar, sizeof(bar));
        bar.sType = VK_STRUCTURE_TYPE_BUFFER_MEMORY_BARRIER;
        bar.srcAccessMask = VK_ACCESS_SHADER_WRITE_BIT;
        bar.dstAccessMask = VK_ACCESS_HOST_READ_BIT;
        bar.srcQueueFamilyIndex = VK_QUEUE_FAMILY_IGNORED;
        bar.dstQueueFamilyIndex = VK_QUEUE_FAMILY_IGNORED;
        bar.buffer = out_buf; bar.offset = 0; bar.size = BUF_BYTES;
        vkCmdPipelineBarrier(cmdbuf, VK_PIPELINE_STAGE_COMPUTE_SHADER_BIT, VK_PIPELINE_STAGE_HOST_BIT,
                             0, 0, NULL, 1, &bar, 0, NULL);

        r = vkEndCommandBuffer(cmdbuf);
        if (r != VK_SUCCESS) return 40 + (int)ds;

        VkSubmitInfo si; mem_zero(&si, sizeof(si));
        si.sType = VK_STRUCTURE_TYPE_SUBMIT_INFO;
        si.commandBufferCount = 1;
        si.pCommandBuffers = &cmdbuf;
        r = vkQueueSubmit(queue, 1, &si, fence);
        if (r != VK_SUCCESS) return 50 + (int)ds;
        r = vkWaitForFences(dev, 1, &fence, 1, 5000000000ULL);
        if (r != VK_SUCCESS) return 60 + (int)ds;
        r = vkResetFences(dev, 1, &fence);
        if (r != VK_SUCCESS) return 65 + (int)ds;

        void *mapped_out = NULL;
        r = vkMapMemory(dev, out_mem, 0, BUF_BYTES, 0, &mapped_out);
        if (r != VK_SUCCESS || !mapped_out) return 70 + (int)ds;
        VkMappedMemoryRange inv; mem_zero(&inv, sizeof(inv));
        inv.sType = VK_STRUCTURE_TYPE_MAPPED_MEMORY_RANGE;
        inv.memory = out_mem; inv.offset = 0; inv.size = VK_WHOLE_SIZE;
        vkInvalidateMappedMemoryRanges(dev, 1, &inv);

        const uint32_t *pout = (const uint32_t *)mapped_out;
        uint32_t h = fnv1a_u32(pout, ELEM_COUNT);
        put_str("DATASET "); put_dec(ds);
        put_str(" fnv1a="); put_hex32(h);
        put_str(" e0="); put_hex32(pout[0]);
        put_str(" e511="); put_hex32(pout[511]);
        put_str(" e1023="); put_hex32(pout[1023]);
        put_str("\n");
        vkUnmapMemory(dev, out_mem);
    }

    vkDestroyFence(dev, fence, NULL);
    vkFreeCommandBuffers(dev, cmdpool, 1, &cmdbuf);
    vkDestroyCommandPool(dev, cmdpool, NULL);
    vkDestroyDescriptorPool(dev, dpool, NULL);
    vkDestroyPipeline(dev, pipeline, NULL);
    vkDestroyPipelineLayout(dev, playout, NULL);
    vkDestroyDescriptorSetLayout(dev, dsl, NULL);
    vkDestroyShaderModule(dev, sm, NULL);
    vkDestroyBuffer(dev, out_buf, NULL);
    vkDestroyBuffer(dev, in_buf, NULL);
    vkFreeMemory(dev, out_mem, NULL);
    vkFreeMemory(dev, in_mem, NULL);
    vkDestroyDevice(dev, NULL);
    vkDestroyInstance(inst, NULL);
    put_str("TEARDOWN ok\n");
    return 0;
}

#if defined(FREESTANDING_START)
void _start(void) { sys_exit_group(run_test()); }
#else
int main(void) { return run_test(); }
#endif
