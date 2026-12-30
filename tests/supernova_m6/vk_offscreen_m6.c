/*
 * Host-Native x86-64 Mesa Lavapipe Vulkan Offscreen Clear/Readback Probe (M6)
 *
 * Scope: Validates host-native x86-64 Vulkan 1.1+ software rasterizer (Mesa Lavapipe)
 * offscreen VkImage clear, layout transitions, image-to-buffer copy, full 64x64 pixel
 * verification and FNV-1a hashing BEFORE vkUnmapMemory, strict VkResult & memory-type
 * checks, and complete resource teardown.
 *
 * NOTE: This is a HOST-NATIVE x86-64 Mesa Lavapipe probe ONLY — NOT translated guest
 * Vulkan/DXVK and NOT physical GPU / Android Moto G51 5G verification.
 */
#include <dlfcn.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

typedef uint32_t VkFlags;
typedef uint32_t VkBool32;
typedef uint64_t VkDeviceSize;
typedef int32_t VkResult;
typedef void *VkInstance;
typedef void *VkPhysicalDevice;
typedef void *VkDevice;
typedef void *VkQueue;
typedef void *VkCommandPool;
typedef void *VkCommandBuffer;
typedef uint64_t VkImage;
typedef uint64_t VkBuffer;
typedef uint64_t VkDeviceMemory;
typedef uint64_t VkFence;

#define VK_SUCCESS 0
#define VK_STRUCTURE_TYPE_APPLICATION_INFO 0
#define VK_STRUCTURE_TYPE_INSTANCE_CREATE_INFO 1
#define VK_STRUCTURE_TYPE_DEVICE_QUEUE_CREATE_INFO 2
#define VK_STRUCTURE_TYPE_DEVICE_CREATE_INFO 3
#define VK_STRUCTURE_TYPE_SUBMIT_INFO 4
#define VK_STRUCTURE_TYPE_MEMORY_ALLOCATE_INFO 5
#define VK_STRUCTURE_TYPE_BUFFER_CREATE_INFO 12
#define VK_STRUCTURE_TYPE_IMAGE_CREATE_INFO 14
#define VK_STRUCTURE_TYPE_COMMAND_POOL_CREATE_INFO 39
#define VK_STRUCTURE_TYPE_COMMAND_BUFFER_ALLOCATE_INFO 40
#define VK_STRUCTURE_TYPE_COMMAND_BUFFER_BEGIN_INFO 42
#define VK_STRUCTURE_TYPE_IMAGE_MEMORY_BARRIER 45

#define VK_IMAGE_TYPE_2D 1
#define VK_FORMAT_R8G8B8A8_UNORM 37
#define VK_IMAGE_TILING_OPTIMAL 0
#define VK_IMAGE_USAGE_TRANSFER_SRC_BIT 0x00000001
#define VK_IMAGE_USAGE_TRANSFER_DST_BIT 0x00000002
#define VK_BUFFER_USAGE_TRANSFER_DST_BIT 0x00000002
#define VK_SHARING_MODE_EXCLUSIVE 0
#define VK_SAMPLE_COUNT_1_BIT 1
#define VK_IMAGE_LAYOUT_UNDEFINED 0
#define VK_IMAGE_LAYOUT_TRANSFER_SRC_OPTIMAL 6
#define VK_IMAGE_LAYOUT_TRANSFER_DST_OPTIMAL 7
#define VK_IMAGE_ASPECT_COLOR_BIT 1
#define VK_QUEUE_GRAPHICS_BIT 0x00000001
#define VK_QUEUE_TRANSFER_BIT 0x00000004
#define VK_MEMORY_PROPERTY_DEVICE_LOCAL_BIT 0x00000001
#define VK_MEMORY_PROPERTY_HOST_VISIBLE_BIT 0x00000002
#define VK_MEMORY_PROPERTY_HOST_COHERENT_BIT 0x00000004
#define VK_COMMAND_BUFFER_LEVEL_PRIMARY 0
#define VK_COMMAND_BUFFER_USAGE_ONE_TIME_SUBMIT_BIT 0x00000001
#define VK_PIPELINE_STAGE_TOP_OF_PIPE_BIT 0x00000001
#define VK_PIPELINE_STAGE_TRANSFER_BIT 0x00001000
#define VK_PIPELINE_STAGE_HOST_BIT 0x00004000
#define VK_ACCESS_TRANSFER_READ_BIT 0x00000800
#define VK_ACCESS_TRANSFER_WRITE_BIT 0x00001000
#define VK_ACCESS_HOST_READ_BIT 0x00002000
#define VK_QUEUE_FAMILY_IGNORED (~0u)
#define VK_MAKE_VERSION(maj, min, pat) (((maj) << 22) | ((min) << 12) | (pat))

typedef struct {
    int32_t sType;
    const void *pNext;
    const char *pApplicationName;
    uint32_t applicationVersion;
    const char *pEngineName;
    uint32_t engineVersion;
    uint32_t apiVersion;
} VkApplicationInfo;

typedef struct {
    int32_t sType;
    const void *pNext;
    VkFlags flags;
    const VkApplicationInfo *pApplicationInfo;
    uint32_t enabledLayerCount;
    const char *const *ppEnabledLayerNames;
    uint32_t enabledExtensionCount;
    const char *const *ppEnabledExtensionNames;
} VkInstanceCreateInfo;

typedef struct {
    uint32_t apiVersion;
    uint32_t driverVersion;
    uint32_t vendorID;
    uint32_t deviceID;
    uint32_t deviceType;
    char deviceName[256];
    uint8_t pipelineCacheUUID[16];
    uint8_t limits_and_sparse[1024];
} VkPhysicalDeviceProperties;

typedef struct {
    VkFlags queueFlags;
    uint32_t queueCount;
    uint32_t timestampValidBits;
    uint32_t minImageTransferGranularity[3];
} VkQueueFamilyProperties;

typedef struct {
    int32_t sType;
    const void *pNext;
    VkFlags flags;
    uint32_t queueFamilyIndex;
    uint32_t queueCount;
    const float *pQueuePriorities;
} VkDeviceQueueCreateInfo;

typedef struct {
    int32_t sType;
    const void *pNext;
    VkFlags flags;
    uint32_t queueCreateInfoCount;
    const VkDeviceQueueCreateInfo *pQueueCreateInfos;
    uint32_t enabledLayerCount;
    const char *const *ppEnabledLayerNames;
    uint32_t enabledExtensionCount;
    const char *const *ppEnabledExtensionNames;
    const void *pEnabledFeatures;
} VkDeviceCreateInfo;

typedef struct {
    uint32_t width, height, depth;
} VkExtent3D;

typedef struct {
    int32_t x, y, z;
} VkOffset3D;

typedef struct {
    int32_t sType;
    const void *pNext;
    VkFlags flags;
    int32_t imageType;
    int32_t format;
    VkExtent3D extent;
    uint32_t mipLevels;
    uint32_t arrayLayers;
    uint32_t samples;
    int32_t tiling;
    VkFlags usage;
    int32_t sharingMode;
    uint32_t queueFamilyIndexCount;
    const uint32_t *pQueueFamilyIndices;
    int32_t initialLayout;
} VkImageCreateInfo;

typedef struct {
    int32_t sType;
    const void *pNext;
    VkFlags flags;
    VkDeviceSize size;
    VkFlags usage;
    int32_t sharingMode;
    uint32_t queueFamilyIndexCount;
    const uint32_t *pQueueFamilyIndices;
} VkBufferCreateInfo;

typedef struct {
    VkDeviceSize size;
    VkDeviceSize alignment;
    uint32_t memoryTypeBits;
} VkMemoryRequirements;

typedef struct {
    VkFlags propertyFlags;
    uint32_t heapIndex;
} VkMemoryType;

typedef struct {
    VkDeviceSize size;
    VkFlags flags;
} VkMemoryHeap;

typedef struct {
    uint32_t memoryTypeCount;
    VkMemoryType memoryTypes[32];
    uint32_t memoryHeapCount;
    VkMemoryHeap memoryHeaps[16];
} VkPhysicalDeviceMemoryProperties;

typedef struct {
    int32_t sType;
    const void *pNext;
    VkDeviceSize allocationSize;
    uint32_t memoryTypeIndex;
} VkMemoryAllocateInfo;

typedef struct {
    int32_t sType;
    const void *pNext;
    VkFlags flags;
    uint32_t queueFamilyIndex;
} VkCommandPoolCreateInfo;

typedef struct {
    int32_t sType;
    const void *pNext;
    VkCommandPool commandPool;
    int32_t level;
    uint32_t commandBufferCount;
} VkCommandBufferAllocateInfo;

typedef struct {
    int32_t sType;
    const void *pNext;
    VkFlags flags;
    const void *pInheritanceInfo;
} VkCommandBufferBeginInfo;

typedef struct {
    VkFlags aspectMask;
    uint32_t baseMipLevel;
    uint32_t levelCount;
    uint32_t baseArrayLayer;
    uint32_t layerCount;
} VkImageSubresourceRange;

typedef struct {
    int32_t sType;
    const void *pNext;
    VkFlags srcAccessMask;
    VkFlags dstAccessMask;
    int32_t oldLayout;
    int32_t newLayout;
    uint32_t srcQueueFamilyIndex;
    uint32_t dstQueueFamilyIndex;
    VkImage image;
    VkImageSubresourceRange subresourceRange;
} VkImageMemoryBarrier;

typedef union {
    float float32[4];
    int32_t int32[4];
    uint32_t uint32[4];
} VkClearColorValue;

typedef struct {
    VkFlags aspectMask;
    uint32_t mipLevel;
    uint32_t baseArrayLayer;
    uint32_t layerCount;
} VkImageSubresourceLayers;

typedef struct {
    VkDeviceSize bufferOffset;
    uint32_t bufferRowLength;
    uint32_t bufferImageHeight;
    VkImageSubresourceLayers imageSubresource;
    VkOffset3D imageOffset;
    VkExtent3D imageExtent;
} VkBufferImageCopy;

typedef struct {
    int32_t sType;
    const void *pNext;
    uint32_t waitSemaphoreCount;
    const void *pWaitSemaphores;
    const VkFlags *pWaitDstStageMask;
    uint32_t commandBufferCount;
    const VkCommandBuffer *pCommandBuffers;
    uint32_t signalSemaphoreCount;
    const void *pSignalSemaphores;
} VkSubmitInfo;

static uint32_t find_mem_type(const VkPhysicalDeviceMemoryProperties *mp, uint32_t type_bits, VkFlags req) {
    for (uint32_t i = 0; i < mp->memoryTypeCount; i++) {
        if ((type_bits & (1u << i)) && ((mp->memoryTypes[i].propertyFlags & req) == req)) {
            return i;
        }
    }
    return 0xffffffffu;
}

#define VK_CHECK(expr, label) do { \
    VkResult _r = (expr); \
    if (_r != VK_SUCCESS) { \
        fprintf(stderr, "VK_ERROR at %s: %d\n", (label), (int)_r); \
        rc = 1; \
        goto cleanup; \
    } \
} while (0)

#define LOAD_SYM(var, type, name) do { \
    var = (type)dlsym(lib, name); \
    if (!var) { \
        fprintf(stderr, "DLSYM_ERROR: missing %s\n", name); \
        rc = 1; \
        goto cleanup; \
    } \
} while (0)

int main(void) {
    int rc = 0;
    void *lib = NULL;
    VkInstance instance = NULL;
    VkDevice device = NULL;
    VkCommandPool pool = NULL;
    VkImage image = 0;
    VkBuffer buffer = 0;
    VkDeviceMemory img_mem = 0;
    VkDeviceMemory buf_mem = 0;
    void *mapped = NULL;

    VkResult (*fnCreateInstance)(const VkInstanceCreateInfo *, const void *, VkInstance *) = NULL;
    void (*fnDestroyInstance)(VkInstance, const void *) = NULL;
    VkResult (*fnEnumPhysDevs)(VkInstance, uint32_t *, VkPhysicalDevice *) = NULL;
    void (*fnGetPhysProps)(VkPhysicalDevice, VkPhysicalDeviceProperties *) = NULL;
    void (*fnGetQueueProps)(VkPhysicalDevice, uint32_t *, VkQueueFamilyProperties *) = NULL;
    void (*fnGetMemProps)(VkPhysicalDevice, VkPhysicalDeviceMemoryProperties *) = NULL;
    VkResult (*fnCreateDevice)(VkPhysicalDevice, const VkDeviceCreateInfo *, const void *, VkDevice *) = NULL;
    void (*fnDestroyDevice)(VkDevice, const void *) = NULL;
    void (*fnGetDeviceQueue)(VkDevice, uint32_t, uint32_t, VkQueue *) = NULL;
    VkResult (*fnCreateImage)(VkDevice, const VkImageCreateInfo *, const void *, VkImage *) = NULL;
    void (*fnDestroyImage)(VkDevice, VkImage, const void *) = NULL;
    void (*fnGetImageMemReq)(VkDevice, VkImage, VkMemoryRequirements *) = NULL;
    VkResult (*fnBindImageMem)(VkDevice, VkImage, VkDeviceMemory, VkDeviceSize) = NULL;
    VkResult (*fnCreateBuffer)(VkDevice, const VkBufferCreateInfo *, const void *, VkBuffer *) = NULL;
    void (*fnDestroyBuffer)(VkDevice, VkBuffer, const void *) = NULL;
    void (*fnGetBufferMemReq)(VkDevice, VkBuffer, VkMemoryRequirements *) = NULL;
    VkResult (*fnBindBufferMem)(VkDevice, VkBuffer, VkDeviceMemory, VkDeviceSize) = NULL;
    VkResult (*fnAllocMem)(VkDevice, const VkMemoryAllocateInfo *, const void *, VkDeviceMemory *) = NULL;
    void (*fnFreeMem)(VkDevice, VkDeviceMemory, const void *) = NULL;
    VkResult (*fnMapMem)(VkDevice, VkDeviceMemory, VkDeviceSize, VkDeviceSize, VkFlags, void **) = NULL;
    void (*fnUnmapMem)(VkDevice, VkDeviceMemory) = NULL;
    VkResult (*fnCreateCmdPool)(VkDevice, const VkCommandPoolCreateInfo *, const void *, VkCommandPool *) = NULL;
    void (*fnDestroyCmdPool)(VkDevice, VkCommandPool, const void *) = NULL;
    VkResult (*fnAllocCmdBufs)(VkDevice, const VkCommandBufferAllocateInfo *, VkCommandBuffer *) = NULL;
    VkResult (*fnBeginCmdBuf)(VkCommandBuffer, const VkCommandBufferBeginInfo *) = NULL;
    VkResult (*fnEndCmdBuf)(VkCommandBuffer) = NULL;
    void (*fnCmdBarrier)(VkCommandBuffer, VkFlags, VkFlags, VkFlags, uint32_t, const void *, uint32_t, const void *, uint32_t, const VkImageMemoryBarrier *) = NULL;
    void (*fnCmdClearColor)(VkCommandBuffer, VkImage, int32_t, const VkClearColorValue *, uint32_t, const VkImageSubresourceRange *) = NULL;
    void (*fnCmdCopyImgToBuf)(VkCommandBuffer, VkImage, int32_t, VkBuffer, uint32_t, const VkBufferImageCopy *) = NULL;
    VkResult (*fnQueueSubmit)(VkQueue, uint32_t, const VkSubmitInfo *, VkFence) = NULL;
    VkResult (*fnQueueWaitIdle)(VkQueue) = NULL;

    lib = dlopen("libvulkan.so.1", RTLD_NOW);
    if (!lib) {
        fprintf(stderr, "DLOPEN_ERROR: %s\n", dlerror());
        return 1;
    }

    LOAD_SYM(fnCreateInstance, VkResult(*)(const VkInstanceCreateInfo *, const void *, VkInstance *), "vkCreateInstance");
    LOAD_SYM(fnDestroyInstance, void(*)(VkInstance, const void *), "vkDestroyInstance");
    LOAD_SYM(fnEnumPhysDevs, VkResult(*)(VkInstance, uint32_t *, VkPhysicalDevice *), "vkEnumeratePhysicalDevices");
    LOAD_SYM(fnGetPhysProps, void(*)(VkPhysicalDevice, VkPhysicalDeviceProperties *), "vkGetPhysicalDeviceProperties");
    LOAD_SYM(fnGetQueueProps, void(*)(VkPhysicalDevice, uint32_t *, VkQueueFamilyProperties *), "vkGetPhysicalDeviceQueueFamilyProperties");
    LOAD_SYM(fnGetMemProps, void(*)(VkPhysicalDevice, VkPhysicalDeviceMemoryProperties *), "vkGetPhysicalDeviceMemoryProperties");
    LOAD_SYM(fnCreateDevice, VkResult(*)(VkPhysicalDevice, const VkDeviceCreateInfo *, const void *, VkDevice *), "vkCreateDevice");
    LOAD_SYM(fnDestroyDevice, void(*)(VkDevice, const void *), "vkDestroyDevice");
    LOAD_SYM(fnGetDeviceQueue, void(*)(VkDevice, uint32_t, uint32_t, VkQueue *), "vkGetDeviceQueue");
    LOAD_SYM(fnCreateImage, VkResult(*)(VkDevice, const VkImageCreateInfo *, const void *, VkImage *), "vkCreateImage");
    LOAD_SYM(fnDestroyImage, void(*)(VkDevice, VkImage, const void *), "vkDestroyImage");
    LOAD_SYM(fnGetImageMemReq, void(*)(VkDevice, VkImage, VkMemoryRequirements *), "vkGetImageMemoryRequirements");
    LOAD_SYM(fnBindImageMem, VkResult(*)(VkDevice, VkImage, VkDeviceMemory, VkDeviceSize), "vkBindImageMemory");
    LOAD_SYM(fnCreateBuffer, VkResult(*)(VkDevice, const VkBufferCreateInfo *, const void *, VkBuffer *), "vkCreateBuffer");
    LOAD_SYM(fnDestroyBuffer, void(*)(VkDevice, VkBuffer, const void *), "vkDestroyBuffer");
    LOAD_SYM(fnGetBufferMemReq, void(*)(VkDevice, VkBuffer, VkMemoryRequirements *), "vkGetBufferMemoryRequirements");
    LOAD_SYM(fnBindBufferMem, VkResult(*)(VkDevice, VkBuffer, VkDeviceMemory, VkDeviceSize), "vkBindBufferMemory");
    LOAD_SYM(fnAllocMem, VkResult(*)(VkDevice, const VkMemoryAllocateInfo *, const void *, VkDeviceMemory *), "vkAllocateMemory");
    LOAD_SYM(fnFreeMem, void(*)(VkDevice, VkDeviceMemory, const void *), "vkFreeMemory");
    LOAD_SYM(fnMapMem, VkResult(*)(VkDevice, VkDeviceMemory, VkDeviceSize, VkDeviceSize, VkFlags, void **), "vkMapMemory");
    LOAD_SYM(fnUnmapMem, void(*)(VkDevice, VkDeviceMemory), "vkUnmapMemory");
    LOAD_SYM(fnCreateCmdPool, VkResult(*)(VkDevice, const VkCommandPoolCreateInfo *, const void *, VkCommandPool *), "vkCreateCommandPool");
    LOAD_SYM(fnDestroyCmdPool, void(*)(VkDevice, VkCommandPool, const void *), "vkDestroyCommandPool");
    LOAD_SYM(fnAllocCmdBufs, VkResult(*)(VkDevice, const VkCommandBufferAllocateInfo *, VkCommandBuffer *), "vkAllocateCommandBuffers");
    LOAD_SYM(fnBeginCmdBuf, VkResult(*)(VkCommandBuffer, const VkCommandBufferBeginInfo *), "vkBeginCommandBuffer");
    LOAD_SYM(fnEndCmdBuf, VkResult(*)(VkCommandBuffer), "vkEndCommandBuffer");
    LOAD_SYM(fnCmdBarrier, void(*)(VkCommandBuffer, VkFlags, VkFlags, VkFlags, uint32_t, const void *, uint32_t, const void *, uint32_t, const VkImageMemoryBarrier *), "vkCmdPipelineBarrier");
    LOAD_SYM(fnCmdClearColor, void(*)(VkCommandBuffer, VkImage, int32_t, const VkClearColorValue *, uint32_t, const VkImageSubresourceRange *), "vkCmdClearColorImage");
    LOAD_SYM(fnCmdCopyImgToBuf, void(*)(VkCommandBuffer, VkImage, int32_t, VkBuffer, uint32_t, const VkBufferImageCopy *), "vkCmdCopyImageToBuffer");
    LOAD_SYM(fnQueueSubmit, VkResult(*)(VkQueue, uint32_t, const VkSubmitInfo *, VkFence), "vkQueueSubmit");
    LOAD_SYM(fnQueueWaitIdle, VkResult(*)(VkQueue), "vkQueueWaitIdle");

    VkApplicationInfo app = {0};
    app.sType = VK_STRUCTURE_TYPE_APPLICATION_INFO;
    app.pApplicationName = "canopus_m6_vk_probe";
    app.apiVersion = VK_MAKE_VERSION(1, 1, 0);

    VkInstanceCreateInfo ici = {0};
    ici.sType = VK_STRUCTURE_TYPE_INSTANCE_CREATE_INFO;
    ici.pApplicationInfo = &app;
    VK_CHECK(fnCreateInstance(&ici, NULL, &instance), "vkCreateInstance");

    uint32_t dev_count = 0;
    VK_CHECK(fnEnumPhysDevs(instance, &dev_count, NULL), "vkEnumeratePhysicalDevices(count)");
    if (dev_count == 0) {
        fprintf(stderr, "No Vulkan physical devices found\n");
        rc = 1;
        goto cleanup;
    }
    VkPhysicalDevice phys_devs[8];
    if (dev_count > 8) dev_count = 8;
    VK_CHECK(fnEnumPhysDevs(instance, &dev_count, phys_devs), "vkEnumeratePhysicalDevices(list)");
    VkPhysicalDevice phys = phys_devs[0];

    VkPhysicalDeviceProperties props;
    memset(&props, 0, sizeof(props));
    fnGetPhysProps(phys, &props);

    uint32_t qcount = 0;
    fnGetQueueProps(phys, &qcount, NULL);
    VkQueueFamilyProperties qprops[16];
    if (qcount > 16) qcount = 16;
    fnGetQueueProps(phys, &qcount, qprops);
    uint32_t qfam = 0xffffffffu;
    for (uint32_t i = 0; i < qcount; i++) {
        if ((qprops[i].queueFlags & (VK_QUEUE_GRAPHICS_BIT | VK_QUEUE_TRANSFER_BIT)) != 0) {
            qfam = i;
            break;
        }
    }
    if (qfam == 0xffffffffu) {
        fprintf(stderr, "No graphics/transfer queue family found\n");
        rc = 1;
        goto cleanup;
    }

    float qprio = 1.0f;
    VkDeviceQueueCreateInfo dqci = {0};
    dqci.sType = VK_STRUCTURE_TYPE_DEVICE_QUEUE_CREATE_INFO;
    dqci.queueFamilyIndex = qfam;
    dqci.queueCount = 1;
    dqci.pQueuePriorities = &qprio;

    VkDeviceCreateInfo dci = {0};
    dci.sType = VK_STRUCTURE_TYPE_DEVICE_CREATE_INFO;
    dci.queueCreateInfoCount = 1;
    dci.pQueueCreateInfos = &dqci;
    VK_CHECK(fnCreateDevice(phys, &dci, NULL, &device), "vkCreateDevice");

    VkQueue queue = NULL;
    fnGetDeviceQueue(device, qfam, 0, &queue);

    const uint32_t W = 64, H = 64;
    const VkDeviceSize byte_size = (VkDeviceSize)W * H * 4;

    VkImageCreateInfo img_ci = {0};
    img_ci.sType = VK_STRUCTURE_TYPE_IMAGE_CREATE_INFO;
    img_ci.imageType = VK_IMAGE_TYPE_2D;
    img_ci.format = VK_FORMAT_R8G8B8A8_UNORM;
    img_ci.extent.width = W;
    img_ci.extent.height = H;
    img_ci.extent.depth = 1;
    img_ci.mipLevels = 1;
    img_ci.arrayLayers = 1;
    img_ci.samples = VK_SAMPLE_COUNT_1_BIT;
    img_ci.tiling = VK_IMAGE_TILING_OPTIMAL;
    img_ci.usage = VK_IMAGE_USAGE_TRANSFER_DST_BIT | VK_IMAGE_USAGE_TRANSFER_SRC_BIT;
    img_ci.sharingMode = VK_SHARING_MODE_EXCLUSIVE;
    img_ci.initialLayout = VK_IMAGE_LAYOUT_UNDEFINED;
    VK_CHECK(fnCreateImage(device, &img_ci, NULL, &image), "vkCreateImage");

    VkPhysicalDeviceMemoryProperties mprops;
    memset(&mprops, 0, sizeof(mprops));
    fnGetMemProps(phys, &mprops);

    VkMemoryRequirements img_req;
    fnGetImageMemReq(device, image, &img_req);
    uint32_t img_mt = find_mem_type(&mprops, img_req.memoryTypeBits, VK_MEMORY_PROPERTY_DEVICE_LOCAL_BIT);
    if (img_mt == 0xffffffffu) {
        fprintf(stderr, "No device-local memory type for VkImage\n");
        rc = 1;
        goto cleanup;
    }
    VkMemoryAllocateInfo img_ai = {0};
    img_ai.sType = VK_STRUCTURE_TYPE_MEMORY_ALLOCATE_INFO;
    img_ai.allocationSize = img_req.size;
    img_ai.memoryTypeIndex = img_mt;
    VK_CHECK(fnAllocMem(device, &img_ai, NULL, &img_mem), "vkAllocateMemory(image)");
    VK_CHECK(fnBindImageMem(device, image, img_mem, 0), "vkBindImageMemory");

    VkBufferCreateInfo buf_ci = {0};
    buf_ci.sType = VK_STRUCTURE_TYPE_BUFFER_CREATE_INFO;
    buf_ci.size = byte_size;
    buf_ci.usage = VK_BUFFER_USAGE_TRANSFER_DST_BIT;
    buf_ci.sharingMode = VK_SHARING_MODE_EXCLUSIVE;
    VK_CHECK(fnCreateBuffer(device, &buf_ci, NULL, &buffer), "vkCreateBuffer");

    VkMemoryRequirements buf_req;
    fnGetBufferMemReq(device, buffer, &buf_req);
    uint32_t buf_mt = find_mem_type(&mprops, buf_req.memoryTypeBits,
        VK_MEMORY_PROPERTY_HOST_VISIBLE_BIT | VK_MEMORY_PROPERTY_HOST_COHERENT_BIT);
    if (buf_mt == 0xffffffffu) {
        fprintf(stderr, "No host-visible coherent memory type for readback VkBuffer\n");
        rc = 1;
        goto cleanup;
    }
    VkMemoryAllocateInfo buf_ai = {0};
    buf_ai.sType = VK_STRUCTURE_TYPE_MEMORY_ALLOCATE_INFO;
    buf_ai.allocationSize = buf_req.size;
    buf_ai.memoryTypeIndex = buf_mt;
    VK_CHECK(fnAllocMem(device, &buf_ai, NULL, &buf_mem), "vkAllocateMemory(buffer)");
    VK_CHECK(fnBindBufferMem(device, buffer, buf_mem, 0), "vkBindBufferMemory");

    VkCommandPoolCreateInfo cpci = {0};
    cpci.sType = VK_STRUCTURE_TYPE_COMMAND_POOL_CREATE_INFO;
    cpci.queueFamilyIndex = qfam;
    VK_CHECK(fnCreateCmdPool(device, &cpci, NULL, &pool), "vkCreateCommandPool");

    VkCommandBufferAllocateInfo cbai = {0};
    cbai.sType = VK_STRUCTURE_TYPE_COMMAND_BUFFER_ALLOCATE_INFO;
    cbai.commandPool = pool;
    cbai.level = VK_COMMAND_BUFFER_LEVEL_PRIMARY;
    cbai.commandBufferCount = 1;
    VkCommandBuffer cmd = NULL;
    VK_CHECK(fnAllocCmdBufs(device, &cbai, &cmd), "vkAllocateCommandBuffers");

    VkCommandBufferBeginInfo cbbi = {0};
    cbbi.sType = VK_STRUCTURE_TYPE_COMMAND_BUFFER_BEGIN_INFO;
    cbbi.flags = VK_COMMAND_BUFFER_USAGE_ONE_TIME_SUBMIT_BIT;
    VK_CHECK(fnBeginCmdBuf(cmd, &cbbi), "vkBeginCommandBuffer");

    VkImageSubresourceRange range = {VK_IMAGE_ASPECT_COLOR_BIT, 0, 1, 0, 1};

    VkImageMemoryBarrier b1 = {0};
    b1.sType = VK_STRUCTURE_TYPE_IMAGE_MEMORY_BARRIER;
    b1.srcAccessMask = 0;
    b1.dstAccessMask = VK_ACCESS_TRANSFER_WRITE_BIT;
    b1.oldLayout = VK_IMAGE_LAYOUT_UNDEFINED;
    b1.newLayout = VK_IMAGE_LAYOUT_TRANSFER_DST_OPTIMAL;
    b1.srcQueueFamilyIndex = VK_QUEUE_FAMILY_IGNORED;
    b1.dstQueueFamilyIndex = VK_QUEUE_FAMILY_IGNORED;
    b1.image = image;
    b1.subresourceRange = range;
    fnCmdBarrier(cmd, VK_PIPELINE_STAGE_TOP_OF_PIPE_BIT, VK_PIPELINE_STAGE_TRANSFER_BIT, 0, 0, NULL, 0, NULL, 1, &b1);

    VkClearColorValue clr;
    clr.float32[0] = 0.25f; /* ~64 */
    clr.float32[1] = 0.50f; /* ~128 */
    clr.float32[2] = 0.75f; /* ~191 */
    clr.float32[3] = 1.00f; /* 255 */
    fnCmdClearColor(cmd, image, VK_IMAGE_LAYOUT_TRANSFER_DST_OPTIMAL, &clr, 1, &range);

    VkImageMemoryBarrier b2 = b1;
    b2.srcAccessMask = VK_ACCESS_TRANSFER_WRITE_BIT;
    b2.dstAccessMask = VK_ACCESS_TRANSFER_READ_BIT;
    b2.oldLayout = VK_IMAGE_LAYOUT_TRANSFER_DST_OPTIMAL;
    b2.newLayout = VK_IMAGE_LAYOUT_TRANSFER_SRC_OPTIMAL;
    fnCmdBarrier(cmd, VK_PIPELINE_STAGE_TRANSFER_BIT, VK_PIPELINE_STAGE_TRANSFER_BIT, 0, 0, NULL, 0, NULL, 1, &b2);

    VkBufferImageCopy region = {0};
    region.imageSubresource.aspectMask = VK_IMAGE_ASPECT_COLOR_BIT;
    region.imageSubresource.mipLevel = 0;
    region.imageSubresource.baseArrayLayer = 0;
    region.imageSubresource.layerCount = 1;
    region.imageExtent.width = W;
    region.imageExtent.height = H;
    region.imageExtent.depth = 1;
    fnCmdCopyImgToBuf(cmd, image, VK_IMAGE_LAYOUT_TRANSFER_SRC_OPTIMAL, buffer, 1, &region);

    VK_CHECK(fnEndCmdBuf(cmd), "vkEndCommandBuffer");

    VkSubmitInfo si = {0};
    si.sType = VK_STRUCTURE_TYPE_SUBMIT_INFO;
    si.commandBufferCount = 1;
    si.pCommandBuffers = &cmd;
    VK_CHECK(fnQueueSubmit(queue, 1, &si, 0), "vkQueueSubmit");
    VK_CHECK(fnQueueWaitIdle(queue), "vkQueueWaitIdle");

    /* Map, verify ALL 4096 pixels and hash BEFORE vkUnmapMemory */
    VK_CHECK(fnMapMem(device, buf_mem, 0, byte_size, 0, &mapped), "vkMapMemory");
    const uint8_t *px = (const uint8_t *)mapped;
    uint32_t bad_pixels = 0;
    uint64_t fnv = 14695981039346656037ULL;
    uint8_t first_r = px[0], first_g = px[1], first_b = px[2], first_a = px[3];
    for (uint32_t i = 0; i < W * H; i++) {
        uint8_t r = px[i * 4 + 0];
        uint8_t g = px[i * 4 + 1];
        uint8_t b = px[i * 4 + 2];
        uint8_t a = px[i * 4 + 3];
        if (abs((int)r - 64) > 1 || abs((int)g - 128) > 1 || abs((int)b - 191) > 1 || a != 255) {
            bad_pixels++;
        }
        for (int c = 0; c < 4; c++) {
            fnv ^= (uint64_t)px[i * 4 + c];
            fnv *= 1099511628211ULL;
        }
    }
    fnUnmapMem(device, buf_mem);
    mapped = NULL;

    printf("BACKEND_IDENTITY=host_native_x86_64_mesa_lavapipe_offscreen_clear_readback\n");
    printf("DEVICE_NAME=%s\n", props.deviceName);
    printf("API_VERSION=%u.%u.%u\n",
           (props.apiVersion >> 22) & 0x7fu,
           (props.apiVersion >> 12) & 0x3ffu,
           props.apiVersion & 0xfffu);
    printf("PIXEL_CHECK=4096/4096 BAD_PIXELS=%u FIRST_RGBA=(%u,%u,%u,%u) FNV1A=0x%016llx\n",
           bad_pixels, first_r, first_g, first_b, first_a, (unsigned long long)fnv);
    if (bad_pixels != 0) {
        fprintf(stderr, "PIXEL_MISMATCH: %u bad pixels\n", bad_pixels);
        rc = 1;
    }

cleanup:
    if (mapped && fnUnmapMem && device && buf_mem) fnUnmapMem(device, buf_mem);
    if (buffer && fnDestroyBuffer && device) fnDestroyBuffer(device, buffer, NULL);
    if (buf_mem && fnFreeMem && device) fnFreeMem(device, buf_mem, NULL);
    if (image && fnDestroyImage && device) fnDestroyImage(device, image, NULL);
    if (img_mem && fnFreeMem && device) fnFreeMem(device, img_mem, NULL);
    if (pool && fnDestroyCmdPool && device) fnDestroyCmdPool(device, pool, NULL);
    if (device && fnDestroyDevice) fnDestroyDevice(device, NULL);
    if (instance && fnDestroyInstance) fnDestroyInstance(instance, NULL);
    if (lib) dlclose(lib);
    return rc;
}
