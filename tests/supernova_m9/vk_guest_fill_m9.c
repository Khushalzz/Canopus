/* Portable freestanding Vulkan 1.1 fill-buffer + readback test.
 * Compiles identically as:
 *   - AArch64 guest dynamic ELF (e_machine=183) -> AOT translated to x86-64 host
 *   - Native x86-64 ELF (e_machine=62) -> oracle linked to real libvulkan.so.1
 */
#include <stdint.h>
#include <stddef.h>

/* ---- Freestanding raw Linux syscalls ---- */
static long sys_write(int fd, const void *buf, size_t len) {
    long ret;
#if defined(__aarch64__)
    register long x0 __asm__("x0") = fd;
    register long x1 __asm__("x1") = (long)buf;
    register long x2 __asm__("x2") = (long)len;
    register long x8 __asm__("x8") = 64; /* __NR_write */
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

static void __attribute__((noreturn)) sys_exit_group(int code) {
#if defined(__aarch64__)
    register long x0 __asm__("x0") = code;
    register long x8 __asm__("x8") = 94; /* __NR_exit_group */
    __asm__ volatile("svc #0" :: "r"(x0), "r"(x8));
#elif defined(__x86_64__)
    __asm__ volatile("syscall" :: "a"(231L), "D"((long)code));
#endif
    __builtin_unreachable();
}

static void put_str(const char *s) {
    size_t n = 0;
    while (s[n]) n++;
    if (n) (void)sys_write(1, s, n);
}

static void put_hex32(uint32_t v) {
    static const char hex[] = "0123456789abcdef";
    char buf[8];
    for (int i = 7; i >= 0; i--) {
        buf[i] = hex[v & 0xf];
        v >>= 4;
    }
    (void)sys_write(1, buf, 8);
}

static void put_dec(int64_t v) {
    char buf[32];
    int pos = 0;
    if (v < 0) {
        (void)sys_write(1, "-", 1);
        v = -v;
    }
    if (v == 0) {
        (void)sys_write(1, "0", 1);
        return;
    }
    while (v > 0 && pos < 31) {
        buf[pos++] = (char)('0' + (v % 10));
        v /= 10;
    }
    for (int i = 0; i < pos / 2; i++) {
        char t = buf[i];
        buf[i] = buf[pos - 1 - i];
        buf[pos - 1 - i] = t;
    }
    (void)sys_write(1, buf, (size_t)pos);
}

static void mem_zero(void *p, size_t n) {
    uint8_t *b = (uint8_t *)p;
    for (size_t i = 0; i < n; i++) b[i] = 0;
}

/* ---- Vulkan 1.1 ABI types ---- */
typedef int32_t VkResult;
typedef uint32_t VkFlags;
typedef uint64_t VkDeviceSize;
typedef uint64_t VkHandle;

enum {
    VK_SUCCESS = 0,
    VK_STRUCTURE_TYPE_APPLICATION_INFO = 0,
    VK_STRUCTURE_TYPE_INSTANCE_CREATE_INFO = 1,
    VK_STRUCTURE_TYPE_DEVICE_QUEUE_CREATE_INFO = 2,
    VK_STRUCTURE_TYPE_DEVICE_CREATE_INFO = 3,
    VK_STRUCTURE_TYPE_SUBMIT_INFO = 4,
    VK_STRUCTURE_TYPE_MEMORY_ALLOCATE_INFO = 5,
    VK_STRUCTURE_TYPE_MAPPED_MEMORY_RANGE = 6,
    VK_STRUCTURE_TYPE_FENCE_CREATE_INFO = 8,
    VK_STRUCTURE_TYPE_BUFFER_CREATE_INFO = 12,
    VK_STRUCTURE_TYPE_COMMAND_POOL_CREATE_INFO = 39,
    VK_STRUCTURE_TYPE_COMMAND_BUFFER_ALLOCATE_INFO = 40,
    VK_STRUCTURE_TYPE_COMMAND_BUFFER_BEGIN_INFO = 42,
    VK_STRUCTURE_TYPE_BUFFER_MEMORY_BARRIER = 44,
    VK_BUFFER_USAGE_TRANSFER_DST_BIT = 0x00000002,
    VK_SHARING_MODE_EXCLUSIVE = 0,
    VK_MEMORY_PROPERTY_HOST_VISIBLE_BIT = 0x00000002,
    VK_COMMAND_BUFFER_LEVEL_PRIMARY = 0,
    VK_COMMAND_BUFFER_USAGE_ONE_TIME_SUBMIT_BIT = 0x00000001,
    VK_PIPELINE_STAGE_TRANSFER_BIT = 0x00001000,
    VK_PIPELINE_STAGE_HOST_BIT = 0x00004000,
    VK_ACCESS_TRANSFER_WRITE_BIT = 0x00001000,
    VK_ACCESS_HOST_READ_BIT = 0x00002000,
    VK_QUEUE_FAMILY_IGNORED = (~0U)
};

typedef struct {
    uint32_t sType;
    const void *pNext;
    const char *pApplicationName;
    uint32_t applicationVersion;
    const char *pEngineName;
    uint32_t engineVersion;
    uint32_t apiVersion;
} VkApplicationInfo;

typedef struct {
    uint32_t sType;
    const void *pNext;
    VkFlags flags;
    const VkApplicationInfo *pApplicationInfo;
    uint32_t enabledLayerCount;
    const char *const *ppEnabledLayerNames;
    uint32_t enabledExtensionCount;
    const char *const *ppEnabledExtensionNames;
} VkInstanceCreateInfo;

typedef struct {
    uint32_t sType;
    const void *pNext;
    VkFlags flags;
    uint32_t queueFamilyIndex;
    uint32_t queueCount;
    const float *pQueuePriorities;
} VkDeviceQueueCreateInfo;

typedef struct {
    uint32_t sType;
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
    uint32_t apiVersion;
    uint32_t driverVersion;
    uint32_t vendorID;
    uint32_t deviceID;
    uint32_t deviceType;
    char deviceName[256];
    uint8_t pipelineCacheUUID[16];
    uint8_t limits_and_sparse[600];
} VkPhysicalDeviceProperties;

typedef struct {
    VkFlags queueFlags;
    uint32_t queueCount;
    uint32_t timestampValidBits;
    uint32_t minImageTransferGranularity[3];
} VkQueueFamilyProperties;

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
    uint32_t sType;
    const void *pNext;
    VkFlags flags;
    VkDeviceSize size;
    VkFlags usage;
    uint32_t sharingMode;
    uint32_t queueFamilyIndexCount;
    const uint32_t *pQueueFamilyIndices;
} VkBufferCreateInfo;

typedef struct {
    VkDeviceSize size;
    VkDeviceSize alignment;
    uint32_t memoryTypeBits;
} VkMemoryRequirements;

typedef struct {
    uint32_t sType;
    const void *pNext;
    VkDeviceSize allocationSize;
    uint32_t memoryTypeIndex;
} VkMemoryAllocateInfo;

typedef struct {
    uint32_t sType;
    const void *pNext;
    VkHandle memory;
    VkDeviceSize offset;
    VkDeviceSize size;
} VkMappedMemoryRange;

typedef struct {
    uint32_t sType;
    const void *pNext;
    VkFlags flags;
    uint32_t queueFamilyIndex;
} VkCommandPoolCreateInfo;

typedef struct {
    uint32_t sType;
    const void *pNext;
    VkHandle commandPool;
    uint32_t level;
    uint32_t commandBufferCount;
} VkCommandBufferAllocateInfo;

typedef struct {
    uint32_t sType;
    const void *pNext;
    VkFlags flags;
    const void *pInheritanceInfo;
} VkCommandBufferBeginInfo;

typedef struct {
    uint32_t sType;
    const void *pNext;
    VkFlags srcAccessMask;
    VkFlags dstAccessMask;
    uint32_t srcQueueFamilyIndex;
    uint32_t dstQueueFamilyIndex;
    VkHandle buffer;
    VkDeviceSize offset;
    VkDeviceSize size;
} VkBufferMemoryBarrier;

typedef struct {
    uint32_t sType;
    const void *pNext;
    VkFlags flags;
} VkFenceCreateInfo;

typedef struct {
    uint32_t sType;
    const void *pNext;
    uint32_t waitSemaphoreCount;
    const VkHandle *pWaitSemaphores;
    const VkFlags *pWaitDstStageMask;
    uint32_t commandBufferCount;
    const VkHandle *pCommandBuffers;
    uint32_t signalSemaphoreCount;
    const VkHandle *pSignalSemaphores;
} VkSubmitInfo;

extern VkResult vkCreateInstance(const VkInstanceCreateInfo *, const void *, VkHandle *);
extern void vkDestroyInstance(VkHandle, const void *);
extern VkResult vkEnumeratePhysicalDevices(VkHandle, uint32_t *, VkHandle *);
extern void vkGetPhysicalDeviceProperties(VkHandle, VkPhysicalDeviceProperties *);
extern void vkGetPhysicalDeviceMemoryProperties(VkHandle, VkPhysicalDeviceMemoryProperties *);
extern void vkGetPhysicalDeviceQueueFamilyProperties(VkHandle, uint32_t *, VkQueueFamilyProperties *);
extern VkResult vkCreateDevice(VkHandle, const VkDeviceCreateInfo *, const void *, VkHandle *);
extern void vkDestroyDevice(VkHandle, const void *);
extern void vkGetDeviceQueue(VkHandle, uint32_t, uint32_t, VkHandle *);
extern VkResult vkCreateBuffer(VkHandle, const VkBufferCreateInfo *, const void *, VkHandle *);
extern void vkDestroyBuffer(VkHandle, VkHandle, const void *);
extern void vkGetBufferMemoryRequirements(VkHandle, VkHandle, VkMemoryRequirements *);
extern VkResult vkAllocateMemory(VkHandle, const VkMemoryAllocateInfo *, const void *, VkHandle *);
extern void vkFreeMemory(VkHandle, VkHandle, const void *);
extern VkResult vkBindBufferMemory(VkHandle, VkHandle, VkHandle, VkDeviceSize);
extern VkResult vkMapMemory(VkHandle, VkHandle, VkDeviceSize, VkDeviceSize, VkFlags, void **);
extern void vkUnmapMemory(VkHandle, VkHandle);
extern VkResult vkInvalidateMappedMemoryRanges(VkHandle, uint32_t, const VkMappedMemoryRange *);
extern VkResult vkCreateCommandPool(VkHandle, const VkCommandPoolCreateInfo *, const void *, VkHandle *);
extern void vkDestroyCommandPool(VkHandle, VkHandle, const void *);
extern VkResult vkAllocateCommandBuffers(VkHandle, const VkCommandBufferAllocateInfo *, VkHandle *);
extern void vkFreeCommandBuffers(VkHandle, VkHandle, uint32_t, const VkHandle *);
extern VkResult vkBeginCommandBuffer(VkHandle, const VkCommandBufferBeginInfo *);
extern VkResult vkEndCommandBuffer(VkHandle);
extern void vkCmdFillBuffer(VkHandle, VkHandle, VkDeviceSize, VkDeviceSize, uint32_t);
extern void vkCmdPipelineBarrier(VkHandle, VkFlags, VkFlags, VkFlags, uint32_t, const void *, uint32_t, const VkBufferMemoryBarrier *, uint32_t, const void *);
extern VkResult vkCreateFence(VkHandle, const VkFenceCreateInfo *, const void *, VkHandle *);
extern void vkDestroyFence(VkHandle, VkHandle, const void *);
extern VkResult vkQueueSubmit(VkHandle, uint32_t, const VkSubmitInfo *, VkHandle);
extern VkResult vkWaitForFences(VkHandle, uint32_t, const VkHandle *, uint32_t, uint64_t);

static void log_rc(const char *step, VkResult rc) {
    put_str("STEP ");
    put_str(step);
    put_str(" rc=");
    put_dec(rc);
    put_str("\n");
}

static int run_test(void) {
    VkApplicationInfo app;
    mem_zero(&app, sizeof(app));
    app.sType = VK_STRUCTURE_TYPE_APPLICATION_INFO;
    app.pApplicationName = "canopus_m9_vk_fill";
    app.applicationVersion = 1;
    app.pEngineName = "canopus";
    app.engineVersion = 1;
    app.apiVersion = (1U << 22) | (1U << 12); /* Vulkan 1.1 */

    VkInstanceCreateInfo ici;
    mem_zero(&ici, sizeof(ici));
    ici.sType = VK_STRUCTURE_TYPE_INSTANCE_CREATE_INFO;
    ici.pApplicationInfo = &app;

    VkHandle instance = 0;
    VkResult rc = vkCreateInstance(&ici, NULL, &instance);
    log_rc("vkCreateInstance", rc);
    if (rc != VK_SUCCESS) sys_exit_group(10);

    uint32_t pd_count = 0;
    rc = vkEnumeratePhysicalDevices(instance, &pd_count, NULL);
    log_rc("vkEnumeratePhysicalDevices_count", rc);
    if (rc != VK_SUCCESS || pd_count == 0) sys_exit_group(11);
    if (pd_count > 8) pd_count = 8;

    VkHandle pds[8];
    mem_zero(pds, sizeof(pds));
    rc = vkEnumeratePhysicalDevices(instance, &pd_count, pds);
    log_rc("vkEnumeratePhysicalDevices_list", rc);
    if (rc != VK_SUCCESS || pd_count == 0) sys_exit_group(12);

    VkHandle phys = pds[0];
    VkPhysicalDeviceProperties props;
    mem_zero(&props, sizeof(props));
    vkGetPhysicalDeviceProperties(phys, &props);
    put_str("DEVICE ");
    put_str(props.deviceName);
    put_str(" type=");
    put_dec(props.deviceType);
    put_str("\n");

    uint32_t qf_count = 0;
    vkGetPhysicalDeviceQueueFamilyProperties(phys, &qf_count, NULL);
    if (qf_count == 0) sys_exit_group(13);
    if (qf_count > 16) qf_count = 16;
    VkQueueFamilyProperties qfs[16];
    mem_zero(qfs, sizeof(qfs));
    vkGetPhysicalDeviceQueueFamilyProperties(phys, &qf_count, qfs);
    uint32_t qf_idx = 0;
    for (uint32_t i = 0; i < qf_count; i++) {
        if (qfs[i].queueCount > 0 && (qfs[i].queueFlags & 0x7U)) {
            qf_idx = i;
            break;
        }
    }

    float prio = 1.0f;
    VkDeviceQueueCreateInfo dqci;
    mem_zero(&dqci, sizeof(dqci));
    dqci.sType = VK_STRUCTURE_TYPE_DEVICE_QUEUE_CREATE_INFO;
    dqci.queueFamilyIndex = qf_idx;
    dqci.queueCount = 1;
    dqci.pQueuePriorities = &prio;

    VkDeviceCreateInfo dci;
    mem_zero(&dci, sizeof(dci));
    dci.sType = VK_STRUCTURE_TYPE_DEVICE_CREATE_INFO;
    dci.queueCreateInfoCount = 1;
    dci.pQueueCreateInfos = &dqci;

    VkHandle device = 0;
    rc = vkCreateDevice(phys, &dci, NULL, &device);
    log_rc("vkCreateDevice", rc);
    if (rc != VK_SUCCESS) sys_exit_group(14);

    VkHandle queue = 0;
    vkGetDeviceQueue(device, qf_idx, 0, &queue);
    log_rc("vkGetDeviceQueue", queue ? 0 : -1);

    VkBufferCreateInfo bci;
    mem_zero(&bci, sizeof(bci));
    bci.sType = VK_STRUCTURE_TYPE_BUFFER_CREATE_INFO;
    bci.size = 4096;
    bci.usage = VK_BUFFER_USAGE_TRANSFER_DST_BIT;
    bci.sharingMode = VK_SHARING_MODE_EXCLUSIVE;

    VkHandle buffer = 0;
    rc = vkCreateBuffer(device, &bci, NULL, &buffer);
    log_rc("vkCreateBuffer", rc);
    if (rc != VK_SUCCESS) sys_exit_group(15);

    VkMemoryRequirements req;
    mem_zero(&req, sizeof(req));
    vkGetBufferMemoryRequirements(device, buffer, &req);

    VkPhysicalDeviceMemoryProperties mprops;
    mem_zero(&mprops, sizeof(mprops));
    vkGetPhysicalDeviceMemoryProperties(phys, &mprops);

    uint32_t mem_type = 0xffffffffU;
    for (uint32_t i = 0; i < mprops.memoryTypeCount && i < 32; i++) {
        if ((req.memoryTypeBits & (1U << i)) &&
            (mprops.memoryTypes[i].propertyFlags & VK_MEMORY_PROPERTY_HOST_VISIBLE_BIT)) {
            mem_type = i;
            break;
        }
    }
    if (mem_type == 0xffffffffU) sys_exit_group(16);

    VkMemoryAllocateInfo mai;
    mem_zero(&mai, sizeof(mai));
    mai.sType = VK_STRUCTURE_TYPE_MEMORY_ALLOCATE_INFO;
    mai.allocationSize = req.size < 4096 ? 4096 : req.size;
    mai.memoryTypeIndex = mem_type;

    VkHandle memory = 0;
    rc = vkAllocateMemory(device, &mai, NULL, &memory);
    log_rc("vkAllocateMemory", rc);
    if (rc != VK_SUCCESS) sys_exit_group(17);

    rc = vkBindBufferMemory(device, buffer, memory, 0);
    log_rc("vkBindBufferMemory", rc);
    if (rc != VK_SUCCESS) sys_exit_group(18);

    VkCommandPoolCreateInfo cpci;
    mem_zero(&cpci, sizeof(cpci));
    cpci.sType = VK_STRUCTURE_TYPE_COMMAND_POOL_CREATE_INFO;
    cpci.queueFamilyIndex = qf_idx;

    VkHandle pool = 0;
    rc = vkCreateCommandPool(device, &cpci, NULL, &pool);
    log_rc("vkCreateCommandPool", rc);
    if (rc != VK_SUCCESS) sys_exit_group(19);

    VkCommandBufferAllocateInfo cbai;
    mem_zero(&cbai, sizeof(cbai));
    cbai.sType = VK_STRUCTURE_TYPE_COMMAND_BUFFER_ALLOCATE_INFO;
    cbai.commandPool = pool;
    cbai.level = VK_COMMAND_BUFFER_LEVEL_PRIMARY;
    cbai.commandBufferCount = 1;

    VkHandle cmd = 0;
    rc = vkAllocateCommandBuffers(device, &cbai, &cmd);
    log_rc("vkAllocateCommandBuffers", rc);
    if (rc != VK_SUCCESS) sys_exit_group(20);

    VkCommandBufferBeginInfo cbbi;
    mem_zero(&cbbi, sizeof(cbbi));
    cbbi.sType = VK_STRUCTURE_TYPE_COMMAND_BUFFER_BEGIN_INFO;
    cbbi.flags = VK_COMMAND_BUFFER_USAGE_ONE_TIME_SUBMIT_BIT;

    rc = vkBeginCommandBuffer(cmd, &cbbi);
    log_rc("vkBeginCommandBuffer", rc);
    if (rc != VK_SUCCESS) sys_exit_group(21);

    const uint32_t FILL_PATTERN = 0xCAFEBABEU;
    vkCmdFillBuffer(cmd, buffer, 0, 4096, FILL_PATTERN);

    VkBufferMemoryBarrier bmb;
    mem_zero(&bmb, sizeof(bmb));
    bmb.sType = VK_STRUCTURE_TYPE_BUFFER_MEMORY_BARRIER;
    bmb.srcAccessMask = VK_ACCESS_TRANSFER_WRITE_BIT;
    bmb.dstAccessMask = VK_ACCESS_HOST_READ_BIT;
    bmb.srcQueueFamilyIndex = VK_QUEUE_FAMILY_IGNORED;
    bmb.dstQueueFamilyIndex = VK_QUEUE_FAMILY_IGNORED;
    bmb.buffer = buffer;
    bmb.offset = 0;
    bmb.size = 4096;

    vkCmdPipelineBarrier(cmd, VK_PIPELINE_STAGE_TRANSFER_BIT, VK_PIPELINE_STAGE_HOST_BIT,
                         0, 0, NULL, 1, &bmb, 0, NULL);

    rc = vkEndCommandBuffer(cmd);
    log_rc("vkEndCommandBuffer", rc);
    if (rc != VK_SUCCESS) sys_exit_group(22);

    VkFenceCreateInfo fci;
    mem_zero(&fci, sizeof(fci));
    fci.sType = VK_STRUCTURE_TYPE_FENCE_CREATE_INFO;
    VkHandle fence = 0;
    rc = vkCreateFence(device, &fci, NULL, &fence);
    log_rc("vkCreateFence", rc);
    if (rc != VK_SUCCESS) sys_exit_group(23);

    VkSubmitInfo si;
    mem_zero(&si, sizeof(si));
    si.sType = VK_STRUCTURE_TYPE_SUBMIT_INFO;
    si.commandBufferCount = 1;
    si.pCommandBuffers = &cmd;

    rc = vkQueueSubmit(queue, 1, &si, fence);
    log_rc("vkQueueSubmit", rc);
    if (rc != VK_SUCCESS) sys_exit_group(24);

    rc = vkWaitForFences(device, 1, &fence, 1, 5000000000ULL);
    log_rc("vkWaitForFences", rc);
    if (rc != VK_SUCCESS) sys_exit_group(25);

    void *mapped = NULL;
    rc = vkMapMemory(device, memory, 0, 4096, 0, &mapped);
    log_rc("vkMapMemory", rc);
    if (rc != VK_SUCCESS || !mapped) sys_exit_group(26);

    VkMappedMemoryRange mmr;
    mem_zero(&mmr, sizeof(mmr));
    mmr.sType = VK_STRUCTURE_TYPE_MAPPED_MEMORY_RANGE;
    mmr.memory = memory;
    mmr.offset = 0;
    mmr.size = 4096;
    rc = vkInvalidateMappedMemoryRanges(device, 1, &mmr);
    log_rc("vkInvalidateMappedMemoryRanges", rc);
    if (rc != VK_SUCCESS) sys_exit_group(27);

    const uint8_t *bytes = (const uint8_t *)mapped;
    const uint32_t *words = (const uint32_t *)mapped;
    uint32_t mismatches = 0;
    uint32_t fnv = 2166136261U;
    for (uint32_t i = 0; i < 4096; i++) {
        fnv ^= bytes[i];
        fnv *= 16777619U;
    }
    for (uint32_t i = 0; i < 1024; i++) {
        if (words[i] != FILL_PATTERN) mismatches++;
    }

    put_str("READBACK bytes=4096 mismatches=");
    put_dec(mismatches);
    put_str(" first=0x");
    put_hex32(words[0]);
    put_str(" last=0x");
    put_hex32(words[1023]);
    put_str(" fnv1a=0x");
    put_hex32(fnv);
    put_str("\n");

    /* Emit full 4096-byte hex payload for byte-for-byte comparison */
    put_str("HEX4096 ");
    for (uint32_t i = 0; i < 1024; i++) {
        put_hex32(words[i]);
    }
    put_str("\n");

    vkUnmapMemory(device, memory);
    vkDestroyFence(device, fence, NULL);
    vkFreeCommandBuffers(device, pool, 1, &cmd);
    vkDestroyCommandPool(device, pool, NULL);
    vkDestroyBuffer(device, buffer, NULL);
    vkFreeMemory(device, memory, NULL);
    vkDestroyDevice(device, NULL);
    vkDestroyInstance(instance, NULL);
    put_str("TEARDOWN ok\n");

    return mismatches == 0 ? 0 : 99;
}
#if defined(FREESTANDING_START)
void _start(void) { sys_exit_group(run_test()); }
#else
int main(void) { return run_test(); }
#endif
