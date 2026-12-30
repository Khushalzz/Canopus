/* SPECTRA M9: Allowlisted Typed Guest-to-Host Vulkan 1.1 Bridge (Mesa Lavapipe / libvulkan.so.1).
 *
 * Security & ABI guarantees:
 * 1. Explicit allowlist of typed Vulkan entrypoints loaded via dlopen("libvulkan.so.1", RTLD_NOW|RTLD_LOCAL).
 *    Unknown symbols return 0 (fail-closed exit 124).
 * 2. Opaque generation/type/parent-checked 64-bit handle tokens (zero raw host pointers exposed to guest).
 *    Stale (post-destroy), wrong-type, or cross-device/cross-instance handles fail closed.
 * 3. Checked ABI struct/array copy-in/copy-out via chimera_rt_host_ptr; invalid guest pointers,
 *    overflowing counts, wrong sType, or non-NULL pNext chains fail closed.
 * 4. Failed host-call / copy-out cleanup destroys newly created host objects so zero host handles leak.
 * 5. Supports both AAPCS64 (AArch64 guest ELF -> x86-64 host) and SysV AMD64 guests.
 */
#define _GNU_SOURCE
#include <dlfcn.h>
#include <inttypes.h>
#include <pthread.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "../../rust/crates/chimera-codegen/include/chimera_vm.h"

/* Standard Vulkan 1.0/1.1 constants & ABI-exact C types (no system vulkan.h required). */
typedef int32_t  VkResult;
typedef uint32_t VkFlags;
typedef uint32_t VkBool32;
typedef uint64_t VkDeviceSize;
typedef uint32_t VkStructureType;

#define VK_SUCCESS                        0
#define VK_NOT_READY                      1
#define VK_TIMEOUT                        2
#define VK_INCOMPLETE                     5
#define VK_ERROR_OUT_OF_HOST_MEMORY      (-1)
#define VK_ERROR_OUT_OF_DEVICE_MEMORY    (-2)
#define VK_ERROR_INITIALIZATION_FAILED   (-3)
#define VK_ERROR_DEVICE_LOST             (-4)
#define VK_ERROR_MEMORY_MAP_FAILED       (-5)
#define VK_ERROR_EXTENSION_NOT_PRESENT   (-7)
#define VK_ERROR_UNKNOWN                 (-13)
#define VK_WHOLE_SIZE                    (~0ULL)

/* Structure types (Vulkan 1.0/1.1 spec) */
#define VK_STRUCTURE_TYPE_APPLICATION_INFO               0U
#define VK_STRUCTURE_TYPE_INSTANCE_CREATE_INFO           1U
#define VK_STRUCTURE_TYPE_DEVICE_QUEUE_CREATE_INFO       2U
#define VK_STRUCTURE_TYPE_DEVICE_CREATE_INFO             3U
#define VK_STRUCTURE_TYPE_SUBMIT_INFO                    4U
#define VK_STRUCTURE_TYPE_MEMORY_ALLOCATE_INFO           5U
#define VK_STRUCTURE_TYPE_MAPPED_MEMORY_RANGE            6U
#define VK_STRUCTURE_TYPE_FENCE_CREATE_INFO              8U
#define VK_STRUCTURE_TYPE_BUFFER_CREATE_INFO            12U
#define VK_STRUCTURE_TYPE_COMMAND_POOL_CREATE_INFO      39U
#define VK_STRUCTURE_TYPE_COMMAND_BUFFER_ALLOCATE_INFO  40U
#define VK_STRUCTURE_TYPE_COMMAND_BUFFER_BEGIN_INFO     42U
#define VK_STRUCTURE_TYPE_SHADER_MODULE_CREATE_INFO          16U
#define VK_STRUCTURE_TYPE_PIPELINE_SHADER_STAGE_CREATE_INFO  18U
#define VK_STRUCTURE_TYPE_COMPUTE_PIPELINE_CREATE_INFO       29U
#define VK_STRUCTURE_TYPE_PIPELINE_LAYOUT_CREATE_INFO        30U
#define VK_STRUCTURE_TYPE_DESCRIPTOR_SET_LAYOUT_CREATE_INFO  32U
#define VK_STRUCTURE_TYPE_DESCRIPTOR_POOL_CREATE_INFO        33U
#define VK_STRUCTURE_TYPE_DESCRIPTOR_SET_ALLOCATE_INFO       34U
#define VK_STRUCTURE_TYPE_WRITE_DESCRIPTOR_SET               35U
#define VK_STRUCTURE_TYPE_BUFFER_MEMORY_BARRIER              44U

#define VK_PIPELINE_BIND_POINT_COMPUTE                       1U
#define VK_DESCRIPTOR_TYPE_UNIFORM_BUFFER                    6U
#define VK_DESCRIPTOR_TYPE_STORAGE_BUFFER                    7U

typedef void *HostVkInstance;
typedef void *HostVkPhysicalDevice;
typedef void *HostVkDevice;
typedef void *HostVkQueue;
typedef void *HostVkCommandBuffer;
typedef uint64_t HostVkBuffer;
typedef uint64_t HostVkDeviceMemory;
typedef uint64_t HostVkCommandPool;
typedef uint64_t HostVkFence;
typedef uint64_t HostVkShaderModule;
typedef uint64_t HostVkDescriptorSetLayout;
typedef uint64_t HostVkPipelineLayout;
typedef uint64_t HostVkPipeline;
typedef uint64_t HostVkPipelineCache;
typedef uint64_t HostVkDescriptorPool;
typedef uint64_t HostVkDescriptorSet;

/* Host Vulkan ABI structs (LP64, identical layout on AArch64 and x86-64 Linux) */
typedef struct {
    VkStructureType sType;
    const void     *pNext;
    const char     *pApplicationName;
    uint32_t        applicationVersion;
    const char     *pEngineName;
    uint32_t        engineVersion;
    uint32_t        apiVersion;
} HostVkApplicationInfo;

typedef struct {
    VkStructureType            sType;
    const void                *pNext;
    VkFlags                    flags;
    const HostVkApplicationInfo *pApplicationInfo;
    uint32_t                   enabledLayerCount;
    const char *const         *ppEnabledLayerNames;
    uint32_t                   enabledExtensionCount;
    const char *const         *ppEnabledExtensionNames;
} HostVkInstanceCreateInfo;

typedef struct {
    VkStructureType sType;
    const void     *pNext;
    VkFlags         flags;
    uint32_t        queueFamilyIndex;
    uint32_t        queueCount;
    const float    *pQueuePriorities;
} HostVkDeviceQueueCreateInfo;

typedef struct {
    VkStructureType                   sType;
    const void                       *pNext;
    VkFlags                           flags;
    uint32_t                          queueCreateInfoCount;
    const HostVkDeviceQueueCreateInfo *pQueueCreateInfos;
    uint32_t                          enabledLayerCount;
    const char *const                *ppEnabledLayerNames;
    uint32_t                          enabledExtensionCount;
    const char *const                *ppEnabledExtensionNames;
    const void                       *pEnabledFeatures;
} HostVkDeviceCreateInfo;

typedef struct {
    VkStructureType sType;
    const void     *pNext;
    VkFlags         flags;
    VkDeviceSize    size;
    VkFlags         usage;
    uint32_t        sharingMode;
    uint32_t        queueFamilyIndexCount;
    const uint32_t *pQueueFamilyIndices;
} HostVkBufferCreateInfo;

typedef struct {
    VkDeviceSize size;
    VkDeviceSize alignment;
    uint32_t     memoryTypeBits;
} HostVkMemoryRequirements;

typedef struct {
    VkStructureType sType;
    const void     *pNext;
    VkDeviceSize    allocationSize;
    uint32_t        memoryTypeIndex;
} HostVkMemoryAllocateInfo;

typedef struct {
    VkStructureType    sType;
    const void        *pNext;
    HostVkDeviceMemory memory;
    VkDeviceSize       offset;
    VkDeviceSize       size;
} HostVkMappedMemoryRange;

typedef struct {
    VkStructureType sType;
    const void     *pNext;
    VkFlags         flags;
    uint32_t        queueFamilyIndex;
} HostVkCommandPoolCreateInfo;

typedef struct {
    VkStructureType   sType;
    const void       *pNext;
    HostVkCommandPool commandPool;
    uint32_t          level;
    uint32_t          commandBufferCount;
} HostVkCommandBufferAllocateInfo;

typedef struct {
    VkStructureType sType;
    const void     *pNext;
    VkFlags         flags;
    const void     *pInheritanceInfo;
} HostVkCommandBufferBeginInfo;

typedef struct {
    VkStructureType sType;
    const void     *pNext;
    VkFlags         srcAccessMask;
    VkFlags         dstAccessMask;
    uint32_t        srcQueueFamilyIndex;
    uint32_t        dstQueueFamilyIndex;
    HostVkBuffer    buffer;
    VkDeviceSize    offset;
    VkDeviceSize    size;
} HostVkBufferMemoryBarrier;

typedef struct {
    VkStructureType sType;
    const void     *pNext;
    VkFlags         flags;
} HostVkFenceCreateInfo;

typedef struct {
    VkStructureType           sType;
    const void               *pNext;
    uint32_t                  waitSemaphoreCount;
    const uint64_t           *pWaitSemaphores;
    const VkFlags            *pWaitDstStageMask;
    uint32_t                  commandBufferCount;
    const HostVkCommandBuffer *pCommandBuffers;
    uint32_t                  signalSemaphoreCount;
    const uint64_t           *pSignalSemaphores;
} HostVkSubmitInfo;

/* Guest-side struct representations using explicit uint64_t guest VAs */
typedef struct {
    uint32_t sType;
    uint32_t _pad0;
    uint64_t pNext;
    uint64_t pApplicationName;
    uint32_t applicationVersion;
    uint32_t _pad1;
    uint64_t pEngineName;
    uint32_t engineVersion;
    uint32_t apiVersion;
} GuestVkApplicationInfo;

typedef struct {
    uint32_t sType;
    uint32_t _pad0;
    uint64_t pNext;
    uint32_t flags;
    uint32_t _pad1;
    uint64_t pApplicationInfo;
    uint32_t enabledLayerCount;
    uint32_t _pad2;
    uint64_t ppEnabledLayerNames;
    uint32_t enabledExtensionCount;
    uint32_t _pad3;
    uint64_t ppEnabledExtensionNames;
} GuestVkInstanceCreateInfo;

typedef struct {
    uint32_t sType;
    uint32_t _pad0;
    uint64_t pNext;
    uint32_t flags;
    uint32_t queueFamilyIndex;
    uint32_t queueCount;
    uint32_t _pad1;
    uint64_t pQueuePriorities;
} GuestVkDeviceQueueCreateInfo;

typedef struct {
    uint32_t sType;
    uint32_t _pad0;
    uint64_t pNext;
    uint32_t flags;
    uint32_t queueCreateInfoCount;
    uint64_t pQueueCreateInfos;
    uint32_t enabledLayerCount;
    uint32_t _pad1;
    uint64_t ppEnabledLayerNames;
    uint32_t enabledExtensionCount;
    uint32_t _pad2;
    uint64_t ppEnabledExtensionNames;
    uint64_t pEnabledFeatures;
} GuestVkDeviceCreateInfo;

typedef struct {
    uint32_t sType;
    uint32_t _pad0;
    uint64_t pNext;
    uint32_t flags;
    uint32_t _pad1;
    uint64_t size;
    uint32_t usage;
    uint32_t sharingMode;
    uint32_t queueFamilyIndexCount;
    uint32_t _pad2;
    uint64_t pQueueFamilyIndices;
} GuestVkBufferCreateInfo;

typedef struct {
    uint32_t sType;
    uint32_t _pad0;
    uint64_t pNext;
    uint64_t allocationSize;
    uint32_t memoryTypeIndex;
    uint32_t _pad1;
} GuestVkMemoryAllocateInfo;

typedef struct {
    uint32_t sType;
    uint32_t _pad0;
    uint64_t pNext;
    uint64_t memory;
    uint64_t offset;
    uint64_t size;
} GuestVkMappedMemoryRange;

typedef struct {
    uint32_t sType;
    uint32_t _pad0;
    uint64_t pNext;
    uint32_t flags;
    uint32_t queueFamilyIndex;
} GuestVkCommandPoolCreateInfo;

typedef struct {
    uint32_t sType;
    uint32_t _pad0;
    uint64_t pNext;
    uint64_t commandPool;
    uint32_t level;
    uint32_t commandBufferCount;
} GuestVkCommandBufferAllocateInfo;

typedef struct {
    uint32_t sType;
    uint32_t _pad0;
    uint64_t pNext;
    uint32_t flags;
    uint32_t _pad1;
    uint64_t pInheritanceInfo;
} GuestVkCommandBufferBeginInfo;

typedef struct {
    uint32_t sType;
    uint32_t _pad0;
    uint64_t pNext;
    uint32_t srcAccessMask;
    uint32_t dstAccessMask;
    uint32_t srcQueueFamilyIndex;
    uint32_t dstQueueFamilyIndex;
    uint64_t buffer;
    uint64_t offset;
    uint64_t size;
} GuestVkBufferMemoryBarrier;

typedef struct {
    uint32_t sType;
    uint32_t _pad0;
    uint64_t pNext;
    uint32_t flags;
    uint32_t _pad1;
} GuestVkFenceCreateInfo;

typedef struct {
    uint32_t sType;
    uint32_t _pad0;
    uint64_t pNext;
    uint32_t waitSemaphoreCount;
    uint32_t _pad1;
    uint64_t pWaitSemaphores;
    uint64_t pWaitDstStageMask;
    uint32_t commandBufferCount;
    uint32_t _pad2;
    uint64_t pCommandBuffers;
    uint32_t signalSemaphoreCount;
    uint32_t _pad3;
    uint64_t pSignalSemaphores;
} GuestVkSubmitInfo;

/* Compute pipeline & descriptor ABI structs (LP64, identical on AArch64 and x86-64) */
typedef struct {
    VkStructureType sType;
    const void     *pNext;
    VkFlags         flags;
    size_t          codeSize;
    const uint32_t *pCode;
} HostVkShaderModuleCreateInfo;

typedef struct {
    VkStructureType sType;
    uint32_t        _pad0;
    uint64_t        pNext;
    VkFlags         flags;
    uint32_t        _pad1;
    uint64_t        codeSize;
    uint64_t        pCode;
} GuestVkShaderModuleCreateInfo;

typedef struct {
    uint32_t    binding;
    uint32_t    descriptorType;
    uint32_t    descriptorCount;
    VkFlags     stageFlags;
    const void *pImmutableSamplers;
} HostVkDescriptorSetLayoutBinding;

typedef struct {
    uint32_t binding;
    uint32_t descriptorType;
    uint32_t descriptorCount;
    VkFlags  stageFlags;
    uint64_t pImmutableSamplers;
} GuestVkDescriptorSetLayoutBinding;

typedef struct {
    VkStructureType                         sType;
    const void                             *pNext;
    VkFlags                                 flags;
    uint32_t                                bindingCount;
    const HostVkDescriptorSetLayoutBinding *pBindings;
} HostVkDescriptorSetLayoutCreateInfo;

typedef struct {
    VkStructureType sType;
    uint32_t        _pad0;
    uint64_t        pNext;
    VkFlags         flags;
    uint32_t        bindingCount;
    uint64_t        pBindings;
} GuestVkDescriptorSetLayoutCreateInfo;

typedef struct {
    VkFlags  stageFlags;
    uint32_t offset;
    uint32_t size;
} HostVkPushConstantRange;

typedef struct {
    VkStructureType                  sType;
    const void                      *pNext;
    VkFlags                          flags;
    uint32_t                         setLayoutCount;
    const HostVkDescriptorSetLayout *pSetLayouts;
    uint32_t                         pushConstantRangeCount;
    const HostVkPushConstantRange   *pPushConstantRanges;
} HostVkPipelineLayoutCreateInfo;

typedef struct {
    VkStructureType sType;
    uint32_t        _pad0;
    uint64_t        pNext;
    VkFlags         flags;
    uint32_t        setLayoutCount;
    uint64_t        pSetLayouts;
    uint32_t        pushConstantRangeCount;
    uint32_t        _pad1;
    uint64_t        pPushConstantRanges;
} GuestVkPipelineLayoutCreateInfo;

typedef struct {
    VkStructureType    sType;
    const void        *pNext;
    VkFlags            flags;
    VkFlags            stage;
    HostVkShaderModule module;
    const char        *pName;
    const void        *pSpecializationInfo;
} HostVkPipelineShaderStageCreateInfo;

typedef struct {
    VkStructureType sType;
    uint32_t        _pad0;
    uint64_t        pNext;
    VkFlags         flags;
    VkFlags         stage;
    uint64_t        module;
    uint64_t        pName;
    uint64_t        pSpecializationInfo;
} GuestVkPipelineShaderStageCreateInfo;

typedef struct {
    VkStructureType                     sType;
    const void                         *pNext;
    VkFlags                             flags;
    HostVkPipelineShaderStageCreateInfo stage;
    HostVkPipelineLayout                layout;
    HostVkPipeline                      basePipelineHandle;
    int32_t                             basePipelineIndex;
} HostVkComputePipelineCreateInfo;

typedef struct {
    VkStructureType                      sType;
    uint32_t                             _pad0;
    uint64_t                             pNext;
    VkFlags                              flags;
    uint32_t                             _pad1;
    GuestVkPipelineShaderStageCreateInfo stage;
    uint64_t                             layout;
    uint64_t                             basePipelineHandle;
    int32_t                              basePipelineIndex;
    uint32_t                             _pad2;
} GuestVkComputePipelineCreateInfo;

typedef struct {
    uint32_t type;
    uint32_t descriptorCount;
} HostVkDescriptorPoolSize;

typedef struct {
    VkStructureType                 sType;
    const void                     *pNext;
    VkFlags                         flags;
    uint32_t                        maxSets;
    uint32_t                        poolSizeCount;
    const HostVkDescriptorPoolSize *pPoolSizes;
} HostVkDescriptorPoolCreateInfo;

typedef struct {
    VkStructureType sType;
    uint32_t        _pad0;
    uint64_t        pNext;
    VkFlags         flags;
    uint32_t        maxSets;
    uint32_t        poolSizeCount;
    uint32_t        _pad1;
    uint64_t        pPoolSizes;
} GuestVkDescriptorPoolCreateInfo;

typedef struct {
    VkStructureType                  sType;
    const void                      *pNext;
    HostVkDescriptorPool             descriptorPool;
    uint32_t                         descriptorSetCount;
    const HostVkDescriptorSetLayout *pSetLayouts;
} HostVkDescriptorSetAllocateInfo;

typedef struct {
    VkStructureType sType;
    uint32_t        _pad0;
    uint64_t        pNext;
    uint64_t        descriptorPool;
    uint32_t        descriptorSetCount;
    uint32_t        _pad1;
    uint64_t        pSetLayouts;
} GuestVkDescriptorSetAllocateInfo;

typedef struct {
    HostVkBuffer buffer;
    VkDeviceSize offset;
    VkDeviceSize range;
} HostVkDescriptorBufferInfo;

typedef struct {
    uint64_t buffer;
    uint64_t offset;
    uint64_t range;
} GuestVkDescriptorBufferInfo;

typedef struct {
    VkStructureType                   sType;
    const void                       *pNext;
    HostVkDescriptorSet               dstSet;
    uint32_t                          dstBinding;
    uint32_t                          dstArrayElement;
    uint32_t                          descriptorCount;
    uint32_t                          descriptorType;
    const void                       *pImageInfo;
    const HostVkDescriptorBufferInfo *pBufferInfo;
    const void                       *pTexelBufferView;
} HostVkWriteDescriptorSet;

typedef struct {
    VkStructureType sType;
    uint32_t        _pad0;
    uint64_t        pNext;
    uint64_t        dstSet;
    uint32_t        dstBinding;
    uint32_t        dstArrayElement;
    uint32_t        descriptorCount;
    uint32_t        descriptorType;
    uint64_t        pImageInfo;
    uint64_t        pBufferInfo;
    uint64_t        pTexelBufferView;
} GuestVkWriteDescriptorSet;

/* Opaque handle table with generation + kind + parent verification */
enum VkHandleKind {
    VKH_NONE = 0,
    VKH_INSTANCE = 1,
    VKH_PHYSDEV = 2,
    VKH_DEVICE = 3,
    VKH_QUEUE = 4,
    VKH_BUFFER = 5,
    VKH_MEMORY = 6,
    VKH_CMDPOOL = 7,
    VKH_CMDBUF = 8,
    VKH_FENCE = 9,
    VKH_SHADER_MODULE = 10,
    VKH_DESC_SET_LAYOUT = 11,
    VKH_PIPELINE_LAYOUT = 12,
    VKH_PIPELINE = 13,
    VKH_DESC_POOL = 14,
    VKH_DESC_SET = 15
};

#define VK_MAX_HANDLES 512U
#define VK_TOKEN_MAGIC 0x564BULL /* "VK" */

typedef struct {
    uint8_t  active;
    uint8_t  kind;
    uint8_t  mapped;
    uint8_t  _pad;
    uint32_t gen;
    uint64_t parent_token;
    uint64_t aux_token;      /* e.g. commandPool for cmdbuf */
    uint64_t host_handle;    /* dispatchable ptr cast to u64 or non-dispatchable u64 */
    uint64_t alloc_size;     /* for VKH_MEMORY */
    void    *host_map_ptr;   /* for mapped VKH_MEMORY */
    uint64_t guest_map_va;   /* shadow guest VA for mapped VKH_MEMORY */
    uint64_t map_offset;
    uint64_t map_size;
} VkHandleEntry;

static pthread_mutex_t g_vk_lock = PTHREAD_MUTEX_INITIALIZER;
static VkHandleEntry   g_vk_handles[VK_MAX_HANDLES];
static uint32_t        g_vk_next_gen = 1U;
static void           *g_vk_dl = NULL;
static int             g_vk_loaded = 0;
static FILE           *g_vk_trace_fp = NULL;
static int             g_vk_trace_inited = 0;

/* Dynamically resolved host Vulkan function pointers */
typedef VkResult (*PFN_vkCreateInstance)(const HostVkInstanceCreateInfo*, const void*, HostVkInstance*);
typedef void     (*PFN_vkDestroyInstance)(HostVkInstance, const void*);
typedef VkResult (*PFN_vkEnumeratePhysicalDevices)(HostVkInstance, uint32_t*, HostVkPhysicalDevice*);
typedef void     (*PFN_vkGetPhysicalDeviceProperties)(HostVkPhysicalDevice, void*);
typedef void     (*PFN_vkGetPhysicalDeviceQueueFamilyProperties)(HostVkPhysicalDevice, uint32_t*, void*);
typedef void     (*PFN_vkGetPhysicalDeviceMemoryProperties)(HostVkPhysicalDevice, void*);
typedef VkResult (*PFN_vkCreateDevice)(HostVkPhysicalDevice, const HostVkDeviceCreateInfo*, const void*, HostVkDevice*);
typedef void     (*PFN_vkDestroyDevice)(HostVkDevice, const void*);
typedef void     (*PFN_vkGetDeviceQueue)(HostVkDevice, uint32_t, uint32_t, HostVkQueue*);
typedef VkResult (*PFN_vkCreateBuffer)(HostVkDevice, const HostVkBufferCreateInfo*, const void*, HostVkBuffer*);
typedef void     (*PFN_vkDestroyBuffer)(HostVkDevice, HostVkBuffer, const void*);
typedef void     (*PFN_vkGetBufferMemoryRequirements)(HostVkDevice, HostVkBuffer, HostVkMemoryRequirements*);
typedef VkResult (*PFN_vkAllocateMemory)(HostVkDevice, const HostVkMemoryAllocateInfo*, const void*, HostVkDeviceMemory*);
typedef void     (*PFN_vkFreeMemory)(HostVkDevice, HostVkDeviceMemory, const void*);
typedef VkResult (*PFN_vkBindBufferMemory)(HostVkDevice, HostVkBuffer, HostVkDeviceMemory, VkDeviceSize);
typedef VkResult (*PFN_vkMapMemory)(HostVkDevice, HostVkDeviceMemory, VkDeviceSize, VkDeviceSize, VkFlags, void**);
typedef void     (*PFN_vkUnmapMemory)(HostVkDevice, HostVkDeviceMemory);
typedef VkResult (*PFN_vkInvalidateMappedMemoryRanges)(HostVkDevice, uint32_t, const HostVkMappedMemoryRange*);
typedef VkResult (*PFN_vkFlushMappedMemoryRanges)(HostVkDevice, uint32_t, const HostVkMappedMemoryRange*);
typedef VkResult (*PFN_vkCreateCommandPool)(HostVkDevice, const HostVkCommandPoolCreateInfo*, const void*, HostVkCommandPool*);
typedef void     (*PFN_vkDestroyCommandPool)(HostVkDevice, HostVkCommandPool, const void*);
typedef VkResult (*PFN_vkAllocateCommandBuffers)(HostVkDevice, const HostVkCommandBufferAllocateInfo*, HostVkCommandBuffer*);
typedef void     (*PFN_vkFreeCommandBuffers)(HostVkDevice, HostVkCommandPool, uint32_t, const HostVkCommandBuffer*);
typedef VkResult (*PFN_vkBeginCommandBuffer)(HostVkCommandBuffer, const HostVkCommandBufferBeginInfo*);
typedef VkResult (*PFN_vkEndCommandBuffer)(HostVkCommandBuffer);
typedef void     (*PFN_vkCmdFillBuffer)(HostVkCommandBuffer, HostVkBuffer, VkDeviceSize, VkDeviceSize, uint32_t);
typedef void     (*PFN_vkCmdPipelineBarrier)(HostVkCommandBuffer, VkFlags, VkFlags, VkFlags, uint32_t, const void*, uint32_t, const HostVkBufferMemoryBarrier*, uint32_t, const void*);
typedef VkResult (*PFN_vkCreateFence)(HostVkDevice, const HostVkFenceCreateInfo*, const void*, HostVkFence*);
typedef void     (*PFN_vkDestroyFence)(HostVkDevice, HostVkFence, const void*);
typedef VkResult (*PFN_vkQueueSubmit)(HostVkQueue, uint32_t, const HostVkSubmitInfo*, HostVkFence);
typedef VkResult (*PFN_vkWaitForFences)(HostVkDevice, uint32_t, const HostVkFence*, VkBool32, uint64_t);
typedef VkResult (*PFN_vkResetFences)(HostVkDevice, uint32_t, const HostVkFence*);
typedef VkResult (*PFN_vkCreateShaderModule)(HostVkDevice, const HostVkShaderModuleCreateInfo*, const void*, HostVkShaderModule*);
typedef void     (*PFN_vkDestroyShaderModule)(HostVkDevice, HostVkShaderModule, const void*);
typedef VkResult (*PFN_vkCreateDescriptorSetLayout)(HostVkDevice, const HostVkDescriptorSetLayoutCreateInfo*, const void*, HostVkDescriptorSetLayout*);
typedef void     (*PFN_vkDestroyDescriptorSetLayout)(HostVkDevice, HostVkDescriptorSetLayout, const void*);
typedef VkResult (*PFN_vkCreatePipelineLayout)(HostVkDevice, const HostVkPipelineLayoutCreateInfo*, const void*, HostVkPipelineLayout*);
typedef void     (*PFN_vkDestroyPipelineLayout)(HostVkDevice, HostVkPipelineLayout, const void*);
typedef VkResult (*PFN_vkCreateComputePipelines)(HostVkDevice, HostVkPipelineCache, uint32_t, const HostVkComputePipelineCreateInfo*, const void*, HostVkPipeline*);
typedef void     (*PFN_vkDestroyPipeline)(HostVkDevice, HostVkPipeline, const void*);
typedef VkResult (*PFN_vkCreateDescriptorPool)(HostVkDevice, const HostVkDescriptorPoolCreateInfo*, const void*, HostVkDescriptorPool*);
typedef void     (*PFN_vkDestroyDescriptorPool)(HostVkDevice, HostVkDescriptorPool, const void*);
typedef VkResult (*PFN_vkAllocateDescriptorSets)(HostVkDevice, const HostVkDescriptorSetAllocateInfo*, HostVkDescriptorSet*);
typedef void     (*PFN_vkUpdateDescriptorSets)(HostVkDevice, uint32_t, const HostVkWriteDescriptorSet*, uint32_t, const void*);
typedef void     (*PFN_vkCmdBindPipeline)(HostVkCommandBuffer, uint32_t, HostVkPipeline);
typedef void     (*PFN_vkCmdBindDescriptorSets)(HostVkCommandBuffer, uint32_t, HostVkPipelineLayout, uint32_t, uint32_t, const HostVkDescriptorSet*, uint32_t, const uint32_t*);
typedef void     (*PFN_vkCmdDispatch)(HostVkCommandBuffer, uint32_t, uint32_t, uint32_t);

static struct {
    PFN_vkCreateInstance                         vkCreateInstance;
    PFN_vkDestroyInstance                        vkDestroyInstance;
    PFN_vkEnumeratePhysicalDevices               vkEnumeratePhysicalDevices;
    PFN_vkGetPhysicalDeviceProperties            vkGetPhysicalDeviceProperties;
    PFN_vkGetPhysicalDeviceQueueFamilyProperties vkGetPhysicalDeviceQueueFamilyProperties;
    PFN_vkGetPhysicalDeviceMemoryProperties      vkGetPhysicalDeviceMemoryProperties;
    PFN_vkCreateDevice                           vkCreateDevice;
    PFN_vkDestroyDevice                          vkDestroyDevice;
    PFN_vkGetDeviceQueue                         vkGetDeviceQueue;
    PFN_vkCreateBuffer                           vkCreateBuffer;
    PFN_vkDestroyBuffer                          vkDestroyBuffer;
    PFN_vkGetBufferMemoryRequirements            vkGetBufferMemoryRequirements;
    PFN_vkAllocateMemory                         vkAllocateMemory;
    PFN_vkFreeMemory                             vkFreeMemory;
    PFN_vkBindBufferMemory                       vkBindBufferMemory;
    PFN_vkMapMemory                              vkMapMemory;
    PFN_vkUnmapMemory                            vkUnmapMemory;
    PFN_vkInvalidateMappedMemoryRanges           vkInvalidateMappedMemoryRanges;
    PFN_vkFlushMappedMemoryRanges                vkFlushMappedMemoryRanges;
    PFN_vkCreateCommandPool                      vkCreateCommandPool;
    PFN_vkDestroyCommandPool                     vkDestroyCommandPool;
    PFN_vkAllocateCommandBuffers                 vkAllocateCommandBuffers;
    PFN_vkFreeCommandBuffers                     vkFreeCommandBuffers;
    PFN_vkBeginCommandBuffer                     vkBeginCommandBuffer;
    PFN_vkEndCommandBuffer                       vkEndCommandBuffer;
    PFN_vkCmdFillBuffer                          vkCmdFillBuffer;
    PFN_vkCmdPipelineBarrier                     vkCmdPipelineBarrier;
    PFN_vkCreateFence                            vkCreateFence;
    PFN_vkDestroyFence                           vkDestroyFence;
    PFN_vkQueueSubmit                            vkQueueSubmit;
    PFN_vkWaitForFences                          vkWaitForFences;
    PFN_vkResetFences                            vkResetFences;
    PFN_vkCreateShaderModule                     vkCreateShaderModule;
    PFN_vkDestroyShaderModule                    vkDestroyShaderModule;
    PFN_vkCreateDescriptorSetLayout              vkCreateDescriptorSetLayout;
    PFN_vkDestroyDescriptorSetLayout             vkDestroyDescriptorSetLayout;
    PFN_vkCreatePipelineLayout                   vkCreatePipelineLayout;
    PFN_vkDestroyPipelineLayout                  vkDestroyPipelineLayout;
    PFN_vkCreateComputePipelines                 vkCreateComputePipelines;
    PFN_vkDestroyPipeline                        vkDestroyPipeline;
    PFN_vkCreateDescriptorPool                   vkCreateDescriptorPool;
    PFN_vkDestroyDescriptorPool                  vkDestroyDescriptorPool;
    PFN_vkAllocateDescriptorSets                 vkAllocateDescriptorSets;
    PFN_vkUpdateDescriptorSets                   vkUpdateDescriptorSets;
    PFN_vkCmdBindPipeline                        vkCmdBindPipeline;
    PFN_vkCmdBindDescriptorSets                  vkCmdBindDescriptorSets;
    PFN_vkCmdDispatch                            vkCmdDispatch;
} g_vk;

static void vk_trace_log(const char *sym, int32_t res, const char *detail) {
    if (!g_vk_trace_inited) {
        g_vk_trace_inited = 1;
        const char *p = getenv("CHIMERA_VK_TRACE");
        if (p && p[0]) g_vk_trace_fp = fopen(p, "w");
    }
    if (g_vk_trace_fp) {
        fprintf(g_vk_trace_fp, "{\"symbol\":\"%s\",\"result\":%d,\"detail\":\"%s\"}\n",
                sym, res, detail ? detail : "");
        fflush(g_vk_trace_fp);
    }
}

static int vk_ensure_loaded(void) {
    if (g_vk_loaded) return g_vk_dl != NULL;
    g_vk_loaded = 1;
    g_vk_dl = dlopen("libvulkan.so.1", RTLD_NOW | RTLD_LOCAL);
    if (!g_vk_dl) return 0;
#define LOAD_VK(name) g_vk.name = (PFN_##name)dlsym(g_vk_dl, #name)
    LOAD_VK(vkCreateInstance);
    LOAD_VK(vkDestroyInstance);
    LOAD_VK(vkEnumeratePhysicalDevices);
    LOAD_VK(vkGetPhysicalDeviceProperties);
    LOAD_VK(vkGetPhysicalDeviceQueueFamilyProperties);
    LOAD_VK(vkGetPhysicalDeviceMemoryProperties);
    LOAD_VK(vkCreateDevice);
    LOAD_VK(vkDestroyDevice);
    LOAD_VK(vkGetDeviceQueue);
    LOAD_VK(vkCreateBuffer);
    LOAD_VK(vkDestroyBuffer);
    LOAD_VK(vkGetBufferMemoryRequirements);
    LOAD_VK(vkAllocateMemory);
    LOAD_VK(vkFreeMemory);
    LOAD_VK(vkBindBufferMemory);
    LOAD_VK(vkMapMemory);
    LOAD_VK(vkUnmapMemory);
    LOAD_VK(vkInvalidateMappedMemoryRanges);
    LOAD_VK(vkFlushMappedMemoryRanges);
    LOAD_VK(vkCreateCommandPool);
    LOAD_VK(vkDestroyCommandPool);
    LOAD_VK(vkAllocateCommandBuffers);
    LOAD_VK(vkFreeCommandBuffers);
    LOAD_VK(vkBeginCommandBuffer);
    LOAD_VK(vkEndCommandBuffer);
    LOAD_VK(vkCmdFillBuffer);
    LOAD_VK(vkCmdPipelineBarrier);
    LOAD_VK(vkCreateFence);
    LOAD_VK(vkDestroyFence);
    LOAD_VK(vkQueueSubmit);
    LOAD_VK(vkWaitForFences);
    LOAD_VK(vkResetFences);
    LOAD_VK(vkCreateShaderModule);
    LOAD_VK(vkDestroyShaderModule);
    LOAD_VK(vkCreateDescriptorSetLayout);
    LOAD_VK(vkDestroyDescriptorSetLayout);
    LOAD_VK(vkCreatePipelineLayout);
    LOAD_VK(vkDestroyPipelineLayout);
    LOAD_VK(vkCreateComputePipelines);
    LOAD_VK(vkDestroyPipeline);
    LOAD_VK(vkCreateDescriptorPool);
    LOAD_VK(vkDestroyDescriptorPool);
    LOAD_VK(vkAllocateDescriptorSets);
    LOAD_VK(vkUpdateDescriptorSets);
    LOAD_VK(vkCmdBindPipeline);
    LOAD_VK(vkCmdBindDescriptorSets);
    LOAD_VK(vkCmdDispatch);
#undef LOAD_VK
    return g_vk.vkCreateInstance != NULL;
}

static uint64_t vk_make_token(uint8_t kind, uint32_t gen, uint32_t slot) {
    return (VK_TOKEN_MAGIC << 48)
         | (((uint64_t)kind & 0xffULL) << 40)
         | (((uint64_t)gen & 0xffffffULL) << 16)
         | ((uint64_t)slot & 0xffffULL);
}

static uint64_t vk_alloc_handle(uint8_t kind, uint64_t parent_token, uint64_t aux_token, uint64_t host_handle) {
    for (uint32_t i = 1; i < VK_MAX_HANDLES; i++) {
        if (!g_vk_handles[i].active) {
            uint32_t gen = (g_vk_next_gen++ & 0xffffffU);
            if (gen == 0) gen = (g_vk_next_gen++ & 0xffffffU);
            memset(&g_vk_handles[i], 0, sizeof(g_vk_handles[i]));
            g_vk_handles[i].active = 1;
            g_vk_handles[i].kind = kind;
            g_vk_handles[i].gen = gen;
            g_vk_handles[i].parent_token = parent_token;
            g_vk_handles[i].aux_token = aux_token;
            g_vk_handles[i].host_handle = host_handle;
            return vk_make_token(kind, gen, i);
        }
    }
    return 0;
}

static VkHandleEntry *vk_lookup(uint64_t token, uint8_t expected_kind, uint64_t expected_parent) {
    if (token == 0) return NULL;
    if ((token >> 48) != VK_TOKEN_MAGIC) return NULL;
    uint8_t kind = (uint8_t)((token >> 40) & 0xffULL);
    uint32_t gen = (uint32_t)((token >> 16) & 0xffffffULL);
    uint32_t slot = (uint32_t)(token & 0xffffULL);
    if (slot == 0 || slot >= VK_MAX_HANDLES) return NULL;
    VkHandleEntry *e = &g_vk_handles[slot];
    if (!e->active || e->gen != gen || e->kind != expected_kind || kind != expected_kind) return NULL;
    if (expected_parent != 0 && e->parent_token != expected_parent) return NULL;
    return e;
}

static void vk_free_handle(VkHandleEntry *e) {
    if (!e) return;
    e->active = 0;
    e->host_handle = 0;
    e->host_map_ptr = NULL;
    e->mapped = 0;
}

static int vk_guest_read(ChimeraVm *vm, uint64_t va, void *dst, size_t len, uint64_t pc) {
    if (len == 0) return 1;
    if (va == 0) return 0;
    uint8_t *p = chimera_rt_try_host_ptr(vm, va, (uint64_t)len, 0);
    if (!p) return 0;
    memcpy(dst, p, len);
    return 1;
}

static int vk_guest_write(ChimeraVm *vm, uint64_t va, const void *src, size_t len, uint64_t pc) {
    if (len == 0) return 1;
    if (va == 0) return 0;
    uint8_t *p = chimera_rt_try_host_ptr(vm, va, (uint64_t)len, 1);
    if (!p) return 0;
    memcpy(p, src, len);
    return 1;
}

/* Extract up to 10 ABI arguments for AAPCS64 or SysV AMD64 */
static void vk_read_args(ChimeraVm *vm, uint8_t abi, uint64_t pc, uint64_t args[10]) {
    memset(args, 0, sizeof(uint64_t) * 10);
    if (abi == CHIMERA_ABI_AAPCS64) {
        for (int i = 0; i < 8; i++) args[i] = vm->regs[i][0];
        uint64_t sp = vm->regs[31][0];
        uint64_t s0 = 0, s1 = 0;
        if (vk_guest_read(vm, sp + 0, &s0, 8, pc)) args[8] = s0;
        if (vk_guest_read(vm, sp + 8, &s1, 8, pc)) args[9] = s1;
    } else {
        args[0] = vm->regs[CHIMERA_REG_RDI][0];
        args[1] = vm->regs[CHIMERA_REG_RSI][0];
        args[2] = vm->regs[CHIMERA_REG_RDX][0];
        args[3] = vm->regs[CHIMERA_REG_RCX][0];
        args[4] = vm->regs[CHIMERA_REG_R8][0];
        args[5] = vm->regs[CHIMERA_REG_R9][0];
        uint64_t rsp = vm->regs[CHIMERA_REG_RSP][0];
        for (int i = 0; i < 4; i++) {
            uint64_t sv = 0;
            if (vk_guest_read(vm, rsp + 8ULL * (uint64_t)(i + 1), &sv, 8, pc)) {
                args[6 + i] = sv;
            }
        }
    }
}

static void vk_finish_return(ChimeraVm *vm, uint8_t abi, uint64_t pc, uint64_t ret_val, int has_ret, uint64_t *next_pc_out) {
    if (has_ret) {
        vm->regs[0][0] = ret_val;
        vm->regs[0][1] = ~0ULL;
    }
    if (abi == CHIMERA_ABI_AAPCS64) {
        *next_pc_out = vm->regs[30][0]; /* x30 (LR) */
    } else {
        *next_pc_out = chimera_rt_pop64(vm, CHIMERA_REG_RSP, pc);
    }
}

int chimera_vulkan_thunk(ChimeraVm *vm, const ChimeraExtStub *stub, uint64_t pc, uint64_t *next_pc_out) {
    if (!vm || !stub || !stub->symbol || !next_pc_out) return 0;
    const char *sym = stub->symbol;
    uint8_t abi = stub->abi;
    uint64_t a[10];
    vk_read_args(vm, abi, pc, a);

    pthread_mutex_lock(&g_vk_lock);
    if (!vk_ensure_loaded()) {
        pthread_mutex_unlock(&g_vk_lock);
        vk_trace_log(sym, VK_ERROR_INITIALIZATION_FAILED, "dlopen_failed");
        vk_finish_return(vm, abi, pc, (uint64_t)(int64_t)VK_ERROR_INITIALIZATION_FAILED, 1, next_pc_out);
        return 1;
    }

    int handled = 1;
    int has_ret = 1;
    int32_t res = VK_SUCCESS;
    char detail[160] = {0};

    if (strcmp(sym, "vkCreateInstance") == 0) {
        /* (pCreateInfo, pAllocator, pInstance) */
        GuestVkInstanceCreateInfo gci;
        if (a[1] != 0 || !vk_guest_read(vm, a[0], &gci, sizeof(gci), pc)
            || gci.sType != VK_STRUCTURE_TYPE_INSTANCE_CREATE_INFO
            || gci.pNext != 0
            || gci.enabledLayerCount > 0 || gci.enabledExtensionCount > 0
            || a[2] == 0) {
            res = VK_ERROR_INITIALIZATION_FAILED;
            snprintf(detail, sizeof(detail), "invalid_create_info");
        } else {
            HostVkApplicationInfo happ;
            memset(&happ, 0, sizeof(happ));
            char app_name[128] = {0}, eng_name[128] = {0};
            const HostVkApplicationInfo *papp = NULL;
            int app_ok = 1;
            if (gci.pApplicationInfo != 0) {
                GuestVkApplicationInfo gapp;
                if (!vk_guest_read(vm, gci.pApplicationInfo, &gapp, sizeof(gapp), pc)
                    || gapp.sType != VK_STRUCTURE_TYPE_APPLICATION_INFO
                    || gapp.pNext != 0) {
                    app_ok = 0;
                } else {
                    happ.sType = gapp.sType;
                    happ.applicationVersion = gapp.applicationVersion;
                    happ.engineVersion = gapp.engineVersion;
                    happ.apiVersion = gapp.apiVersion;
                    if (gapp.pApplicationName) {
                        if (!chimera_rt_copy_cstr(vm, gapp.pApplicationName, app_name, sizeof(app_name), pc)) app_ok = 0;
                        else happ.pApplicationName = app_name;
                    }
                    if (gapp.pEngineName) {
                        if (!chimera_rt_copy_cstr(vm, gapp.pEngineName, eng_name, sizeof(eng_name), pc)) app_ok = 0;
                        else happ.pEngineName = eng_name;
                    }
                    papp = &happ;
                }
            }
            if (!app_ok) {
                res = VK_ERROR_INITIALIZATION_FAILED;
                snprintf(detail, sizeof(detail), "invalid_app_info");
            } else {
                HostVkInstanceCreateInfo hci;
                memset(&hci, 0, sizeof(hci));
                hci.sType = VK_STRUCTURE_TYPE_INSTANCE_CREATE_INFO;
                hci.flags = gci.flags;
                hci.pApplicationInfo = papp;
                HostVkInstance hinst = NULL;
                res = g_vk.vkCreateInstance(&hci, NULL, &hinst);
                if (res == VK_SUCCESS && hinst) {
                    uint64_t tok = vk_alloc_handle(VKH_INSTANCE, 0, 0, (uint64_t)(uintptr_t)hinst);
                    if (tok == 0 || !vk_guest_write(vm, a[2], &tok, sizeof(tok), pc)) {
                        g_vk.vkDestroyInstance(hinst, NULL);
                        if (tok) vk_free_handle(vk_lookup(tok, VKH_INSTANCE, 0));
                        res = VK_ERROR_OUT_OF_HOST_MEMORY;
                        snprintf(detail, sizeof(detail), "copy_out_failed_cleaned_up");
                    }
                }
            }
        }
    } else if (strcmp(sym, "vkDestroyInstance") == 0) {
        has_ret = 0;
        if (a[0] != 0) {
            VkHandleEntry *e = vk_lookup(a[0], VKH_INSTANCE, 0);
            if (e) {
                g_vk.vkDestroyInstance((HostVkInstance)(uintptr_t)e->host_handle, NULL);
                /* Invalidate child physical devices */
                for (uint32_t i = 1; i < VK_MAX_HANDLES; i++) {
                    if (g_vk_handles[i].active && g_vk_handles[i].parent_token == a[0]) {
                        vk_free_handle(&g_vk_handles[i]);
                    }
                }
                vk_free_handle(e);
            } else {
                snprintf(detail, sizeof(detail), "stale_or_invalid_instance");
            }
        }
    } else if (strcmp(sym, "vkEnumeratePhysicalDevices") == 0) {
        VkHandleEntry *ie = vk_lookup(a[0], VKH_INSTANCE, 0);
        uint32_t gcount = 0;
        if (!ie || !vk_guest_read(vm, a[1], &gcount, sizeof(gcount), pc)) {
            res = VK_ERROR_INITIALIZATION_FAILED;
        } else if (a[2] == 0) {
            uint32_t hcount = 0;
            res = g_vk.vkEnumeratePhysicalDevices((HostVkInstance)(uintptr_t)ie->host_handle, &hcount, NULL);
            if (res == VK_SUCCESS && !vk_guest_write(vm, a[1], &hcount, sizeof(hcount), pc)) {
                res = VK_ERROR_OUT_OF_HOST_MEMORY;
            }
        } else {
            if (gcount > 64U) {
                res = VK_ERROR_OUT_OF_HOST_MEMORY;
            } else {
                HostVkPhysicalDevice pds[64];
                uint32_t hcount = gcount;
                res = g_vk.vkEnumeratePhysicalDevices((HostVkInstance)(uintptr_t)ie->host_handle, &hcount, pds);
                if (res == VK_SUCCESS || res == VK_INCOMPLETE) {
                    uint64_t toks[64];
                    for (uint32_t i = 0; i < hcount; i++) {
                        toks[i] = vk_alloc_handle(VKH_PHYSDEV, a[0], 0, (uint64_t)(uintptr_t)pds[i]);
                    }
                    if (!vk_guest_write(vm, a[1], &hcount, sizeof(hcount), pc)
                        || !vk_guest_write(vm, a[2], toks, sizeof(uint64_t) * hcount, pc)) {
                        for (uint32_t i = 0; i < hcount; i++) {
                            if (toks[i]) vk_free_handle(vk_lookup(toks[i], VKH_PHYSDEV, a[0]));
                        }
                        res = VK_ERROR_OUT_OF_HOST_MEMORY;
                    }
                }
            }
        }
    } else if (strcmp(sym, "vkGetPhysicalDeviceProperties") == 0) {
        has_ret = 0;
        VkHandleEntry *pe = vk_lookup(a[0], VKH_PHYSDEV, 0);
        if (pe && a[1] != 0) {
            uint8_t props[824]; /* sizeof(VkPhysicalDeviceProperties) == 824 on LP64 */
            memset(props, 0, sizeof(props));
            g_vk.vkGetPhysicalDeviceProperties((HostVkPhysicalDevice)(uintptr_t)pe->host_handle, props);
            /* deviceName is at offset 20 (char[256]) */
            snprintf(detail, sizeof(detail), "%.120s", (const char *)(props + 20));
            (void)vk_guest_write(vm, a[1], props, sizeof(props), pc);
        }
    } else if (strcmp(sym, "vkGetPhysicalDeviceQueueFamilyProperties") == 0) {
        has_ret = 0;
        VkHandleEntry *pe = vk_lookup(a[0], VKH_PHYSDEV, 0);
        uint32_t gcount = 0;
        if (pe && vk_guest_read(vm, a[1], &gcount, sizeof(gcount), pc)) {
            if (a[2] == 0) {
                uint32_t hcount = 0;
                g_vk.vkGetPhysicalDeviceQueueFamilyProperties((HostVkPhysicalDevice)(uintptr_t)pe->host_handle, &hcount, NULL);
                (void)vk_guest_write(vm, a[1], &hcount, sizeof(hcount), pc);
            } else if (gcount <= 32U) {
                uint8_t qf[32 * 24]; /* sizeof(VkQueueFamilyProperties) == 24 */
                uint32_t hcount = gcount;
                g_vk.vkGetPhysicalDeviceQueueFamilyProperties((HostVkPhysicalDevice)(uintptr_t)pe->host_handle, &hcount, qf);
                (void)vk_guest_write(vm, a[1], &hcount, sizeof(hcount), pc);
                (void)vk_guest_write(vm, a[2], qf, (size_t)hcount * 24U, pc);
            }
        }
    } else if (strcmp(sym, "vkGetPhysicalDeviceMemoryProperties") == 0) {
        has_ret = 0;
        VkHandleEntry *pe = vk_lookup(a[0], VKH_PHYSDEV, 0);
        if (pe && a[1] != 0) {
            uint8_t mp[520]; /* sizeof(VkPhysicalDeviceMemoryProperties) == 520 on LP64 */
            memset(mp, 0, sizeof(mp));
            g_vk.vkGetPhysicalDeviceMemoryProperties((HostVkPhysicalDevice)(uintptr_t)pe->host_handle, mp);
            (void)vk_guest_write(vm, a[1], mp, sizeof(mp), pc);
        }
    } else if (strcmp(sym, "vkCreateDevice") == 0) {
        /* (physicalDevice, pCreateInfo, pAllocator, pDevice) */
        VkHandleEntry *pe = vk_lookup(a[0], VKH_PHYSDEV, 0);
        GuestVkDeviceCreateInfo gci;
        if (!pe || a[2] != 0 || a[3] == 0
            || !vk_guest_read(vm, a[1], &gci, sizeof(gci), pc)
            || gci.sType != VK_STRUCTURE_TYPE_DEVICE_CREATE_INFO
            || gci.pNext != 0
            || gci.queueCreateInfoCount == 0 || gci.queueCreateInfoCount > 8U
            || gci.enabledLayerCount > 0 || gci.enabledExtensionCount > 0) {
            res = VK_ERROR_INITIALIZATION_FAILED;
            snprintf(detail, sizeof(detail), "invalid_device_create_info");
        } else {
            HostVkDeviceQueueCreateInfo hqi[8];
            float prios[8][16];
            uint32_t hfeatures[55];
            int q_ok = 1;
            if (gci.pEnabledFeatures != 0) {
                if (!vk_guest_read(vm, gci.pEnabledFeatures, hfeatures, sizeof(hfeatures), pc)) {
                    q_ok = 0;
                }
            }
            for (uint32_t i = 0; i < gci.queueCreateInfoCount; i++) {
                GuestVkDeviceQueueCreateInfo gq;
                if (!vk_guest_read(vm, gci.pQueueCreateInfos + (uint64_t)i * sizeof(gq), &gq, sizeof(gq), pc)
                    || gq.sType != VK_STRUCTURE_TYPE_DEVICE_QUEUE_CREATE_INFO
                    || gq.pNext != 0
                    || gq.queueCount == 0 || gq.queueCount > 16U
                    || !vk_guest_read(vm, gq.pQueuePriorities, prios[i], sizeof(float) * gq.queueCount, pc)) {
                    q_ok = 0;
                    break;
                }
                memset(&hqi[i], 0, sizeof(hqi[i]));
                hqi[i].sType = VK_STRUCTURE_TYPE_DEVICE_QUEUE_CREATE_INFO;
                hqi[i].flags = gq.flags;
                hqi[i].queueFamilyIndex = gq.queueFamilyIndex;
                hqi[i].queueCount = gq.queueCount;
                hqi[i].pQueuePriorities = prios[i];
            }
            if (!q_ok) {
                res = VK_ERROR_INITIALIZATION_FAILED;
            } else {
                HostVkDeviceCreateInfo hci;
                memset(&hci, 0, sizeof(hci));
                hci.sType = VK_STRUCTURE_TYPE_DEVICE_CREATE_INFO;
                hci.flags = gci.flags;
                hci.queueCreateInfoCount = gci.queueCreateInfoCount;
                hci.pQueueCreateInfos = hqi;
                hci.pEnabledFeatures = gci.pEnabledFeatures ? hfeatures : NULL;
                HostVkDevice hdev = NULL;
                res = g_vk.vkCreateDevice((HostVkPhysicalDevice)(uintptr_t)pe->host_handle, &hci, NULL, &hdev);
                if (res == VK_SUCCESS && hdev) {
                    uint64_t tok = vk_alloc_handle(VKH_DEVICE, a[0], 0, (uint64_t)(uintptr_t)hdev);
                    if (tok == 0 || !vk_guest_write(vm, a[3], &tok, sizeof(tok), pc)) {
                        g_vk.vkDestroyDevice(hdev, NULL);
                        if (tok) vk_free_handle(vk_lookup(tok, VKH_DEVICE, a[0]));
                        res = VK_ERROR_OUT_OF_HOST_MEMORY;
                    }
                }
            }
        }
    } else if (strcmp(sym, "vkDestroyDevice") == 0) {
        has_ret = 0;
        if (a[0] != 0) {
            VkHandleEntry *de = vk_lookup(a[0], VKH_DEVICE, 0);
            if (de) {
                g_vk.vkDestroyDevice((HostVkDevice)(uintptr_t)de->host_handle, NULL);
                for (uint32_t i = 1; i < VK_MAX_HANDLES; i++) {
                    if (g_vk_handles[i].active && g_vk_handles[i].parent_token == a[0]) {
                        vk_free_handle(&g_vk_handles[i]);
                    }
                }
                vk_free_handle(de);
            }
        }
    } else if (strcmp(sym, "vkGetDeviceQueue") == 0) {
        has_ret = 0;
        VkHandleEntry *de = vk_lookup(a[0], VKH_DEVICE, 0);
        if (de && a[3] != 0) {
            HostVkQueue hq = NULL;
            g_vk.vkGetDeviceQueue((HostVkDevice)(uintptr_t)de->host_handle, (uint32_t)a[1], (uint32_t)a[2], &hq);
            if (hq) {
                uint64_t tok = vk_alloc_handle(VKH_QUEUE, a[0], 0, (uint64_t)(uintptr_t)hq);
                (void)vk_guest_write(vm, a[3], &tok, sizeof(tok), pc);
            }
        }
    } else if (strcmp(sym, "vkCreateBuffer") == 0) {
        VkHandleEntry *de = vk_lookup(a[0], VKH_DEVICE, 0);
        GuestVkBufferCreateInfo gci;
        if (!de || a[2] != 0 || a[3] == 0
            || !vk_guest_read(vm, a[1], &gci, sizeof(gci), pc)
            || gci.sType != VK_STRUCTURE_TYPE_BUFFER_CREATE_INFO
            || gci.pNext != 0
            || gci.size == 0 || gci.size > (256ULL * 1024ULL * 1024ULL)
            || gci.queueFamilyIndexCount > 16U) {
            res = VK_ERROR_INITIALIZATION_FAILED;
        } else {
            uint32_t qfis[16];
            int ok = 1;
            if (gci.queueFamilyIndexCount > 0) {
                ok = vk_guest_read(vm, gci.pQueueFamilyIndices, qfis, sizeof(uint32_t) * gci.queueFamilyIndexCount, pc);
            }
            if (!ok) {
                res = VK_ERROR_INITIALIZATION_FAILED;
            } else {
                HostVkBufferCreateInfo hci;
                memset(&hci, 0, sizeof(hci));
                hci.sType = VK_STRUCTURE_TYPE_BUFFER_CREATE_INFO;
                hci.flags = gci.flags;
                hci.size = gci.size;
                hci.usage = gci.usage;
                hci.sharingMode = gci.sharingMode;
                hci.queueFamilyIndexCount = gci.queueFamilyIndexCount;
                hci.pQueueFamilyIndices = gci.queueFamilyIndexCount ? qfis : NULL;
                HostVkBuffer hbuf = 0;
                res = g_vk.vkCreateBuffer((HostVkDevice)(uintptr_t)de->host_handle, &hci, NULL, &hbuf);
                if (res == VK_SUCCESS && hbuf) {
                    uint64_t tok = vk_alloc_handle(VKH_BUFFER, a[0], 0, hbuf);
                    VkHandleEntry *be = tok ? vk_lookup(tok, VKH_BUFFER, a[0]) : NULL;
                    if (be) be->alloc_size = gci.size;
                    if (tok == 0 || !vk_guest_write(vm, a[3], &tok, sizeof(tok), pc)) {
                        g_vk.vkDestroyBuffer((HostVkDevice)(uintptr_t)de->host_handle, hbuf, NULL);
                        if (tok) vk_free_handle(vk_lookup(tok, VKH_BUFFER, a[0]));
                        res = VK_ERROR_OUT_OF_HOST_MEMORY;
                    }
                }
            }
        }
    } else if (strcmp(sym, "vkDestroyBuffer") == 0) {
        has_ret = 0;
        VkHandleEntry *de = vk_lookup(a[0], VKH_DEVICE, 0);
        VkHandleEntry *be = vk_lookup(a[1], VKH_BUFFER, a[0]);
        if (de && be) {
            g_vk.vkDestroyBuffer((HostVkDevice)(uintptr_t)de->host_handle, be->host_handle, NULL);
            vk_free_handle(be);
        }
    } else if (strcmp(sym, "vkGetBufferMemoryRequirements") == 0) {
        has_ret = 0;
        VkHandleEntry *de = vk_lookup(a[0], VKH_DEVICE, 0);
        VkHandleEntry *be = vk_lookup(a[1], VKH_BUFFER, a[0]);
        if (de && be && a[2] != 0) {
            HostVkMemoryRequirements req;
            memset(&req, 0, sizeof(req));
            g_vk.vkGetBufferMemoryRequirements((HostVkDevice)(uintptr_t)de->host_handle, be->host_handle, &req);
            (void)vk_guest_write(vm, a[2], &req, sizeof(req), pc);
        }
    } else if (strcmp(sym, "vkAllocateMemory") == 0) {
        VkHandleEntry *de = vk_lookup(a[0], VKH_DEVICE, 0);
        GuestVkMemoryAllocateInfo gai;
        if (!de || a[2] != 0 || a[3] == 0
            || !vk_guest_read(vm, a[1], &gai, sizeof(gai), pc)
            || gai.sType != VK_STRUCTURE_TYPE_MEMORY_ALLOCATE_INFO
            || gai.pNext != 0
            || gai.allocationSize == 0 || gai.allocationSize > (256ULL * 1024ULL * 1024ULL)) {
            res = VK_ERROR_INITIALIZATION_FAILED;
        } else {
            HostVkMemoryAllocateInfo hai;
            memset(&hai, 0, sizeof(hai));
            hai.sType = VK_STRUCTURE_TYPE_MEMORY_ALLOCATE_INFO;
            hai.allocationSize = gai.allocationSize;
            hai.memoryTypeIndex = gai.memoryTypeIndex;
            HostVkDeviceMemory hmem = 0;
            res = g_vk.vkAllocateMemory((HostVkDevice)(uintptr_t)de->host_handle, &hai, NULL, &hmem);
            if (res == VK_SUCCESS && hmem) {
                uint64_t tok = vk_alloc_handle(VKH_MEMORY, a[0], 0, hmem);
                VkHandleEntry *me = vk_lookup(tok, VKH_MEMORY, a[0]);
                if (me) me->alloc_size = gai.allocationSize;
                if (tok == 0 || !vk_guest_write(vm, a[3], &tok, sizeof(tok), pc)) {
                    g_vk.vkFreeMemory((HostVkDevice)(uintptr_t)de->host_handle, hmem, NULL);
                    if (me) vk_free_handle(me);
                    res = VK_ERROR_OUT_OF_HOST_MEMORY;
                }
            }
        }
    } else if (strcmp(sym, "vkFreeMemory") == 0) {
        has_ret = 0;
        VkHandleEntry *de = vk_lookup(a[0], VKH_DEVICE, 0);
        VkHandleEntry *me = vk_lookup(a[1], VKH_MEMORY, a[0]);
        if (de && me) {
            if (me->mapped) {
                g_vk.vkUnmapMemory((HostVkDevice)(uintptr_t)de->host_handle, me->host_handle);
            }
            g_vk.vkFreeMemory((HostVkDevice)(uintptr_t)de->host_handle, me->host_handle, NULL);
            vk_free_handle(me);
        }
    } else if (strcmp(sym, "vkBindBufferMemory") == 0) {
        VkHandleEntry *de = vk_lookup(a[0], VKH_DEVICE, 0);
        VkHandleEntry *be = vk_lookup(a[1], VKH_BUFFER, a[0]);
        VkHandleEntry *me = vk_lookup(a[2], VKH_MEMORY, a[0]);
        if (!de || !be || !me) {
            res = VK_ERROR_UNKNOWN;
            snprintf(detail, sizeof(detail), "invalid_or_cross_device_handle");
        } else {
            res = g_vk.vkBindBufferMemory((HostVkDevice)(uintptr_t)de->host_handle, be->host_handle, me->host_handle, a[3]);
        }
    } else if (strcmp(sym, "vkMapMemory") == 0) {
        /* (device, memory, offset, size, flags, ppData) */
        VkHandleEntry *de = vk_lookup(a[0], VKH_DEVICE, 0);
        VkHandleEntry *me = vk_lookup(a[1], VKH_MEMORY, a[0]);
        if (!de || !me || a[5] == 0 || me->mapped || a[4] != 0) {
            res = VK_ERROR_MEMORY_MAP_FAILED;
        } else {
            uint64_t off = a[2];
            uint64_t req_sz = a[3];
            uint64_t actual_sz = (req_sz == VK_WHOLE_SIZE) ? (me->alloc_size > off ? me->alloc_size - off : 0) : req_sz;
            if (actual_sz == 0 || off > me->alloc_size || actual_sz > me->alloc_size - off || actual_sz > (256ULL * 1024ULL * 1024ULL)) {
                res = VK_ERROR_MEMORY_MAP_FAILED;
            } else {
                void *hptr = NULL;
                res = g_vk.vkMapMemory((HostVkDevice)(uintptr_t)de->host_handle, me->host_handle, off, req_sz, 0, &hptr);
                if (res == VK_SUCCESS && hptr) {
                    uint64_t gva = me->guest_map_va;
                    if (gva == 0) {
                        gva = chimera_rt_alloc_arena(vm, actual_sz, 16);
                    }
                    if (gva == 0 || !vk_guest_write(vm, gva, hptr, (size_t)actual_sz, pc)
                        || !vk_guest_write(vm, a[5], &gva, sizeof(gva), pc)) {
                        g_vk.vkUnmapMemory((HostVkDevice)(uintptr_t)de->host_handle, me->host_handle);
                        res = VK_ERROR_MEMORY_MAP_FAILED;
                    } else {
                        me->mapped = 1;
                        me->host_map_ptr = hptr;
                        me->guest_map_va = gva;
                        me->map_offset = off;
                        me->map_size = actual_sz;
                    }
                }
            }
        }
    } else if (strcmp(sym, "vkInvalidateMappedMemoryRanges") == 0) {
        VkHandleEntry *de = vk_lookup(a[0], VKH_DEVICE, 0);
        uint32_t cnt = (uint32_t)a[1];
        if (!de || cnt == 0 || cnt > 16U || a[2] == 0) {
            res = VK_ERROR_UNKNOWN;
        } else {
            HostVkMappedMemoryRange hr[16];
            VkHandleEntry *mes[16];
            int ok = 1;
            for (uint32_t i = 0; i < cnt; i++) {
                GuestVkMappedMemoryRange gr;
                if (!vk_guest_read(vm, a[2] + (uint64_t)i * sizeof(gr), &gr, sizeof(gr), pc)
                    || gr.sType != VK_STRUCTURE_TYPE_MAPPED_MEMORY_RANGE
                    || gr.pNext != 0) {
                    ok = 0;
                    break;
                }
                mes[i] = vk_lookup(gr.memory, VKH_MEMORY, a[0]);
                if (!mes[i] || !mes[i]->mapped) {
                    ok = 0;
                    break;
                }
                memset(&hr[i], 0, sizeof(hr[i]));
                hr[i].sType = VK_STRUCTURE_TYPE_MAPPED_MEMORY_RANGE;
                hr[i].memory = mes[i]->host_handle;
                hr[i].offset = gr.offset;
                hr[i].size = gr.size;
            }
            if (!ok) {
                res = VK_ERROR_UNKNOWN;
            } else {
                res = g_vk.vkInvalidateMappedMemoryRanges((HostVkDevice)(uintptr_t)de->host_handle, cnt, hr);
                if (res == VK_SUCCESS) {
                    /* Refresh guest shadow buffer from invalidated host memory */
                    for (uint32_t i = 0; i < cnt; i++) {
                        if (!vk_guest_write(vm, mes[i]->guest_map_va, mes[i]->host_map_ptr, (size_t)mes[i]->map_size, pc)) {
                            res = VK_ERROR_OUT_OF_HOST_MEMORY;
                            break;
                        }
                    }
                }
            }
        }
    } else if (strcmp(sym, "vkFlushMappedMemoryRanges") == 0) {
        VkHandleEntry *de = vk_lookup(a[0], VKH_DEVICE, 0);
        uint32_t cnt = (uint32_t)a[1];
        if (!de || cnt == 0 || cnt > 16U || a[2] == 0) {
            res = VK_ERROR_UNKNOWN;
        } else {
            HostVkMappedMemoryRange hr[16];
            int ok = 1;
            for (uint32_t i = 0; i < cnt; i++) {
                GuestVkMappedMemoryRange gr;
                if (!vk_guest_read(vm, a[2] + (uint64_t)i * sizeof(gr), &gr, sizeof(gr), pc)
                    || gr.sType != VK_STRUCTURE_TYPE_MAPPED_MEMORY_RANGE
                    || gr.pNext != 0) {
                    ok = 0;
                    break;
                }
                VkHandleEntry *me = vk_lookup(gr.memory, VKH_MEMORY, a[0]);
                if (!me || !me->mapped) {
                    ok = 0;
                    break;
                }
                if (!vk_guest_read(vm, me->guest_map_va, me->host_map_ptr, (size_t)me->map_size, pc)) {
                    ok = 0;
                    break;
                }
                memset(&hr[i], 0, sizeof(hr[i]));
                hr[i].sType = VK_STRUCTURE_TYPE_MAPPED_MEMORY_RANGE;
                hr[i].memory = me->host_handle;
                hr[i].offset = gr.offset;
                hr[i].size = gr.size;
            }
            if (!ok) res = VK_ERROR_UNKNOWN;
            else res = g_vk.vkFlushMappedMemoryRanges((HostVkDevice)(uintptr_t)de->host_handle, cnt, hr);
        }
    } else if (strcmp(sym, "vkUnmapMemory") == 0) {
        has_ret = 0;
        VkHandleEntry *de = vk_lookup(a[0], VKH_DEVICE, 0);
        VkHandleEntry *me = vk_lookup(a[1], VKH_MEMORY, a[0]);
        if (de && me && me->mapped) {
            (void)vk_guest_read(vm, me->guest_map_va, me->host_map_ptr, (size_t)me->map_size, pc);
            g_vk.vkUnmapMemory((HostVkDevice)(uintptr_t)de->host_handle, me->host_handle);
            me->mapped = 0;
            me->host_map_ptr = NULL;
        }
    } else if (strcmp(sym, "vkCreateCommandPool") == 0) {
        VkHandleEntry *de = vk_lookup(a[0], VKH_DEVICE, 0);
        GuestVkCommandPoolCreateInfo gci;
        if (!de || a[2] != 0 || a[3] == 0
            || !vk_guest_read(vm, a[1], &gci, sizeof(gci), pc)
            || gci.sType != VK_STRUCTURE_TYPE_COMMAND_POOL_CREATE_INFO
            || gci.pNext != 0) {
            res = VK_ERROR_INITIALIZATION_FAILED;
        } else {
            HostVkCommandPoolCreateInfo hci;
            memset(&hci, 0, sizeof(hci));
            hci.sType = VK_STRUCTURE_TYPE_COMMAND_POOL_CREATE_INFO;
            hci.flags = gci.flags;
            hci.queueFamilyIndex = gci.queueFamilyIndex;
            HostVkCommandPool hpool = 0;
            res = g_vk.vkCreateCommandPool((HostVkDevice)(uintptr_t)de->host_handle, &hci, NULL, &hpool);
            if (res == VK_SUCCESS && hpool) {
                uint64_t tok = vk_alloc_handle(VKH_CMDPOOL, a[0], 0, hpool);
                if (tok == 0 || !vk_guest_write(vm, a[3], &tok, sizeof(tok), pc)) {
                    g_vk.vkDestroyCommandPool((HostVkDevice)(uintptr_t)de->host_handle, hpool, NULL);
                    if (tok) vk_free_handle(vk_lookup(tok, VKH_CMDPOOL, a[0]));
                    res = VK_ERROR_OUT_OF_HOST_MEMORY;
                }
            }
        }
    } else if (strcmp(sym, "vkDestroyCommandPool") == 0) {
        has_ret = 0;
        VkHandleEntry *de = vk_lookup(a[0], VKH_DEVICE, 0);
        VkHandleEntry *pe = vk_lookup(a[1], VKH_CMDPOOL, a[0]);
        if (de && pe) {
            g_vk.vkDestroyCommandPool((HostVkDevice)(uintptr_t)de->host_handle, pe->host_handle, NULL);
            for (uint32_t i = 1; i < VK_MAX_HANDLES; i++) {
                if (g_vk_handles[i].active && g_vk_handles[i].kind == VKH_CMDBUF && g_vk_handles[i].aux_token == a[1]) {
                    vk_free_handle(&g_vk_handles[i]);
                }
            }
            vk_free_handle(pe);
        }
    } else if (strcmp(sym, "vkAllocateCommandBuffers") == 0) {
        VkHandleEntry *de = vk_lookup(a[0], VKH_DEVICE, 0);
        GuestVkCommandBufferAllocateInfo gai;
        if (!de || a[2] == 0
            || !vk_guest_read(vm, a[1], &gai, sizeof(gai), pc)
            || gai.sType != VK_STRUCTURE_TYPE_COMMAND_BUFFER_ALLOCATE_INFO
            || gai.pNext != 0
            || gai.commandBufferCount == 0 || gai.commandBufferCount > 16U) {
            res = VK_ERROR_INITIALIZATION_FAILED;
        } else {
            VkHandleEntry *pe = vk_lookup(gai.commandPool, VKH_CMDPOOL, a[0]);
            if (!pe) {
                res = VK_ERROR_UNKNOWN;
            } else {
                HostVkCommandBufferAllocateInfo hai;
                memset(&hai, 0, sizeof(hai));
                hai.sType = VK_STRUCTURE_TYPE_COMMAND_BUFFER_ALLOCATE_INFO;
                hai.commandPool = pe->host_handle;
                hai.level = gai.level;
                hai.commandBufferCount = gai.commandBufferCount;
                HostVkCommandBuffer hcbs[16];
                res = g_vk.vkAllocateCommandBuffers((HostVkDevice)(uintptr_t)de->host_handle, &hai, hcbs);
                if (res == VK_SUCCESS) {
                    uint64_t toks[16];
                    for (uint32_t i = 0; i < gai.commandBufferCount; i++) {
                        toks[i] = vk_alloc_handle(VKH_CMDBUF, a[0], gai.commandPool, (uint64_t)(uintptr_t)hcbs[i]);
                    }
                    if (!vk_guest_write(vm, a[2], toks, sizeof(uint64_t) * gai.commandBufferCount, pc)) {
                        g_vk.vkFreeCommandBuffers((HostVkDevice)(uintptr_t)de->host_handle, pe->host_handle, gai.commandBufferCount, hcbs);
                        for (uint32_t i = 0; i < gai.commandBufferCount; i++) {
                            if (toks[i]) vk_free_handle(vk_lookup(toks[i], VKH_CMDBUF, a[0]));
                        }
                        res = VK_ERROR_OUT_OF_HOST_MEMORY;
                    }
                }
            }
        }
    } else if (strcmp(sym, "vkFreeCommandBuffers") == 0) {
        has_ret = 0;
        VkHandleEntry *de = vk_lookup(a[0], VKH_DEVICE, 0);
        VkHandleEntry *pe = vk_lookup(a[1], VKH_CMDPOOL, a[0]);
        uint32_t cnt = (uint32_t)a[2];
        if (de && pe && cnt > 0 && cnt <= 16U && a[3] != 0) {
            uint64_t gtoks[16];
            if (vk_guest_read(vm, a[3], gtoks, sizeof(uint64_t) * cnt, pc)) {
                HostVkCommandBuffer hcbs[16];
                uint32_t valid = 0;
                for (uint32_t i = 0; i < cnt; i++) {
                    VkHandleEntry *ce = vk_lookup(gtoks[i], VKH_CMDBUF, a[0]);
                    if (ce && ce->aux_token == a[1]) {
                        hcbs[valid++] = (HostVkCommandBuffer)(uintptr_t)ce->host_handle;
                        vk_free_handle(ce);
                    }
                }
                if (valid > 0) {
                    g_vk.vkFreeCommandBuffers((HostVkDevice)(uintptr_t)de->host_handle, pe->host_handle, valid, hcbs);
                }
            }
        }
    } else if (strcmp(sym, "vkBeginCommandBuffer") == 0) {
        VkHandleEntry *ce = vk_lookup(a[0], VKH_CMDBUF, 0);
        GuestVkCommandBufferBeginInfo gbi;
        if (!ce || !vk_guest_read(vm, a[1], &gbi, sizeof(gbi), pc)
            || gbi.sType != VK_STRUCTURE_TYPE_COMMAND_BUFFER_BEGIN_INFO
            || gbi.pNext != 0 || gbi.pInheritanceInfo != 0) {
            res = VK_ERROR_INITIALIZATION_FAILED;
        } else {
            HostVkCommandBufferBeginInfo hbi;
            memset(&hbi, 0, sizeof(hbi));
            hbi.sType = VK_STRUCTURE_TYPE_COMMAND_BUFFER_BEGIN_INFO;
            hbi.flags = gbi.flags;
            res = g_vk.vkBeginCommandBuffer((HostVkCommandBuffer)(uintptr_t)ce->host_handle, &hbi);
        }
    } else if (strcmp(sym, "vkEndCommandBuffer") == 0) {
        VkHandleEntry *ce = vk_lookup(a[0], VKH_CMDBUF, 0);
        if (!ce) res = VK_ERROR_UNKNOWN;
        else res = g_vk.vkEndCommandBuffer((HostVkCommandBuffer)(uintptr_t)ce->host_handle);
    } else if (strcmp(sym, "vkCmdFillBuffer") == 0) {
        has_ret = 0;
        VkHandleEntry *ce = vk_lookup(a[0], VKH_CMDBUF, 0);
        VkHandleEntry *be = ce ? vk_lookup(a[1], VKH_BUFFER, ce->parent_token) : NULL;
        if (ce && be) {
            g_vk.vkCmdFillBuffer((HostVkCommandBuffer)(uintptr_t)ce->host_handle, be->host_handle, a[2], a[3], (uint32_t)a[4]);
        }
    } else if (strcmp(sym, "vkCmdPipelineBarrier") == 0) {
        /* (cmdBuf, srcStage, dstStage, depFlags, memCnt, pMem, bufCnt, pBuf, imgCnt, pImg) */
        has_ret = 0;
        VkHandleEntry *ce = vk_lookup(a[0], VKH_CMDBUF, 0);
        uint32_t mem_cnt = (uint32_t)a[4];
        uint32_t buf_cnt = (uint32_t)a[6];
        uint32_t img_cnt = (uint32_t)a[8];
        if (ce && mem_cnt == 0 && img_cnt == 0 && buf_cnt <= 8U) {
            HostVkBufferMemoryBarrier hb[8];
            int ok = 1;
            for (uint32_t i = 0; i < buf_cnt; i++) {
                GuestVkBufferMemoryBarrier gb;
                if (!vk_guest_read(vm, a[7] + (uint64_t)i * sizeof(gb), &gb, sizeof(gb), pc)
                    || gb.sType != VK_STRUCTURE_TYPE_BUFFER_MEMORY_BARRIER
                    || gb.pNext != 0) {
                    ok = 0;
                    break;
                }
                VkHandleEntry *be = vk_lookup(gb.buffer, VKH_BUFFER, ce->parent_token);
                if (!be) {
                    ok = 0;
                    break;
                }
                memset(&hb[i], 0, sizeof(hb[i]));
                hb[i].sType = VK_STRUCTURE_TYPE_BUFFER_MEMORY_BARRIER;
                hb[i].srcAccessMask = gb.srcAccessMask;
                hb[i].dstAccessMask = gb.dstAccessMask;
                hb[i].srcQueueFamilyIndex = gb.srcQueueFamilyIndex;
                hb[i].dstQueueFamilyIndex = gb.dstQueueFamilyIndex;
                hb[i].buffer = be->host_handle;
                hb[i].offset = gb.offset;
                hb[i].size = gb.size;
            }
            if (ok) {
                g_vk.vkCmdPipelineBarrier((HostVkCommandBuffer)(uintptr_t)ce->host_handle,
                                          (VkFlags)a[1], (VkFlags)a[2], (VkFlags)a[3],
                                          0, NULL, buf_cnt, buf_cnt ? hb : NULL, 0, NULL);
            }
        }
    } else if (strcmp(sym, "vkCreateFence") == 0) {
        VkHandleEntry *de = vk_lookup(a[0], VKH_DEVICE, 0);
        GuestVkFenceCreateInfo gci;
        if (!de || a[2] != 0 || a[3] == 0
            || !vk_guest_read(vm, a[1], &gci, sizeof(gci), pc)
            || gci.sType != VK_STRUCTURE_TYPE_FENCE_CREATE_INFO
            || gci.pNext != 0) {
            res = VK_ERROR_INITIALIZATION_FAILED;
        } else {
            HostVkFenceCreateInfo hci;
            memset(&hci, 0, sizeof(hci));
            hci.sType = VK_STRUCTURE_TYPE_FENCE_CREATE_INFO;
            hci.flags = gci.flags;
            HostVkFence hf = 0;
            res = g_vk.vkCreateFence((HostVkDevice)(uintptr_t)de->host_handle, &hci, NULL, &hf);
            if (res == VK_SUCCESS && hf) {
                uint64_t tok = vk_alloc_handle(VKH_FENCE, a[0], 0, hf);
                if (tok == 0 || !vk_guest_write(vm, a[3], &tok, sizeof(tok), pc)) {
                    g_vk.vkDestroyFence((HostVkDevice)(uintptr_t)de->host_handle, hf, NULL);
                    if (tok) vk_free_handle(vk_lookup(tok, VKH_FENCE, a[0]));
                    res = VK_ERROR_OUT_OF_HOST_MEMORY;
                }
            }
        }
    } else if (strcmp(sym, "vkDestroyFence") == 0) {
        has_ret = 0;
        VkHandleEntry *de = vk_lookup(a[0], VKH_DEVICE, 0);
        VkHandleEntry *fe = vk_lookup(a[1], VKH_FENCE, a[0]);
        if (de && fe) {
            g_vk.vkDestroyFence((HostVkDevice)(uintptr_t)de->host_handle, fe->host_handle, NULL);
            vk_free_handle(fe);
        }
    } else if (strcmp(sym, "vkQueueSubmit") == 0) {
        VkHandleEntry *qe = vk_lookup(a[0], VKH_QUEUE, 0);
        uint32_t cnt = (uint32_t)a[1];
        HostVkFence hf = 0;
        int fence_ok = 1;
        if (a[3] != 0) {
            VkHandleEntry *fe = qe ? vk_lookup(a[3], VKH_FENCE, qe->parent_token) : NULL;
            if (!fe) fence_ok = 0;
            else hf = fe->host_handle;
        }
        if (!qe || !fence_ok || cnt > 8U || (cnt > 0 && a[2] == 0)) {
            res = VK_ERROR_UNKNOWN;
        } else {
            HostVkSubmitInfo hs[8];
            HostVkCommandBuffer hcbs[8][16];
            int ok = 1;
            for (uint32_t i = 0; i < cnt; i++) {
                GuestVkSubmitInfo gs;
                if (!vk_guest_read(vm, a[2] + (uint64_t)i * sizeof(gs), &gs, sizeof(gs), pc)
                    || gs.sType != VK_STRUCTURE_TYPE_SUBMIT_INFO
                    || gs.pNext != 0
                    || gs.waitSemaphoreCount != 0 || gs.signalSemaphoreCount != 0
                    || gs.commandBufferCount > 16U) {
                    ok = 0;
                    break;
                }
                if (gs.commandBufferCount > 0) {
                    uint64_t gtoks[16];
                    if (!vk_guest_read(vm, gs.pCommandBuffers, gtoks, sizeof(uint64_t) * gs.commandBufferCount, pc)) {
                        ok = 0;
                        break;
                    }
                    for (uint32_t j = 0; j < gs.commandBufferCount; j++) {
                        VkHandleEntry *ce = vk_lookup(gtoks[j], VKH_CMDBUF, qe->parent_token);
                        if (!ce) {
                            ok = 0;
                            break;
                        }
                        hcbs[i][j] = (HostVkCommandBuffer)(uintptr_t)ce->host_handle;
                    }
                }
                if (!ok) break;
                memset(&hs[i], 0, sizeof(hs[i]));
                hs[i].sType = VK_STRUCTURE_TYPE_SUBMIT_INFO;
                hs[i].commandBufferCount = gs.commandBufferCount;
                hs[i].pCommandBuffers = gs.commandBufferCount ? hcbs[i] : NULL;
            }
            if (!ok) res = VK_ERROR_UNKNOWN;
            else res = g_vk.vkQueueSubmit((HostVkQueue)(uintptr_t)qe->host_handle, cnt, cnt ? hs : NULL, hf);
        }
    } else if (strcmp(sym, "vkWaitForFences") == 0) {
        VkHandleEntry *de = vk_lookup(a[0], VKH_DEVICE, 0);
        uint32_t cnt = (uint32_t)a[1];
        if (!de || cnt == 0 || cnt > 16U || a[2] == 0) {
            res = VK_ERROR_UNKNOWN;
        } else {
            uint64_t gtoks[16];
            HostVkFence hfs[16];
            int ok = vk_guest_read(vm, a[2], gtoks, sizeof(uint64_t) * cnt, pc);
            for (uint32_t i = 0; ok && i < cnt; i++) {
                VkHandleEntry *fe = vk_lookup(gtoks[i], VKH_FENCE, a[0]);
                if (!fe) ok = 0;
                else hfs[i] = fe->host_handle;
            }
            if (!ok) res = VK_ERROR_UNKNOWN;
            else res = g_vk.vkWaitForFences((HostVkDevice)(uintptr_t)de->host_handle, cnt, hfs, (VkBool32)a[3], a[4]);
        }
    } else if (strcmp(sym, "vkResetFences") == 0) {
        VkHandleEntry *de = vk_lookup(a[0], VKH_DEVICE, 0);
        uint32_t cnt = (uint32_t)a[1];
        if (!de || cnt == 0 || cnt > 16U || a[2] == 0) {
            res = VK_ERROR_UNKNOWN;
        } else {
            uint64_t gtoks[16];
            HostVkFence hfs[16];
            int ok = vk_guest_read(vm, a[2], gtoks, sizeof(uint64_t) * cnt, pc);
            for (uint32_t i = 0; ok && i < cnt; i++) {
                VkHandleEntry *fe = vk_lookup(gtoks[i], VKH_FENCE, a[0]);
                if (!fe) ok = 0;
                else hfs[i] = fe->host_handle;
            }
            if (!ok) res = VK_ERROR_UNKNOWN;
            else res = g_vk.vkResetFences((HostVkDevice)(uintptr_t)de->host_handle, cnt, hfs);
        }
    } else if (strcmp(sym, "vkCreateShaderModule") == 0) {
        VkHandleEntry *de = vk_lookup(a[0], VKH_DEVICE, 0);
        GuestVkShaderModuleCreateInfo gci;
        if (!de || a[2] != 0 || a[3] == 0
            || !vk_guest_read(vm, a[1], &gci, sizeof(gci), pc)
            || gci.sType != VK_STRUCTURE_TYPE_SHADER_MODULE_CREATE_INFO
            || gci.pNext != 0 || gci.flags != 0
            || gci.codeSize < 20ULL || gci.codeSize > (256ULL * 1024ULL)
            || (gci.codeSize & 3ULL) != 0ULL || gci.pCode == 0) {
            res = VK_ERROR_INITIALIZATION_FAILED;
        } else {
            uint32_t *code = (uint32_t *)malloc((size_t)gci.codeSize);
            if (!code) {
                res = VK_ERROR_OUT_OF_HOST_MEMORY;
            } else if (!vk_guest_read(vm, gci.pCode, code, (size_t)gci.codeSize, pc)
                       || code[0] != 0x07230203U) {
                free(code);
                res = VK_ERROR_INITIALIZATION_FAILED;
            } else {
                HostVkShaderModuleCreateInfo hci;
                memset(&hci, 0, sizeof(hci));
                hci.sType = VK_STRUCTURE_TYPE_SHADER_MODULE_CREATE_INFO;
                hci.codeSize = (size_t)gci.codeSize;
                hci.pCode = code;
                HostVkShaderModule hsm = 0;
                res = g_vk.vkCreateShaderModule((HostVkDevice)(uintptr_t)de->host_handle, &hci, NULL, &hsm);
                free(code);
                if (res == VK_SUCCESS && hsm) {
                    uint64_t tok = vk_alloc_handle(VKH_SHADER_MODULE, a[0], 0, hsm);
                    if (tok == 0 || !vk_guest_write(vm, a[3], &tok, sizeof(tok), pc)) {
                        g_vk.vkDestroyShaderModule((HostVkDevice)(uintptr_t)de->host_handle, hsm, NULL);
                        if (tok) vk_free_handle(vk_lookup(tok, VKH_SHADER_MODULE, a[0]));
                        res = VK_ERROR_OUT_OF_HOST_MEMORY;
                    }
                }
            }
        }
    } else if (strcmp(sym, "vkDestroyShaderModule") == 0) {
        has_ret = 0;
        VkHandleEntry *de = vk_lookup(a[0], VKH_DEVICE, 0);
        VkHandleEntry *se = vk_lookup(a[1], VKH_SHADER_MODULE, a[0]);
        if (de && se) {
            g_vk.vkDestroyShaderModule((HostVkDevice)(uintptr_t)de->host_handle, se->host_handle, NULL);
            vk_free_handle(se);
        }
    } else if (strcmp(sym, "vkCreateDescriptorSetLayout") == 0) {
        VkHandleEntry *de = vk_lookup(a[0], VKH_DEVICE, 0);
        GuestVkDescriptorSetLayoutCreateInfo gci;
        if (!de || a[2] != 0 || a[3] == 0
            || !vk_guest_read(vm, a[1], &gci, sizeof(gci), pc)
            || gci.sType != VK_STRUCTURE_TYPE_DESCRIPTOR_SET_LAYOUT_CREATE_INFO
            || gci.pNext != 0
            || gci.bindingCount > 32U
            || (gci.bindingCount > 0 && gci.pBindings == 0)) {
            res = VK_ERROR_INITIALIZATION_FAILED;
        } else {
            HostVkDescriptorSetLayoutBinding hb[32];
            int ok = 1;
            for (uint32_t i = 0; i < gci.bindingCount; i++) {
                GuestVkDescriptorSetLayoutBinding gb;
                if (!vk_guest_read(vm, gci.pBindings + (uint64_t)i * sizeof(gb), &gb, sizeof(gb), pc)
                    || gb.pImmutableSamplers != 0 || gb.descriptorCount == 0 || gb.descriptorCount > 16U) {
                    ok = 0;
                    break;
                }
                hb[i].binding = gb.binding;
                hb[i].descriptorType = gb.descriptorType;
                hb[i].descriptorCount = gb.descriptorCount;
                hb[i].stageFlags = gb.stageFlags;
                hb[i].pImmutableSamplers = NULL;
            }
            if (!ok) {
                res = VK_ERROR_INITIALIZATION_FAILED;
            } else {
                HostVkDescriptorSetLayoutCreateInfo hci;
                memset(&hci, 0, sizeof(hci));
                hci.sType = VK_STRUCTURE_TYPE_DESCRIPTOR_SET_LAYOUT_CREATE_INFO;
                hci.flags = gci.flags;
                hci.bindingCount = gci.bindingCount;
                hci.pBindings = gci.bindingCount ? hb : NULL;
                HostVkDescriptorSetLayout hdsl = 0;
                res = g_vk.vkCreateDescriptorSetLayout((HostVkDevice)(uintptr_t)de->host_handle, &hci, NULL, &hdsl);
                if (res == VK_SUCCESS && hdsl) {
                    uint64_t tok = vk_alloc_handle(VKH_DESC_SET_LAYOUT, a[0], 0, hdsl);
                    if (tok == 0 || !vk_guest_write(vm, a[3], &tok, sizeof(tok), pc)) {
                        g_vk.vkDestroyDescriptorSetLayout((HostVkDevice)(uintptr_t)de->host_handle, hdsl, NULL);
                        if (tok) vk_free_handle(vk_lookup(tok, VKH_DESC_SET_LAYOUT, a[0]));
                        res = VK_ERROR_OUT_OF_HOST_MEMORY;
                    }
                }
            }
        }
    } else if (strcmp(sym, "vkDestroyDescriptorSetLayout") == 0) {
        has_ret = 0;
        VkHandleEntry *de = vk_lookup(a[0], VKH_DEVICE, 0);
        VkHandleEntry *le = vk_lookup(a[1], VKH_DESC_SET_LAYOUT, a[0]);
        if (de && le) {
            g_vk.vkDestroyDescriptorSetLayout((HostVkDevice)(uintptr_t)de->host_handle, le->host_handle, NULL);
            vk_free_handle(le);
        }
    } else if (strcmp(sym, "vkCreatePipelineLayout") == 0) {
        VkHandleEntry *de = vk_lookup(a[0], VKH_DEVICE, 0);
        GuestVkPipelineLayoutCreateInfo gci;
        if (!de || a[2] != 0 || a[3] == 0
            || !vk_guest_read(vm, a[1], &gci, sizeof(gci), pc)
            || gci.sType != VK_STRUCTURE_TYPE_PIPELINE_LAYOUT_CREATE_INFO
            || gci.pNext != 0
            || gci.setLayoutCount > 8U || gci.pushConstantRangeCount > 8U
            || (gci.setLayoutCount > 0 && gci.pSetLayouts == 0)
            || (gci.pushConstantRangeCount > 0 && gci.pPushConstantRanges == 0)) {
            res = VK_ERROR_INITIALIZATION_FAILED;
        } else {
            HostVkDescriptorSetLayout hdsls[8];
            HostVkPushConstantRange hpcr[8];
            int ok = 1;
            if (gci.setLayoutCount > 0) {
                uint64_t gtoks[8];
                if (!vk_guest_read(vm, gci.pSetLayouts, gtoks, sizeof(uint64_t) * gci.setLayoutCount, pc)) {
                    ok = 0;
                } else {
                    for (uint32_t i = 0; i < gci.setLayoutCount; i++) {
                        VkHandleEntry *le = vk_lookup(gtoks[i], VKH_DESC_SET_LAYOUT, a[0]);
                        if (!le) { ok = 0; break; }
                        hdsls[i] = le->host_handle;
                    }
                }
            }
            if (ok && gci.pushConstantRangeCount > 0) {
                ok = vk_guest_read(vm, gci.pPushConstantRanges, hpcr, sizeof(HostVkPushConstantRange) * gci.pushConstantRangeCount, pc);
            }
            if (!ok) {
                res = VK_ERROR_UNKNOWN;
            } else {
                HostVkPipelineLayoutCreateInfo hci;
                memset(&hci, 0, sizeof(hci));
                hci.sType = VK_STRUCTURE_TYPE_PIPELINE_LAYOUT_CREATE_INFO;
                hci.flags = gci.flags;
                hci.setLayoutCount = gci.setLayoutCount;
                hci.pSetLayouts = gci.setLayoutCount ? hdsls : NULL;
                hci.pushConstantRangeCount = gci.pushConstantRangeCount;
                hci.pPushConstantRanges = gci.pushConstantRangeCount ? hpcr : NULL;
                HostVkPipelineLayout hpl = 0;
                res = g_vk.vkCreatePipelineLayout((HostVkDevice)(uintptr_t)de->host_handle, &hci, NULL, &hpl);
                if (res == VK_SUCCESS && hpl) {
                    uint64_t tok = vk_alloc_handle(VKH_PIPELINE_LAYOUT, a[0], 0, hpl);
                    if (tok == 0 || !vk_guest_write(vm, a[3], &tok, sizeof(tok), pc)) {
                        g_vk.vkDestroyPipelineLayout((HostVkDevice)(uintptr_t)de->host_handle, hpl, NULL);
                        if (tok) vk_free_handle(vk_lookup(tok, VKH_PIPELINE_LAYOUT, a[0]));
                        res = VK_ERROR_OUT_OF_HOST_MEMORY;
                    }
                }
            }
        }
    } else if (strcmp(sym, "vkDestroyPipelineLayout") == 0) {
        has_ret = 0;
        VkHandleEntry *de = vk_lookup(a[0], VKH_DEVICE, 0);
        VkHandleEntry *pe = vk_lookup(a[1], VKH_PIPELINE_LAYOUT, a[0]);
        if (de && pe) {
            g_vk.vkDestroyPipelineLayout((HostVkDevice)(uintptr_t)de->host_handle, pe->host_handle, NULL);
            vk_free_handle(pe);
        }
    } else if (strcmp(sym, "vkCreateComputePipelines") == 0) {
        /* vkCreateComputePipelines(device, pipelineCache, createInfoCount, pCreateInfos, pAllocator, pPipelines) */
        VkHandleEntry *de = vk_lookup(a[0], VKH_DEVICE, 0);
        uint32_t cnt = (uint32_t)a[2];
        if (!de || a[1] != 0 || cnt == 0 || cnt > 8U || a[3] == 0 || a[4] != 0 || a[5] == 0) {
            res = VK_ERROR_INITIALIZATION_FAILED;
        } else {
            HostVkComputePipelineCreateInfo hcis[8];
            char entry_names[8][64];
            int ok = 1;
            int handle_err = 0;
            for (uint32_t i = 0; i < cnt; i++) {
                GuestVkComputePipelineCreateInfo gci;
                if (!vk_guest_read(vm, a[3] + (uint64_t)i * sizeof(gci), &gci, sizeof(gci), pc)
                    || gci.sType != VK_STRUCTURE_TYPE_COMPUTE_PIPELINE_CREATE_INFO
                    || gci.pNext != 0
                    || gci.stage.sType != VK_STRUCTURE_TYPE_PIPELINE_SHADER_STAGE_CREATE_INFO
                    || gci.stage.pNext != 0
                    || gci.stage.pSpecializationInfo != 0
                    || gci.stage.pName == 0
                    || gci.basePipelineHandle != 0) {
                    ok = 0;
                    break;
                }
                VkHandleEntry *sme = vk_lookup(gci.stage.module, VKH_SHADER_MODULE, a[0]);
                VkHandleEntry *ple = vk_lookup(gci.layout, VKH_PIPELINE_LAYOUT, a[0]);
                if (!sme || !ple) {
                    ok = 0;
                    handle_err = 1;
                    break;
                }
                /* Bounded NUL-terminated entry point name read */
                int name_ok = 0;
                for (uint32_t k = 0; k < 64U; k++) {
                    char ch = 0;
                    if (!vk_guest_read(vm, gci.stage.pName + k, &ch, 1, pc)) break;
                    entry_names[i][k] = ch;
                    if (ch == 0) { name_ok = (k > 0); break; }
                }
                if (!name_ok) { ok = 0; break; }
                memset(&hcis[i], 0, sizeof(hcis[i]));
                hcis[i].sType = VK_STRUCTURE_TYPE_COMPUTE_PIPELINE_CREATE_INFO;
                hcis[i].flags = gci.flags;
                hcis[i].stage.sType = VK_STRUCTURE_TYPE_PIPELINE_SHADER_STAGE_CREATE_INFO;
                hcis[i].stage.flags = gci.stage.flags;
                hcis[i].stage.stage = gci.stage.stage;
                hcis[i].stage.module = sme->host_handle;
                hcis[i].stage.pName = entry_names[i];
                hcis[i].layout = ple->host_handle;
                hcis[i].basePipelineIndex = gci.basePipelineIndex;
            }
            if (!ok) {
                res = handle_err ? VK_ERROR_UNKNOWN : VK_ERROR_INITIALIZATION_FAILED;
            } else {
                HostVkPipeline hpips[8];
                memset(hpips, 0, sizeof(hpips));
                res = g_vk.vkCreateComputePipelines((HostVkDevice)(uintptr_t)de->host_handle, 0, cnt, hcis, NULL, hpips);
                if (res == VK_SUCCESS) {
                    uint64_t gtoks[8];
                    int alloc_ok = 1;
                    for (uint32_t i = 0; i < cnt; i++) {
                        gtoks[i] = vk_alloc_handle(VKH_PIPELINE, a[0], 0, hpips[i]);
                        if (gtoks[i] == 0) { alloc_ok = 0; break; }
                    }
                    if (!alloc_ok || !vk_guest_write(vm, a[5], gtoks, sizeof(uint64_t) * cnt, pc)) {
                        for (uint32_t i = 0; i < cnt; i++) {
                            if (hpips[i]) g_vk.vkDestroyPipeline((HostVkDevice)(uintptr_t)de->host_handle, hpips[i], NULL);
                            if (gtoks[i]) vk_free_handle(vk_lookup(gtoks[i], VKH_PIPELINE, a[0]));
                        }
                        res = VK_ERROR_OUT_OF_HOST_MEMORY;
                    }
                }
            }
        }
    } else if (strcmp(sym, "vkDestroyPipeline") == 0) {
        has_ret = 0;
        VkHandleEntry *de = vk_lookup(a[0], VKH_DEVICE, 0);
        VkHandleEntry *pe = vk_lookup(a[1], VKH_PIPELINE, a[0]);
        if (de && pe) {
            g_vk.vkDestroyPipeline((HostVkDevice)(uintptr_t)de->host_handle, pe->host_handle, NULL);
            vk_free_handle(pe);
        }
    } else if (strcmp(sym, "vkCreateDescriptorPool") == 0) {
        VkHandleEntry *de = vk_lookup(a[0], VKH_DEVICE, 0);
        GuestVkDescriptorPoolCreateInfo gci;
        if (!de || a[2] != 0 || a[3] == 0
            || !vk_guest_read(vm, a[1], &gci, sizeof(gci), pc)
            || gci.sType != VK_STRUCTURE_TYPE_DESCRIPTOR_POOL_CREATE_INFO
            || gci.pNext != 0
            || gci.maxSets == 0 || gci.maxSets > 64U
            || gci.poolSizeCount == 0 || gci.poolSizeCount > 16U
            || gci.pPoolSizes == 0) {
            res = VK_ERROR_INITIALIZATION_FAILED;
        } else {
            HostVkDescriptorPoolSize hps[16];
            if (!vk_guest_read(vm, gci.pPoolSizes, hps, sizeof(HostVkDescriptorPoolSize) * gci.poolSizeCount, pc)) {
                res = VK_ERROR_INITIALIZATION_FAILED;
            } else {
                HostVkDescriptorPoolCreateInfo hci;
                memset(&hci, 0, sizeof(hci));
                hci.sType = VK_STRUCTURE_TYPE_DESCRIPTOR_POOL_CREATE_INFO;
                hci.flags = gci.flags;
                hci.maxSets = gci.maxSets;
                hci.poolSizeCount = gci.poolSizeCount;
                hci.pPoolSizes = hps;
                HostVkDescriptorPool hdp = 0;
                res = g_vk.vkCreateDescriptorPool((HostVkDevice)(uintptr_t)de->host_handle, &hci, NULL, &hdp);
                if (res == VK_SUCCESS && hdp) {
                    uint64_t tok = vk_alloc_handle(VKH_DESC_POOL, a[0], 0, hdp);
                    if (tok == 0 || !vk_guest_write(vm, a[3], &tok, sizeof(tok), pc)) {
                        g_vk.vkDestroyDescriptorPool((HostVkDevice)(uintptr_t)de->host_handle, hdp, NULL);
                        if (tok) vk_free_handle(vk_lookup(tok, VKH_DESC_POOL, a[0]));
                        res = VK_ERROR_OUT_OF_HOST_MEMORY;
                    }
                }
            }
        }
    } else if (strcmp(sym, "vkDestroyDescriptorPool") == 0) {
        has_ret = 0;
        VkHandleEntry *de = vk_lookup(a[0], VKH_DEVICE, 0);
        VkHandleEntry *dpe = vk_lookup(a[1], VKH_DESC_POOL, a[0]);
        if (de && dpe) {
            /* Invalidate all descriptor sets allocated from this pool */
            for (uint32_t i = 0; i < VK_MAX_HANDLES; i++) {
                if (g_vk_handles[i].active && g_vk_handles[i].kind == VKH_DESC_SET
                    && g_vk_handles[i].aux_token == a[1]) {
                    vk_free_handle(&g_vk_handles[i]);
                }
            }
            g_vk.vkDestroyDescriptorPool((HostVkDevice)(uintptr_t)de->host_handle, dpe->host_handle, NULL);
            vk_free_handle(dpe);
        }
    } else if (strcmp(sym, "vkAllocateDescriptorSets") == 0) {
        VkHandleEntry *de = vk_lookup(a[0], VKH_DEVICE, 0);
        GuestVkDescriptorSetAllocateInfo gai;
        if (!de || a[2] == 0
            || !vk_guest_read(vm, a[1], &gai, sizeof(gai), pc)
            || gai.sType != VK_STRUCTURE_TYPE_DESCRIPTOR_SET_ALLOCATE_INFO
            || gai.pNext != 0
            || gai.descriptorSetCount == 0 || gai.descriptorSetCount > 16U
            || gai.pSetLayouts == 0) {
            res = VK_ERROR_INITIALIZATION_FAILED;
        } else {
            VkHandleEntry *dpe = vk_lookup(gai.descriptorPool, VKH_DESC_POOL, a[0]);
            uint64_t g_lays[16];
            HostVkDescriptorSetLayout h_lays[16];
            int ok = (dpe != NULL) && vk_guest_read(vm, gai.pSetLayouts, g_lays, sizeof(uint64_t) * gai.descriptorSetCount, pc);
            for (uint32_t i = 0; ok && i < gai.descriptorSetCount; i++) {
                VkHandleEntry *le = vk_lookup(g_lays[i], VKH_DESC_SET_LAYOUT, a[0]);
                if (!le) ok = 0;
                else h_lays[i] = le->host_handle;
            }
            if (!ok) {
                res = VK_ERROR_UNKNOWN;
            } else {
                HostVkDescriptorSetAllocateInfo hai;
                memset(&hai, 0, sizeof(hai));
                hai.sType = VK_STRUCTURE_TYPE_DESCRIPTOR_SET_ALLOCATE_INFO;
                hai.descriptorPool = dpe->host_handle;
                hai.descriptorSetCount = gai.descriptorSetCount;
                hai.pSetLayouts = h_lays;
                HostVkDescriptorSet hsets[16];
                memset(hsets, 0, sizeof(hsets));
                res = g_vk.vkAllocateDescriptorSets((HostVkDevice)(uintptr_t)de->host_handle, &hai, hsets);
                if (res == VK_SUCCESS) {
                    uint64_t gtoks[16];
                    int alloc_ok = 1;
                    for (uint32_t i = 0; i < gai.descriptorSetCount; i++) {
                        gtoks[i] = vk_alloc_handle(VKH_DESC_SET, a[0], gai.descriptorPool, hsets[i]);
                        if (gtoks[i] == 0) { alloc_ok = 0; break; }
                    }
                    if (!alloc_ok || !vk_guest_write(vm, a[2], gtoks, sizeof(uint64_t) * gai.descriptorSetCount, pc)) {
                        for (uint32_t i = 0; i < gai.descriptorSetCount; i++) {
                            if (gtoks[i]) vk_free_handle(vk_lookup(gtoks[i], VKH_DESC_SET, a[0]));
                        }
                        res = VK_ERROR_OUT_OF_HOST_MEMORY;
                    }
                }
            }
        }
    } else if (strcmp(sym, "vkUpdateDescriptorSets") == 0) {
        has_ret = 0;
        VkHandleEntry *de = vk_lookup(a[0], VKH_DEVICE, 0);
        uint32_t wcnt = (uint32_t)a[1];
        uint32_t ccnt = (uint32_t)a[3];
        if (!de || wcnt == 0 || wcnt > 32U || a[2] == 0 || ccnt != 0) {
            snprintf(detail, sizeof(detail), "REJECTED");
        } else {
            HostVkWriteDescriptorSet hw[32];
            HostVkDescriptorBufferInfo hbi[32][4];
            int ok = 1;
            for (uint32_t i = 0; i < wcnt; i++) {
                GuestVkWriteDescriptorSet gw;
                if (!vk_guest_read(vm, a[2] + (uint64_t)i * sizeof(gw), &gw, sizeof(gw), pc)
                    || gw.sType != VK_STRUCTURE_TYPE_WRITE_DESCRIPTOR_SET
                    || gw.pNext != 0
                    || gw.descriptorCount == 0 || gw.descriptorCount > 4U
                    || (gw.descriptorType != VK_DESCRIPTOR_TYPE_STORAGE_BUFFER
                        && gw.descriptorType != VK_DESCRIPTOR_TYPE_UNIFORM_BUFFER)
                    || gw.pBufferInfo == 0 || gw.pImageInfo != 0 || gw.pTexelBufferView != 0) {
                    ok = 0;
                    break;
                }
                VkHandleEntry *dse = vk_lookup(gw.dstSet, VKH_DESC_SET, a[0]);
                if (!dse) { ok = 0; break; }
                for (uint32_t j = 0; j < gw.descriptorCount; j++) {
                    GuestVkDescriptorBufferInfo gbi;
                    if (!vk_guest_read(vm, gw.pBufferInfo + (uint64_t)j * sizeof(gbi), &gbi, sizeof(gbi), pc)) {
                        ok = 0;
                        break;
                    }
                    VkHandleEntry *be = vk_lookup(gbi.buffer, VKH_BUFFER, a[0]);
                    if (!be) { ok = 0; break; }
                    if (gbi.offset > be->alloc_size) { ok = 0; break; }
                    if (gbi.range != VK_WHOLE_SIZE) {
                        if (gbi.range == 0 || gbi.range > (be->alloc_size - gbi.offset)) {
                            ok = 0;
                            break;
                        }
                    }
                    hbi[i][j].buffer = be->host_handle;
                    hbi[i][j].offset = gbi.offset;
                    hbi[i][j].range = gbi.range;
                }
                if (!ok) break;
                memset(&hw[i], 0, sizeof(hw[i]));
                hw[i].sType = VK_STRUCTURE_TYPE_WRITE_DESCRIPTOR_SET;
                hw[i].dstSet = dse->host_handle;
                hw[i].dstBinding = gw.dstBinding;
                hw[i].dstArrayElement = gw.dstArrayElement;
                hw[i].descriptorCount = gw.descriptorCount;
                hw[i].descriptorType = gw.descriptorType;
                hw[i].pBufferInfo = hbi[i];
            }
            if (ok) {
                g_vk.vkUpdateDescriptorSets((HostVkDevice)(uintptr_t)de->host_handle, wcnt, hw, 0, NULL);
            } else {
                snprintf(detail, sizeof(detail), "REJECTED");
            }
        }
    } else if (strcmp(sym, "vkCmdBindPipeline") == 0) {
        has_ret = 0;
        VkHandleEntry *ce = vk_lookup(a[0], VKH_CMDBUF, 0);
        VkHandleEntry *pe = ce ? vk_lookup(a[2], VKH_PIPELINE, ce->parent_token) : NULL;
        if (ce && pe && (uint32_t)a[1] == VK_PIPELINE_BIND_POINT_COMPUTE) {
            g_vk.vkCmdBindPipeline((HostVkCommandBuffer)(uintptr_t)ce->host_handle, (uint32_t)a[1], pe->host_handle);
        } else {
            snprintf(detail, sizeof(detail), "REJECTED");
        }
    } else if (strcmp(sym, "vkCmdBindDescriptorSets") == 0) {
        has_ret = 0;
        /* (commandBuffer, pipelineBindPoint, layout, firstSet, descriptorSetCount, pDescriptorSets, dynamicOffsetCount, pDynamicOffsets) */
        VkHandleEntry *ce = vk_lookup(a[0], VKH_CMDBUF, 0);
        VkHandleEntry *ple = ce ? vk_lookup(a[2], VKH_PIPELINE_LAYOUT, ce->parent_token) : NULL;
        uint32_t scnt = (uint32_t)a[4];
        uint32_t dcnt = (uint32_t)a[6];
        if (!ce || !ple || (uint32_t)a[1] != VK_PIPELINE_BIND_POINT_COMPUTE
            || scnt == 0 || scnt > 8U || a[5] == 0 || dcnt != 0) {
            snprintf(detail, sizeof(detail), "REJECTED");
        } else {
            uint64_t gtoks[8];
            HostVkDescriptorSet hsets[8];
            int ok = vk_guest_read(vm, a[5], gtoks, sizeof(uint64_t) * scnt, pc);
            for (uint32_t i = 0; ok && i < scnt; i++) {
                VkHandleEntry *dse = vk_lookup(gtoks[i], VKH_DESC_SET, ce->parent_token);
                if (!dse) ok = 0;
                else hsets[i] = dse->host_handle;
            }
            if (ok) {
                g_vk.vkCmdBindDescriptorSets((HostVkCommandBuffer)(uintptr_t)ce->host_handle,
                                             (uint32_t)a[1], ple->host_handle,
                                             (uint32_t)a[3], scnt, hsets, 0, NULL);
            } else {
                snprintf(detail, sizeof(detail), "REJECTED");
            }
        }
    } else if (strcmp(sym, "vkCmdDispatch") == 0) {
        has_ret = 0;
        VkHandleEntry *ce = vk_lookup(a[0], VKH_CMDBUF, 0);
        uint32_t gx = (uint32_t)a[1], gy = (uint32_t)a[2], gz = (uint32_t)a[3];
        if (ce && gx > 0 && gy > 0 && gz > 0 && gx <= 65535U && gy <= 65535U && gz <= 65535U) {
            g_vk.vkCmdDispatch((HostVkCommandBuffer)(uintptr_t)ce->host_handle, gx, gy, gz);
        } else {
            snprintf(detail, sizeof(detail), "REJECTED");
        }
    } else {
        handled = 0;
    }

    pthread_mutex_unlock(&g_vk_lock);
    if (!handled) return 0;

    vk_trace_log(sym, has_ret ? res : 0, detail);
    vk_finish_return(vm, abi, pc, (uint64_t)(int64_t)res, has_ret, next_pc_out);
    return 1;
}
