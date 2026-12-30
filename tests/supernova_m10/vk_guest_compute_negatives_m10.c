/* Operation Supernova M10 — WS2 SPECTRA Compute Negative Controls (AArch64 guest ELF).
 * Tests fail-closed enforcement on nested arrays/pointers, SPIR-V validation,
 * device-owned typed generation handles, descriptor buffer ranges, stale handles after
 * pool/module destruction, cross-device handle isolation, and copy-out failure teardown.
 */
#include <stdint.h>
#include <stddef.h>
#include "compute_transform_spv.h"

static inline long sys_write(int fd, const void *buf, size_t len) {
    long ret;
    register long x0 __asm__("x0") = fd;
    register long x1 __asm__("x1") = (long)buf;
    register long x2 __asm__("x2") = (long)len;
    register long x8 __asm__("x8") = 64;
    __asm__ volatile("svc #0" : "+r"(x0) : "r"(x1), "r"(x2), "r"(x8) : "memory");
    ret = x0;
    return ret;
}

static inline void sys_exit_group(int code) {
    register long x0 __asm__("x0") = code;
    register long x8 __asm__("x8") = 94;
    __asm__ volatile("svc #0" :: "r"(x0), "r"(x8) : "memory");
    for (;;) {}
}

static void mem_zero(void *dst, size_t n) {
    uint8_t *p = (uint8_t *)dst;
    for (size_t i = 0; i < n; i++) p[i] = 0;
}

static void put_str(const char *s) { size_t n = 0; while (s[n]) n++; sys_write(1, s, n); }
static void put_dec(int64_t v) {
    char buf[32]; int pos = 31; buf[pos] = '\0';
    uint64_t uv = v < 0 ? (put_str("-"), (uint64_t)(-v)) : (uint64_t)v;
    if (uv == 0) buf[--pos] = '0';
    else while (uv > 0 && pos > 0) { buf[--pos] = (char)('0' + (uv % 10)); uv /= 10; }
    put_str(buf + pos);
}

typedef int32_t VkResult;
typedef uint32_t VkFlags;
typedef uint32_t VkStructureType;
typedef uint64_t VkDeviceSize;
typedef void *VkInstance;
typedef void *VkPhysicalDevice;
typedef void *VkDevice;
typedef uint64_t VkBuffer;
typedef uint64_t VkShaderModule;
typedef uint64_t VkDescriptorSetLayout;
typedef uint64_t VkPipelineLayout;
typedef uint64_t VkPipeline;
typedef uint64_t VkPipelineCache;
typedef uint64_t VkDescriptorPool;
typedef uint64_t VkDescriptorSet;

typedef struct { VkStructureType sType; const void *pNext; VkFlags flags; const void *pApplicationInfo; uint32_t a; const void *b; uint32_t c; const void *d; } VkInstanceCreateInfo;
typedef struct { VkStructureType sType; const void *pNext; VkFlags flags; uint32_t qfi; uint32_t qc; const float *qp; } VkDeviceQueueCreateInfo;
typedef struct { VkStructureType sType; const void *pNext; VkFlags flags; uint32_t qcic; const VkDeviceQueueCreateInfo *qci; uint32_t a; const void *b; uint32_t c; const void *d; const void *e; } VkDeviceCreateInfo;
typedef struct { VkStructureType sType; const void *pNext; VkFlags flags; VkDeviceSize size; VkFlags usage; uint32_t sm; uint32_t qfc; const uint32_t *qfi; } VkBufferCreateInfo;
typedef struct { VkStructureType sType; const void *pNext; VkFlags flags; size_t codeSize; const uint32_t *pCode; } VkShaderModuleCreateInfo;
typedef struct { uint32_t binding; uint32_t type; uint32_t count; VkFlags stages; const void *samplers; } VkDescriptorSetLayoutBinding;
typedef struct { VkStructureType sType; const void *pNext; VkFlags flags; uint32_t bindingCount; const VkDescriptorSetLayoutBinding *pBindings; } VkDescriptorSetLayoutCreateInfo;
typedef struct { VkStructureType sType; const void *pNext; VkFlags flags; uint32_t setLayoutCount; const VkDescriptorSetLayout *pSetLayouts; uint32_t pcr; const void *pPcr; } VkPipelineLayoutCreateInfo;
typedef struct { VkStructureType sType; const void *pNext; VkFlags flags; VkFlags stage; VkShaderModule module; const char *pName; const void *pSpec; } VkPipelineShaderStageCreateInfo;
typedef struct { VkStructureType sType; const void *pNext; VkFlags flags; VkPipelineShaderStageCreateInfo stage; VkPipelineLayout layout; VkPipeline baseH; int32_t baseI; } VkComputePipelineCreateInfo;
typedef struct { uint32_t type; uint32_t count; } VkDescriptorPoolSize;
typedef struct { VkStructureType sType; const void *pNext; VkFlags flags; uint32_t maxSets; uint32_t poolSizeCount; const VkDescriptorPoolSize *pPoolSizes; } VkDescriptorPoolCreateInfo;
typedef struct { VkStructureType sType; const void *pNext; VkDescriptorPool pool; uint32_t count; const VkDescriptorSetLayout *pLayouts; } VkDescriptorSetAllocateInfo;
typedef struct { VkBuffer buffer; VkDeviceSize offset; VkDeviceSize range; } VkDescriptorBufferInfo;
typedef struct { VkStructureType sType; const void *pNext; VkDescriptorSet dstSet; uint32_t dstBinding; uint32_t dstArr; uint32_t count; uint32_t type; const void *pImg; const VkDescriptorBufferInfo *pBuf; const void *pTex; } VkWriteDescriptorSet;

extern VkResult vkCreateInstance(const VkInstanceCreateInfo*, const void*, VkInstance*);
extern void     vkDestroyInstance(VkInstance, const void*);
extern VkResult vkEnumeratePhysicalDevices(VkInstance, uint32_t*, VkPhysicalDevice*);
extern VkResult vkCreateDevice(VkPhysicalDevice, const VkDeviceCreateInfo*, const void*, VkDevice*);
extern void     vkDestroyDevice(VkDevice, const void*);
extern VkResult vkCreateBuffer(VkDevice, const VkBufferCreateInfo*, const void*, VkBuffer*);
extern void     vkDestroyBuffer(VkDevice, VkBuffer, const void*);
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

static int g_failures = 0;
static void check_neg(const char *name, VkResult rc) {
    put_str("NEG_COMPUTE "); put_str(name); put_str(" rc="); put_dec(rc);
    if (rc < 0) { put_str(" PASS_FAIL_CLOSED\n"); }
    else { put_str(" FAIL_ACCEPTED\n"); g_failures++; }
}

void _start(void) {
    VkInstanceCreateInfo ici; mem_zero(&ici, sizeof(ici)); ici.sType = 1U;
    VkInstance inst = NULL;
    if (vkCreateInstance(&ici, NULL, &inst) != 0) sys_exit_group(1);

    uint32_t pc = 1; VkPhysicalDevice pdev = NULL;
    if (vkEnumeratePhysicalDevices(inst, &pc, &pdev) != 0) sys_exit_group(2);

    float prio = 1.0f;
    VkDeviceQueueCreateInfo qci; mem_zero(&qci, sizeof(qci)); qci.sType = 2U; qci.qc = 1; qci.qp = &prio;
    VkDeviceCreateInfo dci; mem_zero(&dci, sizeof(dci)); dci.sType = 3U; dci.qcic = 1; dci.qci = &qci;
    VkDevice dev1 = NULL, dev2 = NULL;
    if (vkCreateDevice(pdev, &dci, NULL, &dev1) != 0) sys_exit_group(3);
    if (vkCreateDevice(pdev, &dci, NULL, &dev2) != 0) sys_exit_group(4);

    /* 1. Invalid SPIR-V magic */
    uint32_t bad_spv[8] = { 0xdeadbeefU, 0, 0, 0, 0, 0, 0, 0 };
    VkShaderModuleCreateInfo smci; mem_zero(&smci, sizeof(smci));
    smci.sType = 16U; smci.codeSize = sizeof(bad_spv); smci.pCode = bad_spv;
    VkShaderModule sm_bad = 0;
    check_neg("bad_spirv_magic", vkCreateShaderModule(dev1, &smci, NULL, &sm_bad));

    /* 2. Unaligned SPIR-V codeSize */
    smci.codeSize = 21; smci.pCode = k_compute_transform_spv_words;
    check_neg("unaligned_spirv_size", vkCreateShaderModule(dev1, &smci, NULL, &sm_bad));

    /* 3. Nested invalid pointer in pBindings */
    VkDescriptorSetLayoutCreateInfo dslci; mem_zero(&dslci, sizeof(dslci));
    dslci.sType = 32U; dslci.bindingCount = 1; dslci.pBindings = (const VkDescriptorSetLayoutBinding *)0x1234ULL;
    VkDescriptorSetLayout dsl_bad = 0;
    check_neg("invalid_nested_pBindings", vkCreateDescriptorSetLayout(dev1, &dslci, NULL, &dsl_bad));

    /* Create valid shader module, DSL, pipeline layout on dev1 */
    smci.codeSize = K_COMPUTE_TRANSFORM_SPV_BYTES; smci.pCode = k_compute_transform_spv_words;
    VkShaderModule sm1 = 0;
    if (vkCreateShaderModule(dev1, &smci, NULL, &sm1) != 0) sys_exit_group(5);

    VkDescriptorSetLayoutBinding b0 = { 0, 7U, 1U, 0x20U, NULL };
    dslci.bindingCount = 1; dslci.pBindings = &b0;
    VkDescriptorSetLayout dsl1 = 0;
    if (vkCreateDescriptorSetLayout(dev1, &dslci, NULL, &dsl1) != 0) sys_exit_group(6);

    VkPipelineLayoutCreateInfo plci; mem_zero(&plci, sizeof(plci));
    plci.sType = 30U; plci.setLayoutCount = 1; plci.pSetLayouts = &dsl1;
    VkPipelineLayout pl1 = 0;
    if (vkCreatePipelineLayout(dev1, &plci, NULL, &pl1) != 0) sys_exit_group(7);

    /* 4. Cross-device handle: use dev1's dsl1 on dev2 */
    VkPipelineLayout pl_cross = 0;
    check_neg("cross_device_dsl", vkCreatePipelineLayout(dev2, &plci, NULL, &pl_cross));

    /* 5. Wrong-type handle: pass pl1 as shader module in vkCreateComputePipelines */
    VkComputePipelineCreateInfo cpci; mem_zero(&cpci, sizeof(cpci));
    cpci.sType = 29U; cpci.stage.sType = 18U; cpci.stage.stage = 0x20U;
    cpci.stage.module = pl1; /* wrong type! */
    cpci.stage.pName = "main"; cpci.layout = pl1; cpci.baseI = -1;
    VkPipeline pip_bad = 0;
    check_neg("wrong_type_shader_module", vkCreateComputePipelines(dev1, 0, 1, &cpci, NULL, &pip_bad));

    /* 6. Stale destroyed shader module */
    vkDestroyShaderModule(dev1, sm1, NULL);
    cpci.stage.module = sm1;
    check_neg("stale_destroyed_shader_module", vkCreateComputePipelines(dev1, 0, 1, &cpci, NULL, &pip_bad));

    /* 7. Copy-out failure teardown on valid shader module */
    check_neg("copyout_fail_shader_teardown", vkCreateShaderModule(dev1, &smci, NULL, (VkShaderModule *)0x1000ULL));

    /* 8. Descriptor pool destroy invalidates child descriptor set + out-of-range buffer descriptor rejected */
    VkDescriptorPoolSize ps = { 7U, 2U };
    VkDescriptorPoolCreateInfo dpci; mem_zero(&dpci, sizeof(dpci));
    dpci.sType = 33U; dpci.maxSets = 1; dpci.poolSizeCount = 1; dpci.pPoolSizes = &ps;
    VkDescriptorPool dp1 = 0;
    if (vkCreateDescriptorPool(dev1, &dpci, NULL, &dp1) != 0) sys_exit_group(8);

    VkDescriptorSetAllocateInfo dsai; mem_zero(&dsai, sizeof(dsai));
    dsai.sType = 34U; dsai.pool = dp1; dsai.count = 1; dsai.pLayouts = &dsl1;
    VkDescriptorSet ds1 = 0;
    if (vkAllocateDescriptorSets(dev1, &dsai, &ds1) != 0) sys_exit_group(9);

    VkBufferCreateInfo bci; mem_zero(&bci, sizeof(bci));
    bci.sType = 12U; bci.size = 256; bci.usage = 0x20U;
    VkBuffer buf1 = 0;
    if (vkCreateBuffer(dev1, &bci, NULL, &buf1) != 0) sys_exit_group(10);

    /* Out-of-range descriptor buffer update (offset=128, range=256 > size=256) -> rejected in trace, no crash */
    VkDescriptorBufferInfo oob_bi = { buf1, 128, 256 };
    VkWriteDescriptorSet w; mem_zero(&w, sizeof(w));
    w.sType = 35U; w.dstSet = ds1; w.dstBinding = 0; w.count = 1; w.type = 7U; w.pBuf = &oob_bi;
    vkUpdateDescriptorSets(dev1, 1, &w, 0, NULL);

    /* Destroy pool -> ds1 becomes stale -> update rejected in trace, no crash */
    vkDestroyDescriptorPool(dev1, dp1, NULL);
    VkDescriptorBufferInfo ok_bi = { buf1, 0, 256 };
    w.pBuf = &ok_bi;
    vkUpdateDescriptorSets(dev1, 1, &w, 0, NULL);

    /* Post-negative clean create still succeeds (no leaked/corrupted handle table) */
    VkShaderModule sm_post = 0;
    if (vkCreateShaderModule(dev1, &smci, NULL, &sm_post) != 0) {
        put_str("POST_NEG_CREATE FAIL\n");
        g_failures++;
    } else {
        put_str("POST_NEG_CREATE PASS\n");
        vkDestroyShaderModule(dev1, sm_post, NULL);
    }

    vkDestroyBuffer(dev1, buf1, NULL);
    vkDestroyPipelineLayout(dev1, pl1, NULL);
    vkDestroyDescriptorSetLayout(dev1, dsl1, NULL);
    vkDestroyDevice(dev2, NULL);
    vkDestroyDevice(dev1, NULL);
    vkDestroyInstance(inst, NULL);

    put_str("NEG_COMPUTE_SUMMARY failures="); put_dec(g_failures); put_str("\n");
    sys_exit_group(g_failures == 0 ? 0 : 1);
}
