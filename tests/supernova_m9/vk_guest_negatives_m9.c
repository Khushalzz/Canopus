/* Fail-closed negative controls for AArch64 guest -> x86-64 Vulkan bridge.
 * Verifies:
 *   1. Invalid guest pointer -> fail closed
 *   2. Non-NULL pNext -> fail closed
 *   3. Wrong sType -> fail closed
 *   4. Excessive count -> fail closed
 *   5. Wrong-type handle (VkBuffer passed as VkFence) -> fail closed
 *   6. Cross-device handle (VkBuffer from device1 bound on device2) -> fail closed
 *   7. Stale/destroyed handle (destroyed VkFence passed to vkWaitForFences) -> fail closed
 *   8. Failed copy-out cleanup (invalid guest pBuffer out-pointer in vkCreateBuffer) -> fail closed, no leak
 */
#include <stdint.h>
#include <stddef.h>

static long sys_write(int fd, const void *buf, size_t len) {
    register long x0 __asm__("x0") = fd;
    register long x1 __asm__("x1") = (long)buf;
    register long x2 __asm__("x2") = (long)len;
    register long x8 __asm__("x8") = 64;
    __asm__ volatile("svc #0" : "+r"(x0) : "r"(x1), "r"(x2), "r"(x8) : "memory");
    return x0;
}

static void __attribute__((noreturn)) sys_exit_group(int code) {
    register long x0 __asm__("x0") = code;
    register long x8 __asm__("x8") = 94;
    __asm__ volatile("svc #0" :: "r"(x0), "r"(x8));
    __builtin_unreachable();
}

static void put_str(const char *s) {
    size_t n = 0;
    while (s[n]) n++;
    if (n) (void)sys_write(1, s, n);
}

static void put_dec(int64_t v) {
    char buf[32];
    int pos = 0;
    if (v < 0) { (void)sys_write(1, "-", 1); v = -v; }
    if (v == 0) { (void)sys_write(1, "0", 1); return; }
    while (v > 0 && pos < 31) { buf[pos++] = (char)('0' + (v % 10)); v /= 10; }
    for (int i = 0; i < pos / 2; i++) { char t = buf[i]; buf[i] = buf[pos - 1 - i]; buf[pos - 1 - i] = t; }
    (void)sys_write(1, buf, (size_t)pos);
}

static void mem_zero(void *p, size_t n) {
    uint8_t *b = (uint8_t *)p;
    for (size_t i = 0; i < n; i++) b[i] = 0;
}

typedef int32_t VkResult;
typedef uint32_t VkFlags;
typedef uint64_t VkDeviceSize;
typedef uint64_t VkHandle;

typedef struct { uint32_t sType; const void *pNext; VkFlags flags; const void *pApp; uint32_t lcnt; const void *pl; uint32_t ecnt; const void *pe; } VkInstanceCreateInfo;
typedef struct { uint32_t sType; const void *pNext; VkFlags flags; uint32_t qfi; uint32_t qcnt; const float *pprio; } VkDeviceQueueCreateInfo;
typedef struct { uint32_t sType; const void *pNext; VkFlags flags; uint32_t qci_cnt; const VkDeviceQueueCreateInfo *pqci; uint32_t lcnt; const void *pl; uint32_t ecnt; const void *pe; const void *pfeat; } VkDeviceCreateInfo;
typedef struct { uint32_t sType; const void *pNext; VkFlags flags; VkDeviceSize size; VkFlags usage; uint32_t sharingMode; uint32_t qfi_cnt; const uint32_t *pqfi; } VkBufferCreateInfo;
typedef struct { uint32_t sType; const void *pNext; VkFlags flags; } VkFenceCreateInfo;

extern VkResult vkCreateInstance(const VkInstanceCreateInfo *, const void *, VkHandle *);
extern void vkDestroyInstance(VkHandle, const void *);
extern VkResult vkEnumeratePhysicalDevices(VkHandle, uint32_t *, VkHandle *);
extern VkResult vkCreateDevice(VkHandle, const VkDeviceCreateInfo *, const void *, VkHandle *);
extern void vkDestroyDevice(VkHandle, const void *);
extern VkResult vkCreateBuffer(VkHandle, const VkBufferCreateInfo *, const void *, VkHandle *);
extern void vkDestroyBuffer(VkHandle, VkHandle, const void *);
extern VkResult vkBindBufferMemory(VkHandle, VkHandle, VkHandle, VkDeviceSize);
extern VkResult vkCreateFence(VkHandle, const VkFenceCreateInfo *, const void *, VkHandle *);
extern void vkDestroyFence(VkHandle, VkHandle, const void *);
extern VkResult vkWaitForFences(VkHandle, uint32_t, const VkHandle *, uint32_t, uint64_t);

static int failures = 0;

static void check_neg(const char *name, VkResult rc) {
    put_str("NEG ");
    put_str(name);
    put_str(" rc=");
    put_dec(rc);
    if (rc < 0) {
        put_str(" PASS_FAIL_CLOSED\n");
    } else {
        put_str(" FAIL_EXPECTED_ERROR\n");
        failures++;
    }
}

void _start(void) {
    VkHandle inst = 0;

    /* 1. Invalid guest pointer */
    VkResult rc = vkCreateInstance((const VkInstanceCreateInfo *)(uintptr_t)0xdeadbeef0000ULL, NULL, &inst);
    check_neg("invalid_guest_ptr", rc);

    /* 2. Non-NULL pNext */
    VkInstanceCreateInfo ici;
    mem_zero(&ici, sizeof(ici));
    ici.sType = 1;
    ici.pNext = (const void *)(uintptr_t)0x1234ULL;
    rc = vkCreateInstance(&ici, NULL, &inst);
    check_neg("non_null_pnext", rc);

    /* Create valid instance + 2 devices for handle-safety tests */
    ici.pNext = NULL;
    rc = vkCreateInstance(&ici, NULL, &inst);
    if (rc != 0) sys_exit_group(10);

    uint32_t pd_cnt = 1;
    VkHandle phys = 0;
    rc = vkEnumeratePhysicalDevices(inst, &pd_cnt, &phys);
    if (rc != 0 || pd_cnt == 0) sys_exit_group(11);

    /* 3. Excessive queueCreateInfoCount */
    float prio = 1.0f;
    VkDeviceQueueCreateInfo dqci;
    mem_zero(&dqci, sizeof(dqci));
    dqci.sType = 2;
    dqci.qfi = 0;
    dqci.qcnt = 1;
    dqci.pprio = &prio;

    VkDeviceCreateInfo dci;
    mem_zero(&dci, sizeof(dci));
    dci.sType = 3;
    dci.qci_cnt = 0x7fffffffU;
    dci.pqci = &dqci;
    VkHandle bad_dev = 0;
    rc = vkCreateDevice(phys, &dci, NULL, &bad_dev);
    check_neg("excessive_count", rc);

    dci.qci_cnt = 1;
    VkHandle dev1 = 0, dev2 = 0;
    if (vkCreateDevice(phys, &dci, NULL, &dev1) != 0) sys_exit_group(12);
    if (vkCreateDevice(phys, &dci, NULL, &dev2) != 0) sys_exit_group(13);

    /* 4. Wrong sType */
    VkBufferCreateInfo bci;
    mem_zero(&bci, sizeof(bci));
    bci.sType = 999999U;
    bci.size = 256;
    bci.usage = 2;
    VkHandle buf1 = 0;
    rc = vkCreateBuffer(dev1, &bci, NULL, &buf1);
    check_neg("wrong_stype", rc);

    /* Create valid buffer on dev1 */
    bci.sType = 12;
    if (vkCreateBuffer(dev1, &bci, NULL, &buf1) != 0) sys_exit_group(14);

    /* 5. Wrong-type handle (VkBuffer passed as VkFence) */
    rc = vkWaitForFences(dev1, 1, &buf1, 1, 1000);
    check_neg("wrong_type_handle", rc);

    /* 6. Cross-device handle (buf1 belongs to dev1, passed with dev2) */
    rc = vkBindBufferMemory(dev2, buf1, buf1, 0);
    check_neg("cross_device_handle", rc);

    /* 7. Stale/destroyed handle */
    VkFenceCreateInfo fci;
    mem_zero(&fci, sizeof(fci));
    fci.sType = 8;
    VkHandle fence = 0;
    if (vkCreateFence(dev1, &fci, NULL, &fence) != 0) sys_exit_group(15);
    vkDestroyFence(dev1, fence, NULL);
    rc = vkWaitForFences(dev1, 1, &fence, 1, 1000);
    check_neg("stale_destroyed_handle", rc);

    /* 8. Failed host-call copy-out cleanup (invalid guest out pointer) */
    rc = vkCreateBuffer(dev1, &bci, NULL, (VkHandle *)(uintptr_t)0xdeadbeef0000ULL);
    check_neg("failed_copyout_cleanup", rc);

    /* Verify valid buffer creation still works after failed cleanup */
    VkHandle buf_ok = 0;
    rc = vkCreateBuffer(dev1, &bci, NULL, &buf_ok);
    if (rc != 0 || buf_ok == 0) {
        put_str("POST_NEG_CREATE FAIL\n");
        failures++;
    } else {
        put_str("POST_NEG_CREATE PASS\n");
        vkDestroyBuffer(dev1, buf_ok, NULL);
    }

    vkDestroyBuffer(dev1, buf1, NULL);
    vkDestroyDevice(dev2, NULL);
    vkDestroyDevice(dev1, NULL);
    vkDestroyInstance(inst, NULL);
    put_str("NEG_SUMMARY failures=");
    put_dec(failures);
    put_str("\n");
    sys_exit_group(failures == 0 ? 0 : 1);
}
