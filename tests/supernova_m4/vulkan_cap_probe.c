#include <dlfcn.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

int main(void) {
    void *h = dlopen("libvulkan.so.1", RTLD_LAZY | RTLD_LOCAL);
    if (!h) h = dlopen("libvulkan.so", RTLD_LAZY | RTLD_LOCAL);
    if (!h) {
        printf("{\"vulkan_loaded\":false,\"error\":\"libvulkan not found\"}\n");
        return 1;
    }
    typedef int32_t (*PFN_vkCreateInstance)(const void *, const void *, void **);
    typedef void (*PFN_vkDestroyInstance)(void *, const void *);
    typedef int32_t (*PFN_vkEnumeratePhysicalDevices)(void *, uint32_t *, void **);
    typedef void (*PFN_vkGetPhysicalDeviceProperties)(void *, void *);
    typedef int32_t (*PFN_vkEnumerateDeviceExtensionProperties)(void *, const char *, uint32_t *, void *);
    PFN_vkCreateInstance pCreate = (PFN_vkCreateInstance)dlsym(h, "vkCreateInstance");
    PFN_vkDestroyInstance pDestroy = (PFN_vkDestroyInstance)dlsym(h, "vkDestroyInstance");
    PFN_vkEnumeratePhysicalDevices pEnumDev = (PFN_vkEnumeratePhysicalDevices)dlsym(h, "vkEnumeratePhysicalDevices");
    PFN_vkGetPhysicalDeviceProperties pGetProps = (PFN_vkGetPhysicalDeviceProperties)dlsym(h, "vkGetPhysicalDeviceProperties");
    PFN_vkEnumerateDeviceExtensionProperties pEnumExt = (PFN_vkEnumerateDeviceExtensionProperties)dlsym(h, "vkEnumerateDeviceExtensionProperties");

    struct { uint32_t sType; uint32_t _p0; const void *pNext; const char *appName; uint32_t appVer; const char *engName; uint32_t engVer; uint32_t apiVer; } app_info;
    memset(&app_info, 0, sizeof(app_info));
    app_info.sType = 0; app_info.appName = "CanopusSpectraProbe"; app_info.engName = "Canopus"; app_info.apiVer = (1U << 22) | (1U << 12);
    struct { uint32_t sType; uint32_t _p0; const void *pNext; uint32_t flags; uint32_t _p1; const void *pAppInfo; uint32_t nLayers; uint32_t _p2; const char *const *ppLayers; uint32_t nExt; uint32_t _p3; const char *const *ppExt; } ci;
    memset(&ci, 0, sizeof(ci));
    ci.sType = 1; ci.pAppInfo = &app_info;
    void *inst = NULL;
    int32_t rc = pCreate(&ci, NULL, &inst);
    if (rc != 0 || !inst) {
        printf("{\"vulkan_loaded\":true,\"vkCreateInstance_rc\":%d}\n", rc);
        return 2;
    }
    uint32_t cnt = 0;
    pEnumDev(inst, &cnt, NULL);
    void *devs[8];
    if (cnt > 8) cnt = 8;
    pEnumDev(inst, &cnt, devs);
    uint8_t props[1024];
    memset(props, 0, sizeof(props));
    pGetProps(devs[0], props);
    uint32_t api_ver = 0, dev_type = 0;
    memcpy(&api_ver, props, 4);
    memcpy(&dev_type, props + 16, 4);
    const char *dev_name = (const char *)(props + 20);
    uint32_t ext_cnt = 0;
    pEnumExt(devs[0], NULL, &ext_cnt, NULL);
    uint8_t *exts = (uint8_t *)calloc(ext_cnt, 260U);
    pEnumExt(devs[0], NULL, &ext_cnt, exts);
    static const char *const req[] = {
        "VK_KHR_swapchain", "VK_KHR_maintenance1", "VK_KHR_maintenance2",
        "VK_KHR_maintenance3", "VK_KHR_dedicated_allocation",
        "VK_KHR_get_memory_requirements2", "VK_KHR_bind_memory2",
        "VK_KHR_descriptor_update_template", "VK_KHR_sampler_ycbcr_conversion", NULL
    };
    int hits = 0;
    for (int r = 0; req[r]; r++) {
        for (uint32_t e = 0; e < ext_cnt; e++) {
            if (strcmp((const char *)(exts + (size_t)e * 260U), req[r]) == 0) { hits++; break; }
        }
    }
    printf("{\"vulkan_loaded\":true,\"device_name\":\"%s\",\"device_type\":%u,\"api_version\":\"%u.%u.%u\",\"total_device_extensions\":%u,\"vk11_required_present\":%d,\"vk11_required_total\":9}\n",
        dev_name, dev_type, api_ver >> 22, (api_ver >> 12) & 0x3ff, api_ver & 0xfff, ext_cnt, hits);
    free(exts);
    pDestroy(inst, NULL);
    return 0;
}
