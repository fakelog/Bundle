#include <assert.h>
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <sys/ioctl.h>
#include <xf86drm.h>
#include <ctype.h>
#include <EGL/egl.h>
#include <EGL/eglext.h>
#include <GL/gl.h>
#include <vulkan/vulkan.h>

// Exercise the selected queue and check its output, not just the ICD loader.
static void check_transfer(VkPhysicalDevice physical, VkDevice device, uint32_t family) {
    VkBufferCreateInfo info = {
        .sType = VK_STRUCTURE_TYPE_BUFFER_CREATE_INFO,
        .size = sizeof(uint32_t), .usage = VK_BUFFER_USAGE_TRANSFER_DST_BIT
    };
    VkBuffer buffer;
    assert(vkCreateBuffer(device, &info, NULL, &buffer) == VK_SUCCESS);
    VkMemoryRequirements req;
    vkGetBufferMemoryRequirements(device, buffer, &req);
    VkPhysicalDeviceMemoryProperties props;
    vkGetPhysicalDeviceMemoryProperties(physical, &props);
    VkMemoryPropertyFlags flags = VK_MEMORY_PROPERTY_HOST_VISIBLE_BIT |
                                  VK_MEMORY_PROPERTY_HOST_COHERENT_BIT;
    uint32_t i = 0;
    for (; i < props.memoryTypeCount; ++i) {
        if ((req.memoryTypeBits & (1u << i)) &&
            (props.memoryTypes[i].propertyFlags & flags) == flags) break;
    }
    assert(i < props.memoryTypeCount);
    VkMemoryAllocateInfo alloc = {
        .sType = VK_STRUCTURE_TYPE_MEMORY_ALLOCATE_INFO,
        .allocationSize = req.size, .memoryTypeIndex = i
    };
    VkDeviceMemory memory;
    assert(vkAllocateMemory(device, &alloc, NULL, &memory) == VK_SUCCESS);
    assert(vkBindBufferMemory(device, buffer, memory, 0) == VK_SUCCESS);
    VkCommandPoolCreateInfo pool_info = {
        .sType = VK_STRUCTURE_TYPE_COMMAND_POOL_CREATE_INFO, .queueFamilyIndex = family
    };
    VkCommandPool pool;
    assert(vkCreateCommandPool(device, &pool_info, NULL, &pool) == VK_SUCCESS);
    VkCommandBufferAllocateInfo commands = {
        .sType = VK_STRUCTURE_TYPE_COMMAND_BUFFER_ALLOCATE_INFO,
        .commandPool = pool, .commandBufferCount = 1
    };
    VkCommandBuffer cmd;
    assert(vkAllocateCommandBuffers(device, &commands, &cmd) == VK_SUCCESS);
    VkCommandBufferBeginInfo begin = {.sType = VK_STRUCTURE_TYPE_COMMAND_BUFFER_BEGIN_INFO};
    assert(vkBeginCommandBuffer(cmd, &begin) == VK_SUCCESS);
    vkCmdFillBuffer(cmd, buffer, 0, VK_WHOLE_SIZE, 0x12345678);
    VkMemoryBarrier barrier = {
        .sType = VK_STRUCTURE_TYPE_MEMORY_BARRIER,
        .srcAccessMask = VK_ACCESS_TRANSFER_WRITE_BIT, .dstAccessMask = VK_ACCESS_HOST_READ_BIT
    };
    vkCmdPipelineBarrier(cmd, VK_PIPELINE_STAGE_TRANSFER_BIT, VK_PIPELINE_STAGE_HOST_BIT,
                         0, 1, &barrier, 0, NULL, 0, NULL);
    assert(vkEndCommandBuffer(cmd) == VK_SUCCESS);
    VkQueue queue;
    vkGetDeviceQueue(device, family, 0, &queue);
    VkSubmitInfo submit = {
        .sType = VK_STRUCTURE_TYPE_SUBMIT_INFO, .commandBufferCount = 1, .pCommandBuffers = &cmd
    };
    assert(vkQueueSubmit(queue, 1, &submit, VK_NULL_HANDLE) == VK_SUCCESS);
    assert(vkQueueWaitIdle(queue) == VK_SUCCESS);
    void *mapped;
    assert(vkMapMemory(device, memory, 0, VK_WHOLE_SIZE, 0, &mapped) == VK_SUCCESS);
    assert(*(uint32_t *)mapped == 0x12345678);
    vkUnmapMemory(device, memory);
    vkDestroyCommandPool(device, pool, NULL);
    vkDestroyBuffer(device, buffer, NULL);
    vkFreeMemory(device, memory, NULL);
    puts("Vulkan transfer OK");
}

static void check_vulkan(void) {
    VkInstanceCreateInfo info = {.sType = VK_STRUCTURE_TYPE_INSTANCE_CREATE_INFO};
    VkInstance instance;
    assert(vkCreateInstance(&info, NULL, &instance) == VK_SUCCESS);
    uint32_t n = 1;
    VkPhysicalDevice physical;
    VkResult result = vkEnumeratePhysicalDevices(instance, &n, &physical);
    assert((result == VK_SUCCESS || result == VK_INCOMPLETE) && n);
    VkPhysicalDeviceProperties props;
    vkGetPhysicalDeviceProperties(physical, &props);
    assert(props.deviceType != VK_PHYSICAL_DEVICE_TYPE_CPU);
    printf("Vulkan %u.%u (%s)\n", VK_VERSION_MAJOR(props.apiVersion),
           VK_VERSION_MINOR(props.apiVersion), props.deviceName);
    uint32_t count = 0;
    vkGetPhysicalDeviceQueueFamilyProperties(physical, &count, NULL);
    assert(count);
    VkQueueFamilyProperties families[count];
    vkGetPhysicalDeviceQueueFamilyProperties(physical, &count, families);
    uint32_t family = 0;
    while (family < count && !(families[family].queueFlags & VK_QUEUE_GRAPHICS_BIT)) family++;
    assert(family < count);
    const float priority = 1;
    VkDeviceQueueCreateInfo queue = {
        .sType = VK_STRUCTURE_TYPE_DEVICE_QUEUE_CREATE_INFO,
        .queueFamilyIndex = family,
        .queueCount = 1, .pQueuePriorities = &priority
    };
    VkDeviceCreateInfo create = {
        .sType = VK_STRUCTURE_TYPE_DEVICE_CREATE_INFO,
        .queueCreateInfoCount = 1, .pQueueCreateInfos = &queue
    };
    VkDevice device;
    assert(vkCreateDevice(physical, &create, NULL, &device) == VK_SUCCESS);
    check_transfer(physical, device, family);
    vkDestroyDevice(device, NULL);
    vkDestroyInstance(instance, NULL);
}

int main(int argc, char **argv) {
    assert(argc == 2 && !getenv("WAYLAND_DISPLAY"));
    if (!strcmp(argv[1], "denied")) {
        assert(access("/dev/dri", F_OK) == -1 && errno == ENOENT);
        assert(ioctl(-1, DRM_IOCTL_VERSION, NULL) == -1 && errno == EPERM);
        return 0;
    }
    assert(!strcmp(argv[1], "allowed"));
    DIR *dir = opendir("/dev/dri");
    assert(dir);
    struct dirent *ent;
    unsigned seen = 0;
    while ((ent = readdir(dir))) {
        const char *name = ent->d_name;
        if (!strcmp(name, ".") || !strcmp(name, "..")) continue;
        assert(!strncmp(name, "renderD", 7) && name[7]);
        for (const char *p = name + 7; *p; p++) assert(isdigit((unsigned char)*p));
        int fd = openat(dirfd(dir), name, O_RDWR | O_CLOEXEC);
        if (fd < 0 && errno == EACCES) continue;
        assert(fd >= 0 && drmGetNodeTypeFromFd(fd) == DRM_NODE_RENDER);
        drmVersionPtr version = drmGetVersion(fd);
        assert(version);
        printf("%s: %s\n", name, version->name);
        drmFreeVersion(version);
        drmDevicePtr dev;
        if (drmGetDevice2(fd, 0, &dev) == 0) {
            assert(dev->available_nodes & (1 << DRM_NODE_RENDER));
            drmFreeDevice(&dev);
        }
        assert(ioctl(fd, DRM_IOCTL_SET_MASTER, NULL) == -1);
        close(fd);
        seen++;
    }
    closedir(dir);
    assert(seen);
    check_vulkan();
    fflush(stdout);
    EGLDisplay display = eglGetPlatformDisplay(EGL_PLATFORM_SURFACELESS_MESA, NULL, NULL);
    assert(eglInitialize(display, NULL, NULL) && eglBindAPI(EGL_OPENGL_API));
    const EGLint attrs[] = { EGL_SURFACE_TYPE, EGL_PBUFFER_BIT, EGL_RENDERABLE_TYPE,
                             EGL_OPENGL_BIT, EGL_RED_SIZE, 8, EGL_NONE };
    EGLConfig config;
    EGLint count;
    assert(eglChooseConfig(display, attrs, &config, 1, &count) && count);
    const EGLint size[] = { EGL_WIDTH, 1, EGL_HEIGHT, 1, EGL_NONE };
    EGLSurface surface = eglCreatePbufferSurface(display, config, size);
    EGLContext ctx = eglCreateContext(display, config, EGL_NO_CONTEXT, NULL);
    assert(surface && ctx && eglMakeCurrent(display, surface, surface, ctx));
    glClearColor(1, 0, 0, 1);
    glClear(GL_COLOR_BUFFER_BIT);
    unsigned char pixel[4];
    glReadPixels(0, 0, 1, 1, GL_RGBA, GL_UNSIGNED_BYTE, pixel);
    assert(glGetError() == GL_NO_ERROR && pixel[0] == 255 && !pixel[1] && !pixel[2]);
    const char *renderer = (const char *)glGetString(GL_RENDERER);
    assert(renderer && !strstr(renderer, "llvmpipe") && !strstr(renderer, "softpipe"));
    printf("OpenGL %s (%s)\n", glGetString(GL_VERSION), renderer);
    eglTerminate(display);
}
