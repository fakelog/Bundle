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
    printf("Vulkan %u.%u (%s)\n", VK_VERSION_MAJOR(props.apiVersion),
           VK_VERSION_MINOR(props.apiVersion), props.deviceName);
    uint32_t count = 0;
    vkGetPhysicalDeviceQueueFamilyProperties(physical, &count, NULL);
    assert(count);
    const float priority = 1;
    VkDeviceQueueCreateInfo queue = {
        .sType = VK_STRUCTURE_TYPE_DEVICE_QUEUE_CREATE_INFO,
        .queueCount = 1, .pQueuePriorities = &priority
    };
    VkDeviceCreateInfo create = {
        .sType = VK_STRUCTURE_TYPE_DEVICE_CREATE_INFO,
        .queueCreateInfoCount = 1, .pQueueCreateInfos = &queue
    };
    VkDevice device;
    assert(vkCreateDevice(physical, &create, NULL, &device) == VK_SUCCESS);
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
    printf("OpenGL %s (%s)\n", glGetString(GL_VERSION), glGetString(GL_RENDERER));
    eglTerminate(display);
}
