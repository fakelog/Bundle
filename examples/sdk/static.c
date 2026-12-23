/* A deliberately freestanding Linux amd64 executable for the static SDK case. */
static const char message[] = "Bundle SDK static\n";

__attribute__((noreturn)) void _start(void) {
    long result = 1;  /* Linux amd64 write */
    __asm__ volatile("syscall" : "+a"(result)
                     : "D"(1L), "S"(message), "d"(sizeof(message) - 1)
                     : "rcx", "r11", "memory");
    __asm__ volatile("syscall" : : "a"(60L), "D"(result < 0 ? 1L : 0L)
                     : "rcx", "r11", "memory");  /* exit */
    __builtin_unreachable();
}
