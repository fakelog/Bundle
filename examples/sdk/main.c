#include <stdio.h>
#ifdef BUNDLE_SDK_SHARED
extern int bundle_sdk_answer(void);
#endif
int main(void) {
#ifdef BUNDLE_SDK_SHARED
    return printf("Bundle SDK shared: %d\n", bundle_sdk_answer()) < 0;
#else
    return puts("Bundle SDK static") == EOF;
#endif
}
