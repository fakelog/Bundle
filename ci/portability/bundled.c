#include <stdio.h>

extern const char *bundle_portability_message(void);

int main(void)
{
    return puts(bundle_portability_message()) < 0;
}
