/* Start cost of a program that has Security.framework and CoreFoundation as launch-time
   dependencies and calls nothing in them. */
#include <CoreFoundation/CoreFoundation.h>
#include <Security/Security.h>
int main(void) { return (&SecKeyGetTypeID == 0) + (&CFRelease == 0); }
