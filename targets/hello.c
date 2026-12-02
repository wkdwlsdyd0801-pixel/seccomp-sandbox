/* Benign target: should run fine under policies/minimal.json. */
#include <stdio.h>
int main(void) { puts("hello from inside the sandbox"); return 0; }
