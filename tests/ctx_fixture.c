// ctx_fixture.c — functions whose behavior depends on RUNTIME context (pointer
// args into stack memory that only exists at call time). A generic snapshot
// can't devirt these correctly; capturing the real context at the call can.
#include <stdint.h>
#include <stdio.h>
typedef uint64_t u64;

__attribute__((noinline,used)) u64 sum3(u64* p){ return p[0] + p[1] + p[2]; }
__attribute__((noinline,used)) u64 scale(u64* p, u64 k){ return p[0]*k + p[1]; }

int main(void){
    u64 arr[3] = {10, 20, 30};
    volatile u64 s = sum3(arr);     // = 60
    volatile u64 t = scale(arr, 5); // = 10*5 + 20 = 70
    printf("%llu %llu\n", (unsigned long long)s, (unsigned long long)t);
    return 0;
}
