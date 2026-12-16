#include <stdint.h>
typedef uint64_t u64;
__attribute__((noinline,used)) u64 f_add(u64 a,u64 b){ return a+b; }
__attribute__((noinline,used)) u64 f_xor(u64 a,u64 b){ return a^b; }
__attribute__((noinline,used)) u64 f_sel(u64 a,u64 b){ return (a<b)?(a+b):(a-b); }
__attribute__((noinline,used)) u64 f_mul(u64 a,u64 b){ return a*b + 7; }
int main(){ return (int)(f_add(1,2)^f_xor(3,4)^f_sel(5,6)^f_mul(2,3)); }
