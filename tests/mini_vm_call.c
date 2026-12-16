// mini_vm_call.c — VM fixture whose protected function CALLS an external
// helper (an "import"). Tests import/symbol resolution: the devirt should
// recover a call to `helper` by name, not inline or concretize it.
#include <stdint.h>
typedef uint64_t u64;

// the "imported" API we want to resolve by name
__attribute__((noinline, used))
u64 helper(u64 x){ return x * 2654435761u + 0x9e3779b97f4a7c15ull; }

enum { OP_PUSHR, OP_PUSHI, OP_POPR, OP_ADD, OP_CALL, OP_HALT };
typedef struct { int op; long a; long b; } Insn;

// r = helper(a + b)
static const Insn PROG[] = {
  {OP_PUSHR,0,0},{OP_PUSHR,1,0},{OP_ADD,0,0},{OP_POPR,7,0},   // vreg7 = a+b
  {OP_CALL,0,0},                                              // vreg7 = helper(vreg7)
  {OP_PUSHR,7,0},{OP_HALT,0,0},
};

__attribute__((noinline, used))
u64 vm_run(u64 a, u64 b){
    static void* const H[] = { &&h_pushr,&&h_pushi,&&h_popr,&&h_add,&&h_call,&&h_halt };
    u64 vreg[8]={a,b,0,0,0,0,0,0}; u64 st[64]; int sp=0; int pc=0; const Insn* ins;
    #define D() do{ ins=&PROG[pc]; goto *H[ins->op]; }while(0)
    D();
h_pushr: st[sp++]=vreg[ins->a]; pc++; D();
h_pushi: st[sp++]=(u64)ins->a;  pc++; D();
h_popr:  vreg[ins->a]=st[--sp]; pc++; D();
h_add:   { u64 y=st[--sp],x=st[--sp]; st[sp++]=x+y; } pc++; D();
h_call:  vreg[7] = helper(vreg[7]); pc++; D();     // external call
h_halt:  return st[--sp];
}
__attribute__((used)) u64 oracle(u64 a,u64 b){ return helper(a+b); }
int main(){ return (int)vm_run(3,5); }
