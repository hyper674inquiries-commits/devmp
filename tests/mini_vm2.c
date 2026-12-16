// mini_vm2.c — 3-path (two-branch) VM fixture for N-branch CFG testing.
//   f(a,b) = (a < b)        ? (a + b)
//          : (a < 100)      ? (a ^ b)
//          :                  (a - b)
#include <stdint.h>
typedef uint64_t u64;
enum { OP_PUSHR, OP_PUSHI, OP_POPR, OP_ADD, OP_SUB, OP_XOR, OP_JLT, OP_JMP, OP_HALT };
typedef struct { int op; long a; long b; } Insn;

// vreg0=a vreg1=b ; vreg7=result.  T1=11 (a+b), T2=16 (a^b), END=20.
static const Insn PROG[] = {
  /*0*/ {OP_PUSHR,0,0},/*1*/{OP_PUSHR,1,0},/*2*/{OP_JLT,11,0},            // if a<b goto 11
  /*3*/ {OP_PUSHR,0,0},/*4*/{OP_PUSHI,100,0},/*5*/{OP_JLT,16,0},          // if a<100 goto 16
  /*6*/ {OP_PUSHR,0,0},/*7*/{OP_PUSHR,1,0},/*8*/{OP_SUB,0,0},/*9*/{OP_POPR,7,0},/*10*/{OP_JMP,20,0}, // else a-b
  /*11*/{OP_PUSHR,0,0},/*12*/{OP_PUSHR,1,0},/*13*/{OP_ADD,0,0},/*14*/{OP_POPR,7,0},/*15*/{OP_JMP,20,0}, // a+b
  /*16*/{OP_PUSHR,0,0},/*17*/{OP_PUSHR,1,0},/*18*/{OP_XOR,0,0},/*19*/{OP_POPR,7,0},                      // a^b
  /*20*/{OP_PUSHR,7,0},/*21*/{OP_HALT,0,0},
};

__attribute__((noinline, used))
u64 vm_run(u64 a, u64 b) {
    static void* const H[] = { &&h_pushr,&&h_pushi,&&h_popr,&&h_add,&&h_sub,&&h_xor,&&h_jlt,&&h_jmp,&&h_halt };
    u64 vreg[8]={a,b,0,0,0,0,0,0}; u64 st[64]; int sp=0; int pc=0; const Insn* ins;
    #define D() do{ ins=&PROG[pc]; goto *H[ins->op]; }while(0)
    D();
h_pushr: st[sp++]=vreg[ins->a]; pc++; D();
h_pushi: st[sp++]=(u64)ins->a; pc++; D();
h_popr:  vreg[ins->a]=st[--sp]; pc++; D();
h_add:   { u64 y=st[--sp],x=st[--sp]; st[sp++]=x+y; } pc++; D();
h_sub:   { u64 y=st[--sp],x=st[--sp]; st[sp++]=x-y; } pc++; D();
h_xor:   { u64 y=st[--sp],x=st[--sp]; st[sp++]=x^y; } pc++; D();
h_jlt:   { u64 y=st[--sp],x=st[--sp]; pc=(x<y)?(int)ins->a:pc+1; } D();
h_jmp:   pc=(int)ins->a; D();
h_halt:  return st[--sp];
}
__attribute__((used))
u64 oracle(u64 a,u64 b){ return (a<b)?(a+b):((a<100)?(a^b):(a-b)); }
int main(){ return (int)vm_run(3,5); }
