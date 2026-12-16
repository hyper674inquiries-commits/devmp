// mini_vm3.c — VM fixture that writes its result to memory (tests memory-store
// reconstruction). vm_run computes r=(a<b)?a+b:a^b and stores it to global OUT,
// then also returns it.
#include <stdint.h>
typedef uint64_t u64;
enum { OP_PUSHR, OP_PUSHI, OP_POPR, OP_ADD, OP_XOR, OP_JLT, OP_JMP, OP_STORE, OP_HALT };
typedef struct { int op; long a; long b; } Insn;

u64 OUT;  // output buffer at a fixed address (no-pie)

// vreg0=a vreg1=b vreg7=result ; STORE writes vreg7 -> OUT
static const Insn PROG[] = {
  /*0*/{OP_PUSHR,0,0},/*1*/{OP_PUSHR,1,0},/*2*/{OP_JLT,10,0},                 // if a<b goto 10
  /*3*/{OP_PUSHR,0,0},/*4*/{OP_PUSHR,1,0},/*5*/{OP_XOR,0,0},/*6*/{OP_POPR,7,0},/*7*/{OP_JMP,14,0}, // else a^b
  /*8*/{OP_PUSHI,0,0},/*9*/{OP_JMP,14,0},                                     // pad
  /*10*/{OP_PUSHR,0,0},/*11*/{OP_PUSHR,1,0},/*12*/{OP_ADD,0,0},/*13*/{OP_POPR,7,0}, // then a+b
  /*14*/{OP_STORE,0,0},/*15*/{OP_PUSHR,7,0},/*16*/{OP_HALT,0,0},             // OUT=vreg7; return vreg7
};

__attribute__((noinline, used))
u64 vm_run(u64 a, u64 b) {
    static void* const H[] = { &&h_pushr,&&h_pushi,&&h_popr,&&h_add,&&h_xor,&&h_jlt,&&h_jmp,&&h_store,&&h_halt };
    u64 vreg[8]={a,b,0,0,0,0,0,0}; u64 st[64]; int sp=0; int pc=0; const Insn* ins;
    #define D() do{ ins=&PROG[pc]; goto *H[ins->op]; }while(0)
    D();
h_pushr: st[sp++]=vreg[ins->a]; pc++; D();
h_pushi: st[sp++]=(u64)ins->a;  pc++; D();
h_popr:  vreg[ins->a]=st[--sp]; pc++; D();
h_add:   { u64 y=st[--sp],x=st[--sp]; st[sp++]=x+y; } pc++; D();
h_xor:   { u64 y=st[--sp],x=st[--sp]; st[sp++]=x^y; } pc++; D();
h_jlt:   { u64 y=st[--sp],x=st[--sp]; pc=(x<y)?(int)ins->a:pc+1; } D();
h_jmp:   pc=(int)ins->a; D();
h_store: OUT = vreg[7]; pc++; D();
h_halt:  return st[--sp];
}
__attribute__((used)) u64 oracle(u64 a,u64 b){ return (a<b)?(a+b):(a^b); }
int main(){ return (int)vm_run(3,5); }
