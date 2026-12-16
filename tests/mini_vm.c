// mini_vm.c — a tiny VMProtect-style stack VM, used as a ground-truth test
// fixture for the devirtualizer. The dispatch is a computed goto (an indirect
// jump, exactly what the engine detects as a VM dispatcher).
//
// Virtualized function (the ground truth the devirt must recover):
//    f(a,b) = (a < b) ? (a + b) : (a ^ b)
// Inputs arrive in rax (a) and rcx (b); result returned in rax.
#include <stdint.h>
typedef uint64_t u64;

enum { OP_PUSHR, OP_PUSHI, OP_POPR, OP_ADD, OP_XOR, OP_JLT, OP_JMP, OP_HALT };

typedef struct { int op; long a; long b; } Insn;

// Bytecode for f(a,b) = (a<b) ? a+b : a^b   (vreg0=a, vreg1=b, vreg7=result)
static const Insn PROG[] = {
    /* 0*/ {OP_PUSHR,0,0}, /*1*/ {OP_PUSHR,1,0}, /*2*/ {OP_ADD,0,0}, /*3*/ {OP_POPR,2,0},  // vreg2=a+b
    /*4*/ {OP_PUSHR,0,0}, /*5*/ {OP_PUSHR,1,0}, /*6*/ {OP_XOR,0,0}, /*7*/ {OP_POPR,3,0},    // vreg3=a^b
    /*8*/ {OP_PUSHR,0,0}, /*9*/ {OP_PUSHR,1,0}, /*10*/ {OP_JLT,14,0},                       // if a<b goto 14
    /*11*/ {OP_PUSHR,3,0}, /*12*/ {OP_POPR,7,0}, /*13*/ {OP_JMP,16,0},                      // else: vreg7=a^b; goto end
    /*14*/ {OP_PUSHR,2,0}, /*15*/ {OP_POPR,7,0},                                            // then: vreg7=a+b
    /*16*/ {OP_PUSHR,7,0}, /*17*/ {OP_HALT,0,0},                                            // return vreg7
};

// Keep it un-inlined and self-contained so a snapshot of its entry is clean.
__attribute__((noinline, used))
u64 vm_run(u64 a, u64 b) {
    static void* const H[] = {
        &&h_pushr, &&h_pushi, &&h_popr, &&h_add, &&h_xor, &&h_jlt, &&h_jmp, &&h_halt
    };
    u64 vreg[8] = {a, b, 0,0,0,0,0,0};
    u64 st[64]; int sp = 0;
    int pc = 0;
    const Insn* ins;
    #define DISPATCH() do { ins = &PROG[pc]; goto *H[ins->op]; } while(0)
    DISPATCH();
h_pushr: st[sp++] = vreg[ins->a]; pc++; DISPATCH();
h_pushi: st[sp++] = (u64)ins->a;  pc++; DISPATCH();
h_popr:  vreg[ins->a] = st[--sp]; pc++; DISPATCH();
h_add:   { u64 y=st[--sp], x=st[--sp]; st[sp++]=x+y; } pc++; DISPATCH();
h_xor:   { u64 y=st[--sp], x=st[--sp]; st[sp++]=x^y; } pc++; DISPATCH();
h_jlt:   { u64 y=st[--sp], x=st[--sp]; pc = (x<y) ? (int)ins->a : pc+1; } DISPATCH();
h_jmp:   pc = (int)ins->a; DISPATCH();
h_halt:  return st[--sp];
}

// reference implementation (oracle) for differential testing from the host
__attribute__((used))
u64 oracle(u64 a, u64 b) { return (a<b) ? (a+b) : (a^b); }

int main(int argc, char** argv){ (void)argc; return (int)vm_run(3,5); }
