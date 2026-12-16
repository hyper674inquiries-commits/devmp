// oep_fixture.c — a tiny self-unpacking stub. The "packer" XOR-decrypts a code
// blob into `buf` and jumps to it; the entry of that decrypted code is the OEP.
// Used to validate the write-then-execute OEP finder (recovered OEP == &buf).
#include <stdint.h>

// buf is the region the unpacker writes into and then executes (the OEP target).
unsigned char buf[256] __attribute__((aligned(4096)));

// XOR-encrypted machine code of:  mov eax, 0x42 ; ret   (B8 42 00 00 00 C3)
static const unsigned char blob[] = {
    0xB8^0xAA, 0x42^0xAA, 0x00^0xAA, 0x00^0xAA, 0x00^0xAA, 0xC3^0xAA
};

__attribute__((noinline, used))
int stub(void) {
    for (int i = 0; i < (int)sizeof(blob); i++)
        buf[i] = blob[i] ^ 0xAA;             // "unpack" the original code into buf
    int (*oep)(void) = (int (*)(void))buf;   // transfer to OEP
    return oep();
}
int main(void) { return stub(); }
