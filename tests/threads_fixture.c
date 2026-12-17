// threads_fixture.c — the protected-style function runs only in worker
// threads, never in main(). Used to check that `unvmp capture launch`
// follows new threads, stops all of them for each snapshot, and keeps
// signals that arrive meanwhile.
#include <pthread.h>
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <unistd.h>
typedef uint64_t u64;

static volatile int usr1_seen;
static void on_usr1(int s) { (void)s; usr1_seen++; }

__attribute__((noinline, used)) u64 f_work(u64 a, u64 b) { return (a < b) ? (a + b) : (a - b); }

static void* worker(void* arg) {
    u64 id = (u64)(uintptr_t)arg;
    usleep(20000 * (useconds_t)id);           // spread the hits out a little
    volatile u64 r = f_work(id, 100);
    (void)r;
    return NULL;
}

int main(void) {
    signal(SIGUSR1, on_usr1);
    pthread_t t[4];
    for (uintptr_t i = 0; i < 4; i++) pthread_create(&t[i], NULL, worker, (void*)i);
    raise(SIGUSR1);                          // a signal while workers run
    for (int i = 0; i < 4; i++) pthread_join(t[i], NULL);
    printf("usr1=%d\n", usr1_seen);
    return usr1_seen == 1 ? 0 : 3;
}
