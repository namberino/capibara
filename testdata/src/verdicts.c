// A benign program whose code runs under different conditions, for testing
// verdicts and execution witnesses.
//
// Each action_* function marks code that a test looks for. Some run only
// when a call returns a particular value, one runs only on an impossible
// condition, and one belongs to a function that nothing calls. Like
// features.c, the program doesn't use the C library and never needs to run.

#include <stddef.h>

#define NOINLINE __attribute__((noinline))

volatile unsigned sink;

#ifdef _WIN32
#define WINAPI __stdcall
__declspec(dllimport) void WINAPI ExitProcess(unsigned int code);
__declspec(dllimport) unsigned int WINAPI GetTickCount(void);

static unsigned int ticks(void) { return GetTickCount(); }
#else
// The process ID stands in for a value that only the operating system
// knows.
static unsigned int ticks(void) {
  long result;
#ifdef __x86_64__
  __asm__ volatile("syscall" : "=a"(result) : "a"(39) : "rcx", "r11", "memory");
#elif defined(__aarch64__)
  register long number __asm__("x8") = 172;
  register long value __asm__("x0");
  __asm__ volatile("svc #0" : "=r"(value) : "r"(number) : "memory");
  result = value;
#else
  __asm__ volatile("int $0x80" : "=a"(result) : "a"(20) : "memory");
#endif
  return (unsigned int)result;
}
#endif

NOINLINE void action_magic(void) { sink = 1; }
NOINLINE void action_never(void) { sink = 2; }
NOINLINE void action_dead(void) { sink = 3; }
NOINLINE void action_loop(void) { sink = 4; }
NOINLINE void action_argument(void) { sink = 5; }

// Runs the action only for one value of the tick count, which a witness
// must choose.
NOINLINE void on_magic_tick(void) {
  if (ticks() == 0x1234abcdu) {
    action_magic();
  }
}

// The product of two consecutive numbers is always even. Compilers don't
// fold the test, but a solver proves it can't hold.
NOINLINE void on_impossible_product(void) {
  unsigned int x = ticks();
  if (((x * (x + 1)) & 1) == 1) {
    action_never();
  }
}

// Nothing calls this function or takes its address.
NOINLINE void unused(void) { action_dead(); }

// Runs the action on the fourth time around the loop.
NOINLINE void on_fourth_round(void) {
  for (volatile unsigned int round = 0; round < 6; ++round) {
    if (round == 3) {
      action_loop();
    }
  }
}

// Runs the action only for one argument.
NOINLINE void on_argument(unsigned int value) {
  if (value == 7) {
    action_argument();
  }
}

NOINLINE void finish(int code) {
#if defined(_WIN32)
  ExitProcess((unsigned int)code);
#elif defined(__x86_64__)
  __asm__ volatile("syscall" : : "a"(60), "D"(code) : "rcx", "r11", "memory");
#elif defined(__aarch64__)
  register long number __asm__("x8") = 93;
  register long value __asm__("x0") = code;
  __asm__ volatile("svc #0" : : "r"(number), "r"(value) : "memory");
#else
  __asm__ volatile("int $0x80" : : "a"(1), "b"(code) : "memory");
#endif
  for (;;) {
  }
}

#ifdef _WIN32
void start(void) {
#else
void _start(void) {
#endif
  on_magic_tick();
  on_impossible_product();
  on_fourth_round();
  on_argument(ticks() & 0xff);
  finish((int)(sink & 0x7f));
}
