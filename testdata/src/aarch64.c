// A program for ARM64 with the code that ARM64 compilers write differently
// from x86 ones: constants and addresses that take several instructions,
// tables of code addresses, system calls, and calls through a procedure
// linkage table. The build script makes a program and a library from it.
//
// Like features.c, it doesn't use the C library. The tests emulate its
// functions, but nothing needs to run it.

#include <stddef.h>
#include <stdint.h>

#define NOINLINE __attribute__((noinline))

#ifdef LIBRARY
int puts(const char* text);
int system(const char* command);

NOINLINE int announce(void) { return puts("hello from ARM64") + 1; }

// A call that is the last thing the function does is a jump.
NOINLINE int run_shell(void) { return system("/system/bin/sh"); }
#endif

static long system_call(long number, long a, long b, long c) {
  register long x8 __asm__("x8") = number;
  register long x0 __asm__("x0") = a;
  register long x1 __asm__("x1") = b;
  register long x2 __asm__("x2") = c;
  __asm__ volatile("svc #0" : "+r"(x0) : "r"(x8), "r"(x1), "r"(x2) : "memory");
  return x0;
}

NOINLINE long write_text(const char* text, size_t size) {
  return system_call(64, 1, (long)text, (long)size);
}

// One constant from four instructions.
NOINLINE uint64_t wide_constant(uint64_t value) {
  return value ^ 0x0123456789abcdefull;
}

// Two constants whose instructions alternate, as schedulers and obfuscators
// place them.
NOINLINE uint64_t interleaved(void) {
  uint64_t first, second;
  __asm__("mov %w0, #0x2301\n\t"
          "mov %w1, #0xdcfe\n\t"
          "movk %w0, #0x6745, lsl #16\n\t"
          "movk %w1, #0x98ba, lsl #16"
          : "=&r"(first), "=&r"(second));
  return first + second;
}

// FNV-1a.
NOINLINE uint32_t hash_name(const char* name) {
  uint32_t hash = 0x811c9dc5;
  while (*name != 0) {
    hash = (hash ^ (uint8_t)*name++) * 0x01000193;
  }
  return hash;
}

NOINLINE void xor_decode(uint8_t* data, size_t size, uint8_t key) {
  for (size_t i = 0; i < size; i++) {
    __asm__ volatile("" : : : "memory");  // Keeps the loop simple.
    data[i] ^= key;
  }
}

// The compiler makes a table of offsets for this switch.
NOINLINE int dispatch(int operation, int value) {
  switch (operation) {
    case 0: return value + 3;
    case 1: return value * 5;
    case 2: return value - 7;
    case 3: return value ^ 11;
    case 4: return value << 2;
    case 5: return value / 13;
    case 6: return ~value;
    case 7: return value % 17;
    case 8: return value | 0x4000;
    case 9: return value & 0xff;
    case 10: return value * value;
    case 11: return value >> 6;
    case 12: return 1000 - value;
    case 13: return value + 0x12345;
    case 14: return value * 97;
    case 15: return value ^ (value >> 3);
    default: return -1;
  }
}

// A table of absolute code addresses. In a library, the dynamic linker
// fills it in, and LLVM's linker leaves it zero in the file.
NOINLINE int interpret(const uint8_t* code, int value) {
  static const void* const steps[] = {&&stop, &&increment, &&twice, &&invert};
  goto* steps[*code++ & 3];
increment:
  value += 1;
  goto* steps[*code++ & 3];
twice:
  value *= 2;
  goto* steps[*code++ & 3];
invert:
  value = ~value;
  goto* steps[*code++ & 3];
stop:
  return value;
}

// Recursion saves the return address on the stack.
NOINLINE uint64_t fibonacci(uint64_t n) {
  return n < 2 ? n : fibonacci(n - 1) + fibonacci(n - 2);
}

NOINLINE int minimum(int a, int b) { return a < b ? a : b; }

NOINLINE int call_through_pointer(int (*function)(int, int), int value) {
  return function(value, 42) + 1;
}

// Ends in brk, which nothing after can reach.
NOINLINE void require(int condition) {
  if (!condition) {
    __builtin_trap();
  }
}

// Reads the stack protector value of the thread block.
NOINLINE uint64_t thread_guard(void) {
  const uint64_t* block;
  __asm__("mrs %0, tpidr_el0" : "=r"(block));
  return block[5];
}

NOINLINE int stack_text(void) {
  volatile char text[16];
  *(volatile uint64_t*)text = 0x6f6c2f617461642f;        // /data/lo
  *(volatile uint64_t*)(text + 8) = 0x00706d742f6c6163;  // cal/tmp
  __asm__ volatile("" : : "r"(text) : "memory");  // Keeps the buffer whole.
  return text[3];
}

int counter;
int (*volatile chosen)(int, int) = minimum;

__attribute__((visibility("default"))) void _start(void) {
  static const uint8_t code[] = {1, 2, 3, 0};
  static uint8_t secret[8] = {0x31, 0x26, 0x37, 0x3a, 0x31, 0x26, 0x37, 0};
  counter = (int)wide_constant((uint64_t)counter) + (int)interleaved();
  counter += (int)hash_name("capibara") + dispatch(counter, 3);
  counter += interpret(code, counter) + (int)fibonacci(10);
  counter += call_through_pointer(chosen, counter) + stack_text();
  counter += (int)thread_guard();
  xor_decode(secret, sizeof(secret) - 1, 0x42);
  require(counter != 1);
#ifdef LIBRARY
  counter += announce() + run_shell();
#endif
  write_text((const char*)secret, sizeof(secret));
  system_call(93, 0, 0, 0);
  for (;;) {
  }
}
