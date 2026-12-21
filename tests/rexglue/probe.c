// rexdiff probe: a small Xbox 360 title, built with xsdk (MIT), for testing rexdiff against real
// ReXGlue codegen output (.github/workflows/rexglue-e2e.yml). CPU only, no GPU, no game content.
//
// It runs the same calls every time, on the main thread and on two worker threads, then ends.
// With a file named diverge.txt beside default.xex, iteration 10 of the main loop takes another
// path, so `rexdiff seq` between a normal run and a diverged run must report that call.
//
// BSD 3-Clause, same as rexdiff.

#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>

#include "xsdk/kernel.h"
#include "xsdk/log.h"
#include "xsdk/thread.h"

#define NOINLINE __attribute__((noinline))

enum { WORKERS = 2, LOOP = 20, DIVERGE_AT = 10, STACK_BYTES = 64 * 1024 };

static volatile uint32_t sink[WORKERS + 1];

NOINLINE static uint32_t probe_mix(uint32_t a, uint32_t b)
{
	return (a * 2654435761u) ^ (b + 0x9E3779B9u);
}

NOINLINE static uint32_t probe_fib(uint32_t n)
{
	return n < 2 ? n : probe_fib(n - 1) + probe_fib(n - 2);
}

NOINLINE static uint32_t probe_path_normal(uint32_t x)
{
	return probe_mix(x, 1);
}

NOINLINE static uint32_t probe_path_diverged(uint32_t x)
{
	return probe_mix(x, 2) + probe_fib(5);
}

NOINLINE static uint32_t probe_worker(void *context)
{
	const uint32_t id = (uint32_t)(uintptr_t)context;
	uint32_t acc = id;
	for (uint32_t i = 0; i < 50; i++)
		acc = probe_mix(acc, i + id);
	acc += probe_fib(10 + id);
	sink[id] = acc;
	return 0;
}

NOINLINE static bool probe_diverge_requested(void)
{
	FILE *file = fopen("game:\\diverge.txt", "rb");
	if (!file)
		return false;
	fclose(file);
	return true;
}

int main(void)
{
	const bool diverge = probe_diverge_requested();
	xsdk_log_write("probe: begin, diverge=%d", diverge ? 1 : 0);

	uint32_t acc = 0;
	for (uint32_t i = 0; i < LOOP; i++)
		acc = (diverge && i == DIVERGE_AT) ? probe_path_diverged(acc) : probe_path_normal(acc);
	acc += probe_fib(12);
	sink[0] = acc;

	HANDLE threads[WORKERS];
	for (uint32_t i = 0; i < WORKERS; i++) {
		const NTSTATUS status = xsdk_thread_create(&threads[i], STACK_BYTES, probe_worker, (void *)(uintptr_t)(i + 1));
		if (!NT_SUCCESS(status)) {
			xsdk_log_write("probe: thread %u failed: 0x%08X", (unsigned)i, (unsigned)status);
			return 1;
		}
	}
	for (uint32_t i = 0; i < WORKERS; i++) {
		(void)NtWaitForSingleObjectEx(threads[i], 1, 0, NULL);
		(void)NtClose(threads[i]);
	}
	xsdk_log_write("probe: done, %08X %08X %08X", (unsigned)sink[0], (unsigned)sink[1], (unsigned)sink[2]);
	return 0;
}
