/*
 * Fuzz the ring memory sizing in src/setup.c through its public API:
 *   io_uring_memory_size_params(entries, &params) and io_uring_memory_size(entries, flags).
 * Both compute the memory a ring of the requested shape needs (get_sq_cq_entries,
 * roundup_pow2, params_sqes_size/params_cq_size, rings_size) with no syscalls, so UBSan sees
 * any shift/overflow in that arithmetic. io_uring_mlock_size* are not called: they create a
 * real ring (io_uring_setup) to probe the kernel.
 *
 * Input layout: [0..4) entries, then the bytes of a struct io_uring_params (zero-padded if
 * short); the second call reuses entries and params.flags.
 */
#include <stdint.h>
#include <string.h>
#include "liburing.h"

static volatile ssize_t sink;

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
	struct io_uring_params p;
	uint32_t entries;
	size_t n;

	if (size < 4)
		return -1;
	memcpy(&entries, data, 4);
	data += 4;
	size -= 4;

	memset(&p, 0, sizeof(p));
	n = size < sizeof(p) ? size : sizeof(p);
	memcpy(&p, data, n);

	sink = io_uring_memory_size_params(entries, &p);
	sink = io_uring_memory_size(entries, p.flags);
	return 0;
}
