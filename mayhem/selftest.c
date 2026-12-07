/*
 * Known-answer tests for the liburing code the fuzz targets exercise, run by mayhem/test.sh.
 * The recvmsg cases are the ones upstream added with 4dd113a49d in test/recv-multishot.c
 * (test_recvmsg_validate), which upstream can only run after setting up a live ring; here they
 * run without one, plus a cmsg walk over a hand-built buffer. The memory-size cases are the
 * sizes src/setup.c's rings_size() documents (CQ ring = cqes + 64-byte header + SQ array,
 * SQEs separately, each rounded up to a page), for a 4 KiB page.
 * Prints one "PASS <name>" / "FAIL <name>" line per case.
 */
#include <errno.h>
#include <stdio.h>
#include <string.h>
#include <unistd.h>
#include <sys/socket.h>
#include "liburing.h"

static int passed, failed;

static void check(const char *name, int ok)
{
	printf("%s %s\n", ok ? "PASS" : "FAIL", name);
	if (ok)
		passed++;
	else
		failed++;
}

static void test_validate(void)
{
	struct io_uring_recvmsg_out *o;
	unsigned char buf[64] __attribute__((aligned(8)));
	struct msghdr msgh;

	memset(buf, 0, sizeof(buf));
	memset(&msgh, 0, sizeof(msgh));
	o = (struct io_uring_recvmsg_out *)buf;

	msgh.msg_namelen = 4;
	msgh.msg_controllen = 8;
	check("validate_fits", io_uring_recvmsg_validate(buf, 64, &msgh) == o);
	check("validate_exact_fit", io_uring_recvmsg_validate(buf, 28, &msgh) == o);
	check("validate_one_short", io_uring_recvmsg_validate(buf, 27, &msgh) == NULL);
	check("validate_negative_len", io_uring_recvmsg_validate(buf, -1, &msgh) == NULL);
	msgh.msg_namelen = 0;
	msgh.msg_controllen = 0;
	check("validate_short_header", io_uring_recvmsg_validate(buf, 15, &msgh) == NULL);
	check("validate_header_only", io_uring_recvmsg_validate(buf, 16, &msgh) == o);
	msgh.msg_controllen = (socklen_t)(~(socklen_t)0 - sizeof(struct io_uring_recvmsg_out));
	msgh.msg_namelen = 4;
	check("validate_controllen_overflow", io_uring_recvmsg_validate(buf, 64, &msgh) == NULL);
	msgh.msg_controllen = ~(size_t)0 - 8;
	msgh.msg_namelen = 32;
	check("validate_controllen_wrap64", io_uring_recvmsg_validate(buf, 64, &msgh) == NULL);

	msgh.msg_namelen = 4;
	msgh.msg_controllen = 8;
	check("payload_length_36", io_uring_recvmsg_payload_length(o, 64, &msgh) == 36);
	check("payload_offset_28",
	      (unsigned char *)io_uring_recvmsg_payload(o, &msgh) == buf + 28);
	check("payload_length_negative", io_uring_recvmsg_payload_length(o, -1, &msgh) == 0);
	msgh.msg_namelen = 40;
	msgh.msg_controllen = 30;
	check("payload_length_no_wrap", io_uring_recvmsg_payload_length(o, 64, &msgh) == 0);
}

static void test_cmsg_walk(void)
{
	unsigned char buf[256] __attribute__((aligned(8)));
	struct io_uring_recvmsg_out *o = (struct io_uring_recvmsg_out *)buf;
	struct msghdr msgh;
	struct cmsghdr *c;
	unsigned char *ctrl;
	int types[4], n = 0, len;
	const size_t namelen = 16, sp = CMSG_SPACE(sizeof(int));

	memset(buf, 0, sizeof(buf));
	memset(&msgh, 0, sizeof(msgh));
	msgh.msg_namelen = namelen;
	msgh.msg_controllen = 3 * sp;	/* room for 3, kernel wrote 2 */
	o->namelen = namelen;
	o->controllen = 2 * sp;
	o->payloadlen = 5;
	memset(io_uring_recvmsg_name(o), 0xAA, namelen);
	ctrl = buf + sizeof(*o) + namelen;
	c = (struct cmsghdr *)ctrl;
	c->cmsg_len = CMSG_LEN(sizeof(int));
	c->cmsg_level = SOL_SOCKET;
	c->cmsg_type = SCM_RIGHTS;
	c = (struct cmsghdr *)(ctrl + sp);
	c->cmsg_len = CMSG_LEN(sizeof(int));
	c->cmsg_level = SOL_SOCKET;
	c->cmsg_type = SCM_CREDENTIALS;
	memcpy(ctrl + 3 * sp, "hello", 5);
	len = sizeof(*o) + namelen + 3 * sp + 5;

	check("cmsg_validate", io_uring_recvmsg_validate(buf, len, &msgh) == o);
	check("cmsg_name", io_uring_recvmsg_name(o) == (void *)(buf + sizeof(*o)));
	for (c = io_uring_recvmsg_cmsg_firsthdr(o, &msgh); c && n < 4;
	     c = io_uring_recvmsg_cmsg_nexthdr(o, &msgh, c))
		types[n++] = c->cmsg_type;
	check("cmsg_count_2", n == 2);
	check("cmsg_types", n == 2 && types[0] == SCM_RIGHTS && types[1] == SCM_CREDENTIALS);
	check("cmsg_payload_length", io_uring_recvmsg_payload_length(o, len, &msgh) == 5);
	check("cmsg_payload_bytes",
	      memcmp(io_uring_recvmsg_payload(o, &msgh), "hello", 5) == 0);
	o->controllen = sizeof(struct cmsghdr) - 1;
	check("cmsg_none_when_short", io_uring_recvmsg_cmsg_firsthdr(o, &msgh) == NULL);
}

static void test_memory_size(void)
{
	struct io_uring_params p;

	if (sysconf(_SC_PAGESIZE) != 4096) {
		printf("SKIP memory_size (page size %ld)\n", sysconf(_SC_PAGESIZE));
		return;
	}
	check("mem_8", io_uring_memory_size(8, 0) == 8192);
	check("mem_4096", io_uring_memory_size(4096, 0) == 413696);
	check("mem_0_einval", io_uring_memory_size(0, 0) == -EINVAL);
	check("mem_too_big_einval", io_uring_memory_size(40000, 0) == -EINVAL);
	check("mem_clamp", io_uring_memory_size(40000, IORING_SETUP_CLAMP) == 3280896);
	check("mem_cqe32", io_uring_memory_size(4096, IORING_SETUP_CQE32) == 544768);
	check("mem_no_sqarray", io_uring_memory_size(8, IORING_SETUP_NO_SQARRAY) == 8192);
	memset(&p, 0, sizeof(p));
	p.flags = IORING_SETUP_CQSIZE;
	p.cq_entries = 100;
	check("mem_cqsize_100", io_uring_memory_size_params(8, &p) == 8192);
	p.cq_entries = 3;
	check("mem_cqsize_too_small", io_uring_memory_size_params(8, &p) == -EINVAL);
	p.cq_entries = 0;
	check("mem_cqsize_zero", io_uring_memory_size_params(8, &p) == -EINVAL);
}

int main(void)
{
	test_validate();
	test_cmsg_walk();
	test_memory_size();
	printf("SUMMARY passed=%d failed=%d\n", passed, failed);
	return failed ? 1 : 0;
}
