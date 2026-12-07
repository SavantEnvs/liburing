/*
 * Fuzz the multishot-recvmsg buffer helpers in src/include/liburing.h:
 *   io_uring_recvmsg_validate, io_uring_recvmsg_name, io_uring_recvmsg_cmsg_firsthdr,
 *   io_uring_recvmsg_cmsg_nexthdr, io_uring_recvmsg_payload, io_uring_recvmsg_payload_length.
 *
 * An application that uses IORING_OP_RECVMSG with IORING_RECV_MULTISHOT receives a provided
 * buffer the kernel filled with: struct io_uring_recvmsg_out, then msg_namelen bytes of source
 * address, then msg_controllen bytes of control data, then the payload (from the peer). The
 * application then calls these helpers with the CQE's res as buf_len and the msghdr it used at
 * prep time (io_uring_recvmsg_out(3), io_uring_prep_recvmsg_multishot(3)).
 *
 * Input layout:
 *   [0..4)   msgh.msg_namelen    (socklen_t, little endian)
 *   [4..12)  msgh.msg_controllen (size_t on glibc, little endian; full width so the
 *            additions in validate/payload can wrap, as fixed upstream in 4dd113a49d)
 *   [12..)   the received buffer; copied to an exact-size heap allocation, buf_len = its size.
 */
#include <stddef.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include "liburing.h"

static volatile unsigned char sink;

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
	struct io_uring_recvmsg_out *o;
	struct msghdr msgh;
	struct cmsghdr *cmsg;
	uint32_t namelen;
	uint64_t controllen;
	unsigned char *buf, *p, *ctrl, acc = 0;
	size_t off, clen;
	unsigned int plen, i;
	size_t len;
	int n, ret = 0;

	if (size < 12)
		return -1;
	memcpy(&namelen, data, 4);
	memcpy(&controllen, data + 4, 8);
	data += 12;
	size -= 12;
	if (size > 65536)	/* buf_len is the CQE's int res; keep inputs small */
		return -1;
	len = size;

	buf = malloc(len ? len : 1);
	if (!buf)
		return 0;
	memcpy(buf, data, len);

	memset(&msgh, 0, sizeof(msgh));
	msgh.msg_namelen = namelen;
	msgh.msg_controllen = (size_t)controllen;

	o = io_uring_recvmsg_validate(buf, (int)len, &msgh);
	if (!o)
		goto out;

	/*
	 * The kernel never writes more control data than the msghdr allowed: the out header's
	 * controllen is what fit in msg_controllen (io_uring_recvmsg_out(3): "controllen ...
	 * the length of the control data"; truncation is flagged with MSG_CTRUNC instead). An
	 * out header claiming more is not something a kernel produces, so reject it.
	 */
	if (o->controllen > msgh.msg_controllen) {
		ret = -1;
		goto out;
	}

	/* name area: msg_namelen bytes right after the header */
	p = io_uring_recvmsg_name(o);
	for (i = 0; i < msgh.msg_namelen; i++)
		acc ^= p[i];

	/*
	 * The kernel writes each cmsghdr with put_cmsg() (net/core/scm.c), which clamps cmsg_len
	 * to the control space left and sets MSG_CTRUNC instead of writing a longer one. Control
	 * data with a cmsg_len past the end of the control area is not kernel output: reject it.
	 * (memcpy: the header may sit unaligned when msg_namelen is not a multiple of 8.)
	 */
	ctrl = (unsigned char *)io_uring_recvmsg_name(o) + msgh.msg_namelen;
	for (off = 0; o->controllen - off >= sizeof(struct cmsghdr);
	     off += CMSG_ALIGN(clen)) {
		memcpy(&clen, ctrl + off + offsetof(struct cmsghdr, cmsg_len), sizeof(clen));
		if (clen < sizeof(struct cmsghdr))
			break;
		if (clen > o->controllen - off) {
			ret = -1;
			goto out;
		}
		if (CMSG_ALIGN(clen) >= o->controllen - off)
			break;
	}

	/* walk the control messages the way CMSG_FIRSTHDR/CMSG_NXTHDR users do */
	n = 0;
	for (cmsg = io_uring_recvmsg_cmsg_firsthdr(o, &msgh); cmsg;
	     cmsg = io_uring_recvmsg_cmsg_nexthdr(o, &msgh, cmsg)) {
		acc ^= (unsigned char)cmsg->cmsg_len;
		acc ^= (unsigned char)cmsg->cmsg_level;
		acc ^= (unsigned char)cmsg->cmsg_type;
		if (++n > 4096)
			break;
	}

	/* payload: read every byte the helper says is there */
	p = io_uring_recvmsg_payload(o, &msgh);
	plen = io_uring_recvmsg_payload_length(o, (int)len, &msgh);
	for (i = 0; i < plen; i++)
		acc ^= p[i];
	sink = acc;
out:
	free(buf);
	return ret;
}
