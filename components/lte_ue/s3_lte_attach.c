/* SPDX-License-Identifier: AGPL-3.0-or-later */
#include "s3_lte_attach.h"
#include "s3_lte_dl.h"

#include <errno.h>
#include <string.h>

int s3_lte_attach_setup_complete(const struct s3_lte_attach_request *request,
				uint8_t *out, size_t capacity)
{
	if (!request || !request->imsi || !out || request->transaction > 3 ||
	    request->plmn_index < 1 || request->plmn_index > 6 ||
	    strnlen(request->imsi, 16) != 15 || strspn(request->imsi, "0123456789") != 15) {
		return -EINVAL;
	}

	enum { pdn_header = 4, pdn_at = 21 };
	/* PCO (TS 24.008 10.5.6.3): PPP config protocol, DNS server IPv4 request. */
	static const uint8_t pco_dns[] = {0x27, 4, 0x80, 0x00, 0x0d, 0x00};
	uint8_t nas[pdn_at + sizeof(pco_dns)] = {
		0x07, 0x41, 0x71, /* Plain EPS Attach Request with no NAS key set. */
		8, 0x09, 0, 0, 0, 0, 0, 0, 0, /* Odd-length BCD IMSI. */
		2, request->eea_algorithms, request->eia_algorithms,
		0, 5, /* ESM container length. */
		0x02, 0x01, 0xd0, 0x11, 0xd1, /* Initial IPv4 PDN with protected ESM info. */
	};
	size_t size = pdn_at + 1;
	if (request->pdn_pco) {
		/* No ESM information transfer flag: the DNS request goes in the PDN request. */
		memcpy(nas + pdn_at, pco_dns, sizeof(pco_dns));
		nas[pdn_at - pdn_header - 1] = pdn_header + sizeof(pco_dns);
		size = sizeof(nas);
	}
	if (capacity < size + 3) return -ENOSPC;

	const char *digit = request->imsi;
	nas[4] |= (uint8_t)(digit[0] - '0') << 4;
	for (unsigned i = 1; i < 15; i += 2) nas[5 + i / 2] = (digit[i] - '0') | ((digit[i + 1] - '0') << 4);

	/* UPER leaves the NAS length and octets one bit short of alignment; the final zero is padding. */
	out[0] = 0x20U | (request->transaction << 1);
	out[1] = (request->plmn_index - 1U) << 1;
	out[2] = (size << 1) | (nas[0] >> 7);
	for (size_t i = 1; i < size; i++) out[2 + i] = (nas[i - 1] << 1) | (nas[i] >> 7);
	out[2 + size] = nas[size - 1] << 1;
	return (int)size + 3;
}

int s3_lte_attach_srb1(const struct s3_lte_attach_request *request,
		      uint8_t *out, size_t capacity)
{
	enum { header_size = 1, mac_i_size = 4 };
	if (!out) return -EINVAL;
	if (capacity < header_size + mac_i_size) return -ENOSPC;
	int len = s3_lte_attach_setup_complete(request, out + header_size,
					       capacity - header_size - mac_i_size);
	if (len < 0) return len;

	out[0] = 0; /* Initial SRB1 PDCP sequence number. */
	memset(out + header_size + len, 0, mac_i_size);
	return header_size + len + mac_i_size;
}

enum { implicit_header = 1, am_header = 2, short_bsr_size = 2, srb1_lcid = 1 };

static uint8_t tx_lcid(const struct s3_lte_srb1_tx *tx)
{
	return tx->lcid ? tx->lcid : srb1_lcid;
}

static uint8_t short_bsr(unsigned lcg, size_t queued_bytes)
{
	/* Never ask for more than one block the S3 can build (S3_LTE_BSR_CAP_BYTES): the rest is reported again. */
	if (queued_bytes > S3_LTE_BSR_CAP_BYTES) queued_bytes = S3_LTE_BSR_CAP_BYTES;
	/* TS 36.321 table 6.1.3.1-1; the last level covers the largest SRB1 SDU plus its RLC header. */
	static const uint8_t upper_bound[] = {0, 10, 12, 14, 17, 19, 22, 26, 31, 36,
					     42, 49, 57, 67, 78, 91, 107, 125, 146};
	unsigned index = 1;
	while (index < sizeof(upper_bound) && queued_bytes > upper_bound[index]) index++;
	return (lcg << 6) | index;
}

static int srb1_segment(const struct s3_lte_srb1_segment *segment, uint8_t *out,
			size_t block_size, unsigned retry_bytes, uint8_t buffer_status, uint8_t lcid)
{
	enum { short_bsr_lcid = 29, padding_lcid = 31 };
	/* The SDU may span many blocks (a held link's packet, LTE_UE_HOLD_MTU); each AMD PDU stays within one
	 * MAC SDU with a 7-bit L field. */
	if (!segment || !segment->pdcp_pdu || !out || segment->offset >= segment->pdcp_size ||
	    segment->pdcp_size > UINT16_MAX || segment->sequence_number > 1023) {
		return -EINVAL;
	}
	size_t overhead = implicit_header + am_header + (buffer_status ? short_bsr_size : 0);
	if (block_size <= overhead) return -ENOSPC;
	if (block_size - overhead > 127 - am_header) return -EMSGSIZE;	/* blocks are at most 128 bytes */

	size_t remaining = segment->pdcp_size - segment->offset;
	size_t available = block_size - overhead;
	if (retry_bytes > available || retry_bytes > remaining) return -EMSGSIZE;
	size_t count = remaining < available ? remaining : available;
	if (retry_bytes) count = retry_bytes;
	size_t padding = available - count;
	size_t mac_header;
	if (buffer_status) {
		if (padding != 0) return -EINVAL;
		out[0] = 0x20 | short_bsr_lcid;
		out[1] = lcid;
		out[2] = buffer_status;
		mac_header = 3;
	} else if (padding <= 2) {
		memset(out, 0x20 | padding_lcid, padding);
		out[padding] = lcid;
		mac_header = padding + implicit_header;
	} else {
		out[0] = 0x20 | lcid;
		out[1] = am_header + count;
		out[2] = padding_lcid;
		mac_header = 3;
	}

	bool ends_sdu = count == remaining;
	uint8_t *rlc = out + mac_header;
	/* RLC AM data PDU, ten-bit SN, poll at the SDU end; FI gives the SDU boundaries. */
	rlc[0] = 0x80U | (ends_sdu ? 0x20U : 0x08U) |
		 (segment->offset != 0 ? 0x10U : 0) | (segment->sequence_number >> 8);
	rlc[1] = (uint8_t)segment->sequence_number;
	memcpy(rlc + am_header, segment->pdcp_pdu + segment->offset, count);
	if (padding > 2) memset(rlc + am_header + count, 0, padding - 2);
	return count;
}

/* [padding] [BSR] one MAC SDU of n <= 127 bytes on lcid [padding]. Returns where the SDU goes. */
static int mac_single(uint8_t lcid, uint8_t buffer_status, size_t n, uint8_t *out, size_t block_size)
{
	enum { short_bsr_lcid = 29, padding_lcid = 31 };
	bool bsr = buffer_status != 0;
	size_t need = (bsr ? 2 : 0) + implicit_header + n;
	if (block_size < need) return -ENOSPC;
	size_t padding = block_size - need, at = 0;
	if (padding <= 2) {
		memset(out, 0x20 | padding_lcid, padding);
		at = padding;
		if (bsr) out[at++] = 0x20 | short_bsr_lcid;
		out[at++] = lcid;
	} else {
		if (bsr) out[at++] = 0x20 | short_bsr_lcid;
		out[at++] = 0x20 | lcid;
		out[at++] = (uint8_t)n;
		out[at++] = padding_lcid;
	}
	if (bsr) out[at++] = buffer_status;
	memset(out + at + n, 0, block_size - at - n);
	return (int)at;
}

/* [padding] [BSR] SRB1 control PDU [padding]. Returns 0 bytes of PDCP data. */
static int srb1_control(const struct s3_lte_srb1_tx *tx, const struct s3_lte_srb1_tb *block,
			uint8_t *out, size_t block_size)
{
	if (block->pad) {
		/* MAC padding only: one padding subheader (LCID 31, E = 0), then padding (36.321 6.1.2). */
		out[0] = 31;
		memset(out + 1, 0, block_size - 1);
		return 0;
	}
	if (block->phr && block->phr != S3_LTE_BSR_ONLY) {
		/* PHR (LCID 26) and the short BSR, then padding (36.321 6.1.2, 6.1.3.6). */
		enum { phr_lcid = 26, bsr_lcid = 29, pad_lcid = 31 };
		if (block_size < 4) return -ENOSPC;
		size_t pad = block_size - 4, at = 0;
		if (pad <= 2) {
			memset(out, 0x20 | pad_lcid, pad);
			at = pad;
		}
		out[at++] = 0x20 | phr_lcid;
		out[at++] = (pad > 2 ? 0x20 : 0) | bsr_lcid;
		if (pad > 2) out[at++] = pad_lcid;
		out[at++] = (uint8_t)(block->phr - 1U);
		out[at++] = block->buffer_status;
		memset(out + at, 0, block_size - at);
		return 0;
	}
	size_t n = tx->control_size;
	if (block->phr || (n == 0 && block->buffer_status)) {
		/* The short BSR alone, then padding (TS 36.321 6.1.2). */
		enum { bsr_lcid = 29, pad_lcid = 31 };
		if (block_size < 2) return -ENOSPC;
		size_t pad = block_size - 2, at = 0;
		if (pad <= 2) {
			memset(out, 0x20 | pad_lcid, pad);
			at = pad;
			out[at++] = bsr_lcid;
		} else {
			out[at++] = 0x20 | bsr_lcid;
			out[at++] = pad_lcid;
		}
		out[at++] = block->buffer_status;
		memset(out + at, 0, block_size - at);
		return 0;
	}
	if (n == 0 || n > sizeof(tx->control)) return -EINVAL;
	int at = mac_single(tx_lcid(tx), block->buffer_status, n, out, block_size);
	if (at < 0) return at;
	memcpy(out + at, tx->control, n);
	return 0;
}

/* RLC AM retransmission (s3_lte_rlc_retx) */

enum { segment_header = 4, rlc_pdu_max = 127 };

static size_t retx_queued(const struct s3_lte_rlc_retx *r)
{
	size_t n = 0;
	for (unsigned i = 0; i < r->queued; i++) n += r->queue[i].end - r->queue[i].so;
	return n;
}

/* A new block from the queue head: the whole AMD PDU if it fits (RF = 0), else a segment; a BSR if more stays. */
static int retx_fill(const struct s3_lte_srb1_tx *tx, struct s3_lte_srb1_tb *block, size_t size)
{
	const struct s3_lte_rlc_retx *r = tx->retx;
	const unsigned k = (r->queue[0].sn - r->first_sn) & 1023U;
	const unsigned begin = r->start[k], length = r->start[k + 1] - begin;
	const unsigned so = r->queue[0].so, left = r->queue[0].end - so;
	const size_t total = retx_queued(r);
	size_t room = size > implicit_header ? size - implicit_header : 0;
	size_t header = so == 0 && left == length && room >= am_header + left ? am_header : segment_header;
	if (room < header + 1) return -ENOSPC;
	size_t count = room - header < left ? room - header : left;
	uint8_t bsr = 0;
	if (total > count && room >= segment_header + short_bsr_size + 1) {
		room -= short_bsr_size;
		if (room < am_header + left) header = segment_header;
		count = room - header < left ? room - header : left;
		bsr = short_bsr(tx->logical_channel_group, total - count + segment_header);
	}
	if (count > rlc_pdu_max - header) count = rlc_pdu_max - header;
	block->offset = (uint16_t)(begin + so);
	block->bytes = (uint16_t)count;
	block->so = (uint8_t)so;
	block->buffer_status = bsr;
	block->log = r->queue[0].log;
	block->resend = S3_LTE_RLC_RESEND | S3_LTE_RLC_RESEND_NEW |
			(header == segment_header ? S3_LTE_RLC_RESEND_SEGMENT : 0) |
			(so + count == length ? S3_LTE_RLC_RESEND_LSF : 0) |
			(total == count && tx->submitted >= tx->length ? S3_LTE_RLC_RESEND_POLL : 0);
	return 0;
}

/* The block's AMD PDU (RF = 0) or segment (RF = 1, LSF, 15-bit SO), built from the block alone so HARQ
 * retransmissions repeat it (36.322 6.2.1.4/6.2.1.5, 6.2.2.6). Returns the data bytes. */
static int retx_build(const struct s3_lte_srb1_tx *tx, const struct s3_lte_srb1_tb *block,
		      uint8_t *out, size_t block_size)
{
	const bool segment = block->resend & S3_LTE_RLC_RESEND_SEGMENT;
	/* Offsets below retx->base belong to the previous SDU (prev). */
	const unsigned base = tx->retx ? tx->retx->base : 0U;
	const bool prev = block->offset < base;
	const uint8_t *sdu = prev ? tx->retx->prev : tx->pdcp;
	const size_t length = prev ? base : tx->length, offset = prev ? block->offset : block->offset - base;
	const size_t header = segment ? segment_header : am_header, end = offset + block->bytes;
	if (!sdu || !block->bytes || end > length || header + block->bytes > rlc_pdu_max) return -EINVAL;
	int at = mac_single(tx_lcid(tx), block->buffer_status, header + block->bytes, out, block_size);
	if (at < 0) return at;
	uint8_t *pdu = out + at;
	pdu[0] = 0x80U | (segment ? 0x40U : 0) | (block->resend & S3_LTE_RLC_RESEND_POLL ? 0x20U : 0) |
		 (offset ? 0x10U : 0) | (end < length ? 0x08U : 0) | (block->sequence >> 8);
	pdu[1] = (uint8_t)block->sequence;
	if (segment) {
		pdu[2] = block->resend & S3_LTE_RLC_RESEND_LSF ? 0x80U : 0;
		pdu[3] = block->so;
	}
	memcpy(pdu + header, sdu + offset, block->bytes);
	return block->bytes;
}

static void retx_record(struct s3_lte_rlc_retx *r, const struct s3_lte_srb1_tb *block)
{
	unsigned k = (block->sequence - r->first_sn) & 1023U;
	if (k != r->pdus || k >= S3_LTE_RLC_RETX_PDUS) return;
	r->start[k] = (uint16_t)(r->base + block->offset);
	r->start[k + 1] = (uint16_t)(r->base + block->offset + block->bytes);
	r->pdus = (uint8_t)(k + 1U);
}

static void retx_commit(struct s3_lte_rlc_retx *r, const struct s3_lte_srb1_tb *block)
{
	if (!r->queued || r->queue[0].sn != block->sequence || r->queue[0].so != block->so) return;
	r->queue[0].so = (uint8_t)(r->queue[0].so + block->bytes);
	if (block->log < S3_LTE_RLC_RETX_LOG) r->log[block->log].sent += (uint8_t)block->bytes;
	if (r->queue[0].so < r->queue[0].end) return;
	r->queued--;
	memmove(r->queue, r->queue + 1, r->queued * sizeof(r->queue[0]));
}

static void retx_acked(struct s3_lte_srb1_tx *tx, const struct s3_lte_srb1_tb *block, int sign)
{
	if (block->resend && tx->retx && block->log < S3_LTE_RLC_RETX_LOG) {
		tx->retx->log[block->log].acked += (uint8_t)(sign * (int)block->bytes);
	}
}

void s3_lte_srb1_resend_arm(struct s3_lte_srb1_tx *tx, bool armed)
{
	struct s3_lte_rlc_retx *r = tx ? tx->retx : NULL;
	if (!r) return;
	size_t queued = retx_queued(r);
	if (armed && !r->armed) {
		r->debit = (uint16_t)(queued < tx->acknowledged ? queued : tx->acknowledged);
		tx->acknowledged -= r->debit;
	} else if (!armed && r->armed) {
		tx->acknowledged += queued < r->debit ? queued : r->debit;
		r->debit = 0;
	}
	r->armed = armed;
}

int s3_lte_rlc_retx_queue(struct s3_lte_rlc_retx *r, unsigned sn, unsigned k, unsigned so, unsigned end,
			  unsigned delta, bool poll)
{
	bool waiting = false;
	for (unsigned q = 0; q < r->queued; q++) waiting |= r->queue[q].sn == sn && r->queue[q].end == end;
	/* reply_watch polls are outside the budget of real NACKs. */
	const bool max = !poll && r->count[k] >= S3_LTE_RLC_MAX_RETX;
	if (waiting || (!max && r->queued == S3_LTE_RLC_RETX_QUEUE)) return -1;
	const unsigned row = r->logs;
	if (row < S3_LTE_RLC_RETX_LOG) {
		r->logs++;
		r->log[row] = (struct s3_lte_rlc_retx_log){
			.sn = (uint16_t)sn, .delta = (uint16_t)delta, .sr = -1, .seed = -1,
			.so = (uint8_t)so, .end = (uint8_t)end, .retx = (uint8_t)(r->count[k] + !(max || poll)),
			.result = max ? S3_LTE_RLC_RETX_MAX : S3_LTE_RLC_RETX_QUEUED,
		};
	}
	if (max) return 0;
	r->count[k] += !poll;
	r->queue[r->queued].sn = (uint16_t)sn;
	r->queue[r->queued].so = (uint8_t)so;
	r->queue[r->queued].end = (uint8_t)end;
	r->queue[r->queued++].log = (uint8_t)row;
	return 1;
}

void s3_lte_rlc_retx_status(struct s3_lte_rlc_retx *r, const struct s3_lte_rlc_status *status, unsigned delta)
{
	for (unsigned i = 0; i < status->nacks; i++) {
		const unsigned k = (status->nack_sn[i] - r->first_sn) & 1023U;
		if (k >= r->pdus) continue;	/* Not one of ours, or not sent */
		const unsigned length = r->start[k + 1] - r->start[k];
		unsigned so = 0, end = length;
		if (status->segment[i]) {
			so = status->so_start[i];
			if (status->so_end[i] != 0x7fffU && status->so_end[i] + 1U < end) end = status->so_end[i] + 1U;
		}
		if (so >= end) continue;
		const unsigned at = r->status_at;
		if (at && delta + 1U != at && delta + 1U < at + S3_LTE_RLC_RETX_HOLDOFF_MS) continue;
		if (s3_lte_rlc_retx_queue(r, status->nack_sn[i], k, so, end, delta, false) >= 0) {
			r->status_at = (uint16_t)(delta + 1U);
		}
	}
}

/* Owed under its SN: flushed by a knock, or a guessed copy with no credit. */
static bool srb1_owed(const struct s3_lte_srb1_tb *block)
{
	return block->ndi == S3_LTE_SRB1_NDI_FLUSHED || (block->owed && !block->acknowledged);
}

static int srb1_flushed(const struct s3_lte_srb1_tx *tx, unsigned skip)
{
	for (unsigned i = 0; i < S3_LTE_FDD_UL_HARQ_PROCESSES; i++) {
		if (i != skip && srb1_owed(&tx->harq[i])) return (int)i;
	}
	return -1;
}

static int srb1_empty(const struct s3_lte_srb1_tx *tx, unsigned skip)
{
	for (unsigned i = 0; i < S3_LTE_FDD_UL_HARQ_PROCESSES; i++) {
		if (i != skip && !tx->harq[i].transmissions) return (int)i;
	}
	return -1;
}

static bool control_deferred(const struct s3_lte_srb1_tx *tx)
{
	return tx->control_pending && tx->control_last &&
	       (tx->submitted < tx->length || srb1_flushed(tx, S3_LTE_FDD_UL_HARQ_PROCESSES) >= 0 ||
		(tx->retx && tx->retx->armed && tx->retx->queued));
}

int s3_lte_srb1_prepare(const struct s3_lte_srb1_tx *tx, unsigned process, unsigned ndi,
		       int dci_rv, uint8_t *mac, size_t size, struct s3_lte_srb1_tb *block)
{
	static const uint8_t rv_of_irv[] = {0, 2, 3, 1};
	static const uint8_t irv_of_rv[] = {0, 3, 1, 2};
	if (process >= S3_LTE_FDD_UL_HARQ_PROCESSES || ndi > 1 || size > UINT16_MAX ||
	    dci_rv < S3_LTE_SRB1_RV_NONADAPTIVE || dci_rv > 3 ||
	    tx->logical_channel_group > 3 || tx_lcid(tx) > 10) return -EINVAL;
	const struct s3_lte_srb1_tb *previous = &tx->harq[process];
	const bool deferred = control_deferred(tx), control = tx->control_pending && !deferred;
	/* The resume's STATUS goes first even on a flushed block's process (that block moves to an empty one). */
	const bool status_first = control && tx->tail_again && srb1_owed(previous) &&
				  srb1_empty(tx, process) >= 0;
	if (previous->stale && ndi == previous->ndi) return -ENODATA;
	if (previous->transmissions && ndi == previous->ndi) {
		if (previous->pad && !tx->pad) return -ENODATA;
		if (previous->size != size) return -EMSGSIZE;
		if (previous->transmissions >= S3_LTE_SRB1_MAX_HARQ_TX) return -ETIMEDOUT;
		*block = *previous;
		block->owed = false;	/* Back in the eNodeB's HARQ; its feedback decides */
		/* A retransmission on a DCI takes the grant's RV. */
		if (dci_rv >= 0) block->irv = irv_of_rv[dci_rv];
	} else if (dci_rv == S3_LTE_SRB1_RV_NONADAPTIVE) {
		return -EINVAL; /* A nonadaptive transmission needs a stored block. */
	} else if (previous->transmissions && !previous->acknowledged && !previous->control &&
		   !status_first) {
		/* A new TB: re-offer the unconfirmed RLC PDU under its original SN so RLC can deduplicate it. */
		*block = (struct s3_lte_srb1_tb){
			.offset = previous->offset, .sequence = previous->sequence,
			.size = size, .bytes = previous->bytes, .ndi = ndi,
			.resend = previous->resend & (uint8_t)~S3_LTE_RLC_RESEND_NEW,
			.so = previous->so, .log = previous->log,
		};
	} else if (control || tx->phr ||
		   (!deferred && previous->transmissions && !previous->acknowledged && !previous->pad &&
		    !previous->phr)) {
		/* The control PDU in a block of its own with a BSR; without one, a pending PHR. */
		*block = (struct s3_lte_srb1_tb){
			.offset = tx->submitted, .sequence = tx->next_sequence, .size = size,
			.ndi = ndi, .control = true, .phr = control ? 0 : tx->phr,
		};
		/* A PHR block reports every byte owed (a STATUS ACK may have zeroed the report and stopped the grants). */
		if (block->phr) (void)s3_lte_srb1_pending(tx, &block->buffer_status);
		if (tx->report_buffer && tx->submitted < tx->length && !block->phr && !tx->tail_again) {
			block->buffer_status = short_bsr(tx->logical_channel_group,
							 tx->length - tx->submitted + am_header);
		}
	} else if (srb1_flushed(tx, process) >= 0) {
		const struct s3_lte_srb1_tb *old = &tx->harq[srb1_flushed(tx, process)];
		*block = (struct s3_lte_srb1_tb){
			.offset = old->offset, .sequence = old->sequence, .size = size, .bytes = old->bytes,
			.ndi = ndi, .resend = old->resend & (uint8_t)~S3_LTE_RLC_RESEND_NEW, .so = old->so,
			.log = old->log,
		};
	} else if (tx->retx && tx->retx->armed && tx->retx->queued) {
		/* RLC retransmission: after a control PDU, before new data (36.322 5.2.1). */
		*block = (struct s3_lte_srb1_tb){.sequence = tx->retx->queue[0].sn, .size = size, .ndi = ndi};
		int ret = retx_fill(tx, block, size);
		if (ret) return ret;
	} else if (tx->submitted >= tx->length) {
		if (!tx->pad) return -ENODATA;
		*block = (struct s3_lte_srb1_tb){.sequence = 1023, .size = size, .ndi = ndi, .control = true,
						 .pad = true};
	} else {
		*block = (struct s3_lte_srb1_tb){
			.offset = tx->submitted, .sequence = tx->next_sequence, .size = size, .ndi = ndi,
			.new_rlc_pdu = true,
		};
		size_t remaining = tx->length - tx->submitted;
		size_t header = implicit_header + am_header;
		const size_t tail = deferred ? tx->control_size : 0;	/* The tail STATUS owed */
		if (tx->report_buffer && size > header + short_bsr_size && (size - header < remaining || tail)) {
			size_t sent = size - header - short_bsr_size;
			block->buffer_status = short_bsr(tx->logical_channel_group,
							 (sent < remaining ? remaining - sent + am_header : 0) + tail);
		}
	}
	block->rv = rv_of_irv[block->irv];
	block->irv = (block->irv + 1U) % 4U;
	block->transmissions++;
	if (block->control) return srb1_control(tx, block, mac, size);
	if (block->resend) return retx_build(tx, block, mac, size);
	const struct s3_lte_srb1_segment segment = {
		.pdcp_pdu = tx->pdcp, .pdcp_size = tx->length,
		.offset = block->offset, .sequence_number = block->sequence,
	};
	int used = srb1_segment(&segment, mac, size, block->bytes, block->buffer_status, tx_lcid(tx));
	if (used >= 0) block->bytes = used;
	return used;
}

uint16_t s3_lte_srb1_pending(const struct s3_lte_srb1_tx *tx, uint8_t *bsr)
{
	size_t data = tx->length > tx->submitted ? tx->length - tx->submitted : 0;
	for (unsigned i = 0; i < S3_LTE_FDD_UL_HARQ_PROCESSES; i++) {
		if (srb1_owed(&tx->harq[i])) data += tx->harq[i].bytes;
	}
	const size_t bytes = data + (tx->control_pending ? tx->control_size : 0);
	*bsr = bytes ? short_bsr(tx->logical_channel_group, bytes + (data ? am_header : 0)) :
		       (uint8_t)(tx->logical_channel_group << 6);
	return (uint16_t)(bytes < UINT16_MAX ? bytes : UINT16_MAX);
}

bool s3_lte_knock_left(unsigned stops, unsigned after_msg4, unsigned window)
{
	if (!window) return stops < S3_LTE_KNOCK_STOPS && after_msg4 <= S3_LTE_KNOCK_LATEST_MS;
	return stops < S3_LTE_KNOCK_SESSION_STOPS && after_msg4 + S3_LTE_KNOCK_END_MS <= window;
}

bool s3_lte_knock_due(unsigned stops, bool bearer, bool done, unsigned noseed_run,
		      unsigned answer_at, unsigned after_msg4, unsigned window)
{
	return bearer && !done && s3_lte_knock_left(stops, after_msg4, window) &&
	       (noseed_run >= 2 || (answer_at && after_msg4 >= answer_at));
}

void s3_lte_session_start(struct s3_lte_session *s, unsigned queries, unsigned now)
{
	if (queries > S3_LTE_SESSION_MAX) queries = S3_LTE_SESSION_MAX;
	*s = (struct s3_lte_session){.queries = (uint8_t)queries, .started = 1, .t0 = (uint16_t)now};
	if (queries > 1) s->due = (uint16_t)(now + S3_LTE_SESSION_TICK_MS);
}

unsigned s3_lte_session_end(const struct s3_lte_session *s)
{
	if (s->end) return s->end;
	const unsigned end = (unsigned)s->t0 + S3_LTE_SESSION_MS;
	return end < S3_LTE_SESSION_END_MAX ? end : S3_LTE_SESSION_END_MAX;
}

enum s3_lte_session_do s3_lte_session_next(struct s3_lte_session *s, unsigned now,
					   enum s3_lte_session_prev prev, bool answered)
{
	if (!s->due || now < s->due || now >= s3_lte_session_end(s)) return S3_LTE_SESSION_WAIT;
	if (prev != S3_LTE_PREV_SENT) return S3_LTE_SESSION_FINISH;
	if (!answered && now < s->reply_to) return S3_LTE_SESSION_WAIT;
	s->started++;
	s->reply_to = 0;
	/* No next slot past the end: its 16-bit time would wrap to an early, already due one. */
	const unsigned due = (unsigned)s->t0 + s->started * (unsigned)S3_LTE_SESSION_TICK_MS;
	s->due = s->started < s->queries && due < s3_lte_session_end(s) ? (uint16_t)due : 0;
	return S3_LTE_SESSION_QUERY;
}

void s3_lte_session_sent(struct s3_lte_session *s, unsigned k, unsigned now)
{
	if (k >= s->started || k >= S3_LTE_SESSION_MAX || (s->sent[k / 32U] >> (k % 32U)) & 1U) return;
	s->sent[k / 32U] |= 1UL << (k % 32U);
	if (k + 1U == s->started) s->reply_to = (uint16_t)(now + S3_LTE_SESSION_REPLY_MS);
}

void s3_lte_srb1_knocked(struct s3_lte_srb1_tx *tx)
{
	for (unsigned i = 0; i < S3_LTE_FDD_UL_HARQ_PROCESSES; i++) {
		struct s3_lte_srb1_tb *block = &tx->harq[i];
		if (block->transmissions && !block->acknowledged && !block->control && block->bytes) {
			block->ndi = S3_LTE_SRB1_NDI_FLUSHED;
		} else {
			*block = (struct s3_lte_srb1_tb){0};
		}
	}
	tx->report_buffer = true;
}

int s3_lte_knock_anchor(uint64_t *msg4_cycle, unsigned msg4_subframe, uint64_t rar_cycle,
			unsigned rar_subframe, uint32_t cycles_per_subframe)
{
	if (rar_cycle < *msg4_cycle) return -ERANGE;
	const uint64_t d = (rar_cycle - *msg4_cycle + cycles_per_subframe / 2U) / cycles_per_subframe;
	if ((msg4_subframe + d) % 10U != rar_subframe) return -ERANGE;
	*msg4_cycle = rar_cycle - d * cycles_per_subframe;
	return 0;
}

unsigned s3_lte_sr_skip(uint64_t *target, uint64_t now, uint32_t lead, uint32_t period)
{
	unsigned n = 0;
	for (; (int64_t)(*target - now) < (int64_t)lead; n++) *target += period;
	return n;
}

void s3_lte_srb1_drop_padding(struct s3_lte_srb1_tx *tx)
{
	for (unsigned i = 0; i < S3_LTE_FDD_UL_HARQ_PROCESSES; i++) {
		struct s3_lte_srb1_tb *block = &tx->harq[i];
		if (block->pad) *block = (struct s3_lte_srb1_tb){.ndi = block->ndi, .stale = true};
	}
}

void s3_lte_srb1_transmitted(struct s3_lte_srb1_tx *tx, unsigned process,
			    const struct s3_lte_srb1_tb *block)
{
	if (block->transmissions == 1 && block->new_rlc_pdu) {
		if (tx->retx) retx_record(tx->retx, block);
		tx->submitted += block->bytes;
		tx->next_sequence = (tx->next_sequence + 1) & 1023U;
	}
	if (block->transmissions == 1 && block->control && block->phr) tx->phr = 0;
	else if (block->transmissions == 1 && block->control) tx->control_pending = false;
	if (block->transmissions == 1 && (block->resend & S3_LTE_RLC_RESEND_NEW) && tx->retx) {
		retx_commit(tx->retx, block);
	}
	/* A control block on a flushed block's process moves that block to an empty process first. */
	if (block->transmissions == 1 && block->control && tx->tail_again &&
	    srb1_owed(&tx->harq[process])) {
		const int empty = srb1_empty(tx, process);
		if (empty >= 0) {
			tx->harq[empty] = tx->harq[process];
			tx->harq[empty].ndi = S3_LTE_SRB1_NDI_FLUSHED;	/* not in that process's HARQ */
		}
	}
	tx->harq[process] = *block;
	for (unsigned i = 0; i < S3_LTE_FDD_UL_HARQ_PROCESSES && block->transmissions == 1 && !block->control; i++) {
		struct s3_lte_srb1_tb *old = &tx->harq[i];
		if (srb1_owed(old) && old->sequence == block->sequence &&
		    old->offset == block->offset && old->so == block->so) *old = (struct s3_lte_srb1_tb){0};
	}
}

void s3_lte_srb1_feedback(struct s3_lte_srb1_tx *tx, unsigned process, int ack)
{
	struct s3_lte_srb1_tb *block = &tx->harq[process];
	if (ack == 1 && block->transmissions && !block->acknowledged) {
		block->acknowledged = true;
		tx->acknowledged += block->bytes;
		if (block->buffer_status) tx->report_buffer = false;
		retx_acked(tx, block, 1);
		/* The resume's STATUS is on the air; the same bytes go again as the tail. */
		if (tx->tail_again && block->control && !block->phr && !block->pad && !tx->control_pending) {
			tx->tail_again = false;
			tx->control_pending = tx->control_last = true;
		}
	}
}

int s3_lte_srb1_grant(struct s3_lte_srb1_tx *tx, unsigned process, unsigned ndi)
{
	if (process >= S3_LTE_FDD_UL_HARQ_PROCESSES || ndi > 1) return 0;
	struct s3_lte_srb1_tb *block = &tx->harq[process];
	if (block->stale && ndi != block->ndi) block->stale = false;
	if (!block->transmissions || !block->acknowledged || block->confirmed) return 0;
	if (ndi != block->ndi) {
		block->confirmed = true;
		tx->confirmed += block->bytes;
		return 0;
	}
	block->acknowledged = false;
	tx->acknowledged -= block->bytes;
	retx_acked(tx, block, -1);
	if (block->buffer_status) tx->report_buffer = true;
	return 1;
}

int s3_lte_srb1_queue(struct s3_lte_srb1_tx *tx, const uint8_t *pdcp, size_t length)
{
	if (!tx || !pdcp || length == 0 || length > 127 - am_header) return -EINVAL;
	if (tx->submitted < tx->length) return -EBUSY;
	for (unsigned i = 0; i < S3_LTE_FDD_UL_HARQ_PROCESSES; i++) {
		const struct s3_lte_srb1_tb *block = &tx->harq[i];
		if (block->transmissions && !block->acknowledged &&
		    block->transmissions < S3_LTE_SRB1_MAX_HARQ_TX) return -EBUSY;
	}
	tx->pdcp = pdcp;
	tx->length = length;
	tx->submitted = tx->acknowledged = tx->confirmed = 0;
	tx->report_buffer = true;
	for (unsigned i = 0; i < S3_LTE_FDD_UL_HARQ_PROCESSES; i++) {
		struct s3_lte_srb1_tb *block = &tx->harq[i];
		*block = block->stale ? (struct s3_lte_srb1_tb){.ndi = block->ndi, .stale = true} :
					(struct s3_lte_srb1_tb){0};
	}
	return 0;
}

int s3_lte_srb1_queue_copy(struct s3_lte_srb1_tx *tx, uint8_t *store, size_t capacity,
			   const uint8_t *pdcp, size_t length)
{
	if (!store || length > capacity) return -ENOSPC;
	int ret = s3_lte_srb1_queue(tx, pdcp, length);
	if (ret) return ret;
	memmove(store, pdcp, length);
	tx->pdcp = store;
	return 0;
}

void s3_lte_rlc_retx_carry(struct s3_lte_rlc_retx *r, unsigned next_sn, const uint8_t *prev, unsigned prev_size)
{
	unsigned keep = 0;
	while (keep < r->pdus && r->start[keep] < r->base) keep++;
	const unsigned n = r->pdus - keep;
	const bool whole = n && ((r->first_sn + r->pdus) & 1023U) == next_sn && r->start[keep] == r->base &&
			   r->start[r->pdus] == r->base + prev_size && r->base + prev_size <= UINT16_MAX;
	unsigned q = 0;
	for (unsigned i = 0; i < r->queued; i++) {
		if (whole && ((r->queue[i].sn - r->first_sn) & 1023U) >= keep) r->queue[q++] = r->queue[i];
	}
	r->queued = (uint8_t)q;
	r->loops = 0;
	if (!whole) {
		r->first_sn = (uint16_t)next_sn;
		r->pdus = r->base = 0;
		r->prev = NULL;
		return;
	}
	for (unsigned i = 0; i <= n; i++) r->start[i] = (uint16_t)(r->start[keep + i] - r->base);
	memmove(r->count, r->count + keep, n);
	memset(r->count + n, 0, sizeof(r->count) - n);
	r->first_sn = (uint16_t)((r->first_sn + keep) & 1023U);
	r->pdus = (uint8_t)n;
	r->base = (uint16_t)prev_size;
	r->prev = prev;
}

unsigned s3_lte_srb1_requeue(struct s3_lte_srb1_tx *tx, unsigned delta, unsigned min_tx)
{
	struct s3_lte_rlc_retx *r = tx->retx;
	unsigned bytes = 0;
	for (unsigned i = 0; r && i < S3_LTE_FDD_UL_HARQ_PROCESSES; i++) {
		struct s3_lte_srb1_tb *block = &tx->harq[i];
		const unsigned k = (block->sequence - r->first_sn) & 1023U;
		if (block->transmissions < min_tx || !block->transmissions || block->acknowledged || block->control ||
		    !block->bytes || k >= r->pdus ||
		    s3_lte_rlc_retx_queue(r, block->sequence, k, block->so, block->so + block->bytes, delta, false) <= 0) {
			continue;
		}
		block->acknowledged = true;
		tx->acknowledged += block->bytes;
		bytes += block->bytes;
	}
	return bytes;
}

int s3_lte_srb1_queue_carry(struct s3_lte_srb1_tx *tx, struct s3_lte_rlc_retx *r, uint8_t *const store[2],
			    const uint8_t *pdcp, size_t length, unsigned delta, bool force)
{
	if (length > 40) return -ENOSPC;
	if (tx->submitted < tx->length) return -EBUSY;
	/* A block abandoned at maxHARQ-Tx un-ACKed (with force, any un-ACKed one) is owed. */
	const unsigned queued = r->queued;
	if (tx->retx == r) (void)s3_lte_srb1_requeue(tx, delta, force ? 1U : S3_LTE_SRB1_MAX_HARQ_TX);
	const int owed = tx->retx == r ? (int)(r->queued - queued) : 0;
	/* forced: a block the record cannot take is left to RLC: the reply is never dropped. */
	if (force) (void)s3_lte_srb1_delivered(tx);
	const uint8_t *prev = tx->pdcp;
	const size_t prev_size = tx->length;
	const int ret = s3_lte_srb1_queue_copy(tx, tx->pdcp == store[0] ? store[1] : store[0], 40, pdcp, length);
	if (ret) return ret;
	if (tx->retx == r && prev) {
		s3_lte_rlc_retx_carry(r, tx->next_sequence, prev, (unsigned)prev_size);
	} else {
		*r = (struct s3_lte_rlc_retx){.enabled = true, .first_sn = (uint16_t)tx->next_sequence};
		tx->retx = r;
	}
	return owed;
}

unsigned s3_lte_listen_next(unsigned earliest, uint8_t *covered)
{
	if (*covered == 0xffU) *covered = 0;
	unsigned t = earliest;
	while (*covered & (1U << (t % 8U))) t++;
	*covered |= (uint8_t)(1U << (t % 8U));
	return t;
}

unsigned s3_lte_srb1_nacked(struct s3_lte_srb1_tx *tx, unsigned nack_sn, unsigned delta)
{
	struct s3_lte_rlc_retx *r = tx->retx;
	if (!r) return 0;
	const struct s3_lte_rlc_status status = {.nacks = 1, .nack_sn = {(uint16_t)nack_sn}};
	s3_lte_rlc_retx_status(r, &status, delta);
	if (!r->queued) return 0;
	s3_lte_srb1_drop_acked(tx);
	return r->queued;
}

void s3_lte_srb1_drop_acked(struct s3_lte_srb1_tx *tx)
{
	for (unsigned i = 0; i < S3_LTE_FDD_UL_HARQ_PROCESSES; i++) {
		if (tx->harq[i].acknowledged) tx->harq[i] = (struct s3_lte_srb1_tb){0};
	}
}

int s3_lte_srb1_delivered(struct s3_lte_srb1_tx *tx)
{
	if (!tx) return -EINVAL;
	if (tx->submitted < tx->length) return -EBUSY;
	for (unsigned i = 0; i < S3_LTE_FDD_UL_HARQ_PROCESSES; i++) {
		struct s3_lte_srb1_tb *block = &tx->harq[i];
		if (!block->transmissions) continue;
		if (block->buffer_status && !block->acknowledged) tx->report_buffer = false;
		block->acknowledged = block->confirmed = true;
	}
	tx->acknowledged = tx->confirmed = tx->submitted;
	return 0;
}

int s3_lte_srb1_control(struct s3_lte_srb1_tx *tx, const uint8_t *pdu, size_t size)
{
	if (!tx || !pdu || size == 0 || size > sizeof(tx->control) || (pdu[0] & 0x80U)) return -EINVAL;
	memcpy(tx->control, pdu, size);
	tx->control_size = (uint8_t)size;
	tx->control_pending = true;
	tx->control_last = tx->tail_again = false;
	return 0;
}

void s3_lte_ta_seed(struct s3_lte_ta_state *state, uint16_t sn_done_tx)
{
	const uint16_t latch = (uint16_t)(sn_done_tx + S3_LTE_TA_COPY);
	state->deadline = (uint16_t)(latch + S3_LTE_TA_TIMER);
	if (state->rephase) return;
	*state = (struct s3_lte_ta_state){.base = latch, .deadline = state->deadline,
					  .src = S3_LTE_TA_LATCH};
}

void s3_lte_ta_knocked(struct s3_lte_ta_state *state, uint16_t msg3)
{
	*state = (struct s3_lte_ta_state){.base = msg3, .deadline = (uint16_t)(msg3 + S3_LTE_TA_TIMER),
					  .src = S3_LTE_TA_LATCH};
}

/* Block k >= k_min whose copies (within +-tol) hold t: off = t - P_k, j its copy. */
static bool ta_copy(unsigned base, unsigned t, unsigned k_min, int tol, unsigned *k, int *off,
		    unsigned *j)
{
	int d = (int)t - (int)base;
	if (d < -tol) return false;
	*k = (unsigned)(d + tol) / S3_LTE_TA_PERIOD;
	*off = d - (int)(*k * S3_LTE_TA_PERIOD);
	*j = (unsigned)(*off + tol) / S3_LTE_TA_COPY;
	int r = *off - (int)(*j * S3_LTE_TA_COPY);
	return *k >= k_min && r <= tol && *j < S3_LTE_TA_COPIES;
}

int s3_lte_ta_next(const struct s3_lte_ta_state *state, uint16_t from, uint8_t *k, uint8_t *j)
{
	const unsigned base = state->base, deadline = state->deadline;
	const bool decoded = state->rephase != 0;
	/* A CE decoded at or after D shows the grid after the extra CE: no cutoff. */
	const bool cut = !decoded || state->last_rephase < deadline;
	const unsigned floor0 = decoded ? state->last_rephase + S3_LTE_TA_GAP : 0;
	unsigned block = decoded ? 0 : 1;
	if (from > base && (from - base) / S3_LTE_TA_PERIOD > block) block = (from - base) / S3_LTE_TA_PERIOD;
	for (;; block++) {
		const unsigned p = base + block * S3_LTE_TA_PERIOD;
		if (p + (S3_LTE_TA_COPIES - 1) * S3_LTE_TA_COPY > UINT16_MAX) return -ENOENT;
		if (cut && p > deadline) {
			if (k) *k = (uint8_t)(block < UINT8_MAX ? block : UINT8_MAX);
			if (j) *j = 0;
			return -ETIME;
		}
		if (block >= S3_LTE_TA_MAX_BLOCK && !state->fresh) return -ENOENT;	/* G2 */
		/* G1: this block already has its fires. */
		const unsigned fire = state->last_fire;
		const bool in_block = fire + 2U >= p && fire <= p + S3_LTE_TA_BLOCK_SPAN;
		if (state->block_fires >= S3_LTE_TA_BLOCK_FIRES && in_block) continue;
		for (unsigned copy = 0; copy < S3_LTE_TA_COPIES; copy++) {
			const unsigned t = p + copy * S3_LTE_TA_COPY - (state->src == S3_LTE_TA_LATCH && copy == 0);
			if (t < from || (block == 0 && t < floor0)) continue;
			if (k) *k = (uint8_t)(block < UINT8_MAX ? block : UINT8_MAX);
			if (j) *j = (uint8_t)copy;
			return (int)t;
		}
	}
}

void s3_lte_ta_fired(struct s3_lte_ta_state *state, uint16_t g)
{
	/* G4: keep the block's first fire; a fire past the block span starts the next block. */
	if (!state->last_fire || g > state->last_fire + S3_LTE_TA_BLOCK_SPAN) {
		state->last_fire = g;
		state->block_fires = 0;
	}
	if (state->block_fires < UINT8_MAX) state->block_fires++;
}

int s3_lte_ta_alive(struct s3_lte_ta_state *state, uint16_t delta)
{
	const unsigned deadline = state->deadline, fire = state->last_fire;
	const unsigned moved = fire + 4U + S3_LTE_TA_TIMER;
	if ((state->rephase && state->last_rephase >= deadline) || !fire || fire >= deadline ||
	    delta < deadline + S3_LTE_TA_ALIVE_AFTER || moved <= deadline || moved > UINT16_MAX) return 0;
	state->deadline = (uint16_t)moved;
	state->fresh = false;
	return S3_LTE_TA_MOVE_FIRE;
}

int s3_lte_ta_rephase(struct s3_lte_ta_state *state, uint16_t d)
{
	unsigned block, j;
	int o;
	const bool on = ta_copy(state->base, d, 0, 2, &block, &o, &j);
	const unsigned deadline = state->deadline;
	const bool cut = !state->rephase || state->last_rephase < deadline;
	if (on && block == 0 && state->src == S3_LTE_TA_EXTRA) {
		unsigned copy = j * S3_LTE_TA_COPY;
		state->base = (uint16_t)(d >= copy ? d - copy : 0);
	} else if (deadline && d >= deadline && d <= deadline + S3_LTE_TA_EXTRA_SPAN) {
		state->base = d;
		state->src = S3_LTE_TA_EXTRA;
	} else if (on) {
		unsigned copy = j * S3_LTE_TA_COPY;
		state->base = (uint16_t)(d >= copy ? d - copy : 0);
		state->src = S3_LTE_TA_DEC;
	} else {
		state->base = d;
		state->src = S3_LTE_TA_EXTRA;
	}
	if (state->rephase < UINT8_MAX) state->rephase++;
	state->last_rephase = d;
	state->fresh = true;
	if (!cut || d < deadline) return 0;
	return d <= deadline + S3_LTE_TA_EXTRA_SPAN ? S3_LTE_TA_MOVE_EXTRA : S3_LTE_TA_MOVE_DEC;
}

size_t s3_lte_srb1_owed_bytes(const struct s3_lte_srb1_tx *tx)
{
	size_t bytes = 0;
	for (unsigned i = 0; i < S3_LTE_FDD_UL_HARQ_PROCESSES; i++) {
		const struct s3_lte_srb1_tb *block = &tx->harq[i];
		if (srb1_owed(block) && !block->acknowledged && !block->control) bytes += block->bytes;
	}
	return bytes;
}
