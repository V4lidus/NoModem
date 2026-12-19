/* SPDX-License-Identifier: AGPL-3.0-or-later */
#ifndef S3_LTE_ATTACH_H_
#define S3_LTE_ATTACH_H_

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

struct s3_lte_attach_request {
	const char *imsi;
	uint8_t transaction;
	uint8_t plmn_index;
	uint8_t eea_algorithms;
	uint8_t eia_algorithms;
	/* false: ESM information transfer flag set, DNS PCO goes in the ESM Information Response (TS 24.301 6.6.1.2);
	 * true: DNS PCO in the PDN Connectivity Request itself (5 more bytes, one round trip fewer). */
	bool pdn_pco;
};

/* Initial EPS attach and IPv4 PDN request in RRCConnectionSetupComplete-r8. Returns the UL-DCCH PDU length or a
 * negative errno. */
int s3_lte_attach_setup_complete(const struct s3_lte_attach_request *request,
				uint8_t *out, size_t capacity);

int s3_lte_attach_srb1(const struct s3_lte_attach_request *request,
		      uint8_t *out, size_t capacity);

struct s3_lte_srb1_segment {
	const uint8_t *pdcp_pdu;
	size_t pdcp_size;
	size_t offset;
	uint16_t sequence_number;
};

enum { S3_LTE_FDD_UL_HARQ_PROCESSES = 8 };

/* irv: CURRENT_IRV (TS 36.321 5.4.2.2), index into RV order 0, 2, 3, 1. control: carries tx->control.
 * pad: MAC padding only (sequence 1023). resend: S3_LTE_RLC_RESEND_* flags of an RLC retransmission. */
struct s3_lte_srb1_tb {
	uint16_t offset, sequence, size, bytes;
	uint8_t ndi, transmissions, rv, irv, buffer_status;
	bool acknowledged, confirmed, new_rlc_pdu, control, pad;
	uint8_t resend, so;
	uint8_t log : 7;	/* the RLC resend log row (0..S3_LTE_RLC_RETX_LOG) */
	/* A guessed copy with no credit: re-offered by a new block like a flushed one. */
	uint8_t owed : 1;
	uint8_t stale : 1;	/* s3_lte_srb1_drop_padding: a dropped padding block's NDI, nothing stored */
	uint8_t phr : 7;	/* a control block carrying tx->phr (PH index + 1), 0 none */
};

enum { S3_LTE_SRB1_CONTROL_BYTES = 8 };

/* RLC AM retransmission of NACKed AMD PDUs (TS 36.322 5.2.1); NULL retx keeps no record. While armed,
 * s3_lte_srb1_prepare() sends the queue after a pending control PDU and before new data: whole PDUs (RF = 0)
 * or segments cut to the grant (RF = 1), P = 1 on the block that empties the queue. */
enum {
	/* AMD PDUs kept: one SDU's, or a DRB session's previous and current query's. A held link's packet (up to
	 * LTE_UE_HOLD_MTU + 2 PDCP bytes) is cut to the grants: about 3 pieces at the grants a capped BSR asks for
	 * (S3_LTE_BSR_CAP_BYTES), many more at 7-byte seed grants. A piece past the record cannot be resent by RLC. */
	S3_LTE_RLC_RETX_PDUS = 160,
	S3_LTE_RLC_RETX_QUEUE = 4,	/* NACKed PDUs or byte ranges waiting */
	S3_LTE_RLC_RETX_LOG = 4,	/* log rows ("RLC resend" lines) */
	S3_LTE_RLC_MAX_RETX = 4,	/* retransmissions of one AMD PDU (maxRetxThreshold here) */
	S3_LTE_RLC_RESEND = 1, S3_LTE_RLC_RESEND_SEGMENT = 2, S3_LTE_RLC_RESEND_LSF = 4,
	S3_LTE_RLC_RESEND_POLL = 8, S3_LTE_RLC_RESEND_NEW = 16,
};

/* The eNodeB sends each DL TB up to five times 8 ms apart: a NACK this soon after the last one is a copy. */
enum { S3_LTE_RLC_RETX_HOLDOFF_MS = 40 };

/* Outcome of a log row; sent/acked bytes outrank the send loop's result. */
enum s3_lte_rlc_retx_result {
	S3_LTE_RLC_RETX_QUEUED, S3_LTE_RLC_RETX_NO_SR, S3_LTE_RLC_RETX_NO_SEED,
	S3_LTE_RLC_RETX_UNSENT, S3_LTE_RLC_RETX_MAX,
};

struct s3_lte_rlc_retx_log {
	uint16_t sn, delta;	/* NACK_SN, after_msg4 of the STATUS */
	int16_t sr, seed;	/* the send loop's SR and seed grant, -1 none */
	uint8_t so, end, sent, acked, retx, result;	/* bytes so..end-1; retx: count after queueing */
};

struct s3_lte_rlc_retx {
	bool enabled, armed;
	uint8_t pdus, queued, logs, loops;
	uint16_t first_sn;	/* SN of the SDU's first AMD PDU (start[0]) */
	uint16_t debit;		/* bytes taken off tx->acknowledged while armed */
	uint16_t status_at;	/* after_msg4 + 1 of the last STATUS that queued a NACK, 0 none */
	/* DRB session: PDUs starting below base belong to the previous SDU (prev); start[] is relative to base. */
	uint16_t base;
	const uint8_t *prev;
	uint16_t start[S3_LTE_RLC_RETX_PDUS + 1];	/* PDCP offset where PDU k began; start[pdus]: end */
	uint8_t count[S3_LTE_RLC_RETX_PDUS];		/* retransmissions queued per PDU */
	struct { uint16_t sn; uint8_t so, end, log; } queue[S3_LTE_RLC_RETX_QUEUE];	/* bytes so..end-1 */
	struct s3_lte_rlc_retx_log log[S3_LTE_RLC_RETX_LOG];
};

/* Queue bytes so..end-1 of AMD PDU sn for retransmission (poll: outside the S3_LTE_RLC_MAX_RETX budget).
 * Returns -1 already waiting or full, 0 at S3_LTE_RLC_MAX_RETX, 1 queued. */
int s3_lte_rlc_retx_queue(struct s3_lte_rlc_retx *r, unsigned sn, unsigned k, unsigned so, unsigned end,
			  unsigned delta, bool poll);
/* Queue a STATUS PDU's NACKs (SOend 0x7fff = to the end). */
struct s3_lte_rlc_status;
void s3_lte_rlc_retx_status(struct s3_lte_rlc_retx *r, const struct s3_lte_rlc_status *status, unsigned delta);

struct s3_lte_srb1_tx {
	const uint8_t *pdcp;
	size_t length, submitted, acknowledged, confirmed;
	uint16_t next_sequence;
	uint8_t logical_channel_group;
	/* MAC LCID: 0 means SRB1 (LCID 1); a DRB sets its own (3 and up). */
	uint8_t lcid;
	bool report_buffer;
	/* RLC STATUS PDU for the downlink, sent ahead of new data once queued. */
	bool control_pending;
	uint8_t control_size;
	uint8_t control[S3_LTE_SRB1_CONTROL_BYTES];
	/* Nothing to send: a padding-only block (no BSR: 0 could stop grants, more would fake data). */
	bool pad;
	/* PH index + 1 of one PHR (36.321 6.1.3.6) to send, 0 none: the next new block is PHR + short BSR + padding. */
	uint8_t phr;
	struct s3_lte_srb1_tb harq[S3_LTE_FDD_UL_HARQ_PROCESSES];
	/* DRB session only. control_last: the control PDU goes after the last data block (the tail STATUS);
	 * tail_again: it goes first and is owed again as the tail once ACKed. */
	bool control_last, tail_again;
	struct s3_lte_rlc_retx *retx;	/* RLC retransmission state, NULL none */
};

/* maxHARQ-Tx (n5). */
enum { S3_LTE_SRB1_MAX_HARQ_TX = 5 };

/* RV argument of s3_lte_srb1_prepare() for a nonadaptive retransmission (no DCI). */
enum { S3_LTE_SRB1_RV_NONADAPTIVE = -1 };

/* RV of a DCI format 0 grant (TS 36.213 table 8.6.1-1). */
static inline int s3_lte_srb1_dci_rv(unsigned mcs)
{
	return mcs >= 29 ? (int)mcs - 28 : 0;
}

/* DCI 0 with I_MCS 29, CQI request and <= 4 PRB: aperiodic CQI only, no UL-SCH TB (TS 36.213 8.6.1/8.6.2). */
static inline bool s3_lte_srb1_grant_has_tb(unsigned mcs, bool cqi_request, unsigned prbs)
{
	return !(mcs == 29 && cqi_request && prbs <= 4);
}

/* Build without advancing the queue; commit only after the radio launch. dci_rv: the grant's RV or
 * S3_LTE_SRB1_RV_NONADAPTIVE (continues the RV order, TS 36.321 5.4.2.2); a new TB starts at RV 0. */
int s3_lte_srb1_prepare(const struct s3_lte_srb1_tx *tx, unsigned process, unsigned ndi,
		       int dci_rv, uint8_t *mac, size_t size, struct s3_lte_srb1_tb *block);
/* Bytes waiting on tx and, in *bsr, the short BSR for them. */
uint16_t s3_lte_srb1_pending(const struct s3_lte_srb1_tx *tx, uint8_t *bsr);

/* Knock: with a bearer, on the second SR in a row without a seed grant or when the answer timer ran out.
 * It first listens for a grant (eNodeB alive), else tries up to knock PRACH + Msg3 (C-RNTI CE, short BSR,
 * marker ccch[0] = S3_LTE_KNOCK_MARKER). Limits in s3_lte_knock_left. */
enum {
	S3_LTE_KNOCK_STOPS = 3, S3_LTE_KNOCK_LATEST_MS = 7500,
	S3_LTE_KNOCK_SESSION_STOPS = 8, S3_LTE_KNOCK_END_MS = 600,
	S3_LTE_KNOCK_ANSWER_MS = 1000, S3_LTE_KNOCK_MARKER = 0x3B,
};
bool s3_lte_knock_left(unsigned stops, unsigned after_msg4, unsigned window);
bool s3_lte_knock_due(unsigned stops, bool bearer, bool done, unsigned noseed_run,
		      unsigned answer_at, unsigned after_msg4, unsigned window);

/* A session of up to S3_LTE_SESSION_MAX queries (a held link's uplink packets) on one bearer: query j is due at
 * t0 + TICK * j and starts once the previous one is sent and answered, or REPLY_MS after it was sent. Ends at
 * s3_lte_session_end. MAX is the record's room: a hold of S3_LTE_HOLD_END_MS has at most END / TICK slots.
 * Pure: no radio, no log. */
enum {
	S3_LTE_SESSION_MAX = 120, S3_LTE_SESSION_TICK_MS = 500, S3_LTE_SESSION_REPLY_MS = 160,
	S3_LTE_SESSION_MS = 10000, S3_LTE_SESSION_END_MAX = 15500,
	/* Hold mode: the link's end, ms after Msg4 (uint16 ms). */
	S3_LTE_HOLD_END_MS = 60000,
};
enum s3_lte_session_do { S3_LTE_SESSION_WAIT, S3_LTE_SESSION_FINISH, S3_LTE_SESSION_QUERY };
enum s3_lte_session_prev { S3_LTE_PREV_SENT, S3_LTE_PREV_PART, S3_LTE_PREV_NONE };
struct s3_lte_session {
	uint8_t queries, started;
	/* query 0's start; the next tick, 0 none; the current query's listen end, 0 not fully sent */
	uint16_t t0, due, reply_to;
	uint16_t end;	/* 0: t0 + S3_LTE_SESSION_MS (at most S3_LTE_SESSION_END_MAX); else this end (hold mode) */
	uint32_t sent[(S3_LTE_SESSION_MAX + 31) / 32];	/* bit k: query k fully sent */
};
void s3_lte_session_start(struct s3_lte_session *s, unsigned queries, unsigned now);
/* The session's end, ms after Msg4: MIN(t0 + S3_LTE_SESSION_MS, S3_LTE_SESSION_END_MAX), or s->end when set. */
unsigned s3_lte_session_end(const struct s3_lte_session *s);
/* What the listen loop does at now; QUERY opens query started - 1. */
enum s3_lte_session_do s3_lte_session_next(struct s3_lte_session *s, unsigned now,
					   enum s3_lte_session_prev prev, bool answered);
/* Query k fully sent at now (the first time counts): the last query's listen starts. */
void s3_lte_session_sent(struct s3_lte_session *s, unsigned k, unsigned now);
/* Resume after a knock (the eNodeB flushed HARQ): every un-ACKed RLC data block is re-offered as a new TB under
 * its original SN (RLC deduplicates), before new data; RLC SNs and PDCP untouched, the BSR counts them. */
enum { S3_LTE_SRB1_NDI_FLUSHED = 2 };
void s3_lte_srb1_knocked(struct s3_lte_srb1_tx *tx);
/* Re-anchor msg4_cycle on a knock try's RAR capture, keeping whole subframes. -ERANGE: the RAR is not on the
 * predicted subframe (drift over 0.5 ms). */
int s3_lte_knock_anchor(uint64_t *msg4_cycle, unsigned msg4_subframe, uint64_t rar_cycle,
			unsigned rar_subframe, uint32_t cycles_per_subframe);
/* SR occasion: add period cycles to *target until it leads now by lead. Returns the periods added. */
unsigned s3_lte_sr_skip(uint64_t *target, uint64_t now, uint32_t lead, uint32_t period);
enum { S3_LTE_WINDOW_MAX = 13000 };
/* Largest buffer size a short BSR reports (36.321 table 6.1.3.1-1, index 15: up to 91 bytes). The eNodeB sizes its
 * grant to the BSR; a block over 128 bytes cannot be built (lte_ue_setup.c, the 7-bit MAC L field), so a larger
 * packet is reported as this much and asked for again block by block. It is the largest report an 80-byte
 * packet ever made, so links with small packets see the same grants as before. */
enum { S3_LTE_BSR_CAP_BYTES = 91 };
/* Control-only block with the short BSR alone: srsENB adds 256 bytes per DRB block without a BSR, so its
 * grants never stop by themselves. */
enum { S3_LTE_BSR_ONLY = 127 };

/* End of a send loop: padding blocks keep only their NDI; a later grant with that NDI returns -ENODATA. */
void s3_lte_srb1_drop_padding(struct s3_lte_srb1_tx *tx);
void s3_lte_srb1_transmitted(struct s3_lte_srb1_tx *tx, unsigned process,
			    const struct s3_lte_srb1_tb *block);
void s3_lte_srb1_feedback(struct s3_lte_srb1_tx *tx, unsigned process, int ack);

/* Record the NDI of any DCI for the process. The DCI outranks PHICH (TS 36.321 5.4.2.1): the same NDI after
 * an ACK withdraws it. Returns 1 if an ACK was withdrawn. */
int s3_lte_srb1_grant(struct s3_lte_srb1_tx *tx, unsigned process, unsigned ndi);

/* Queue the next SRB1 PDCP PDU once the previous one is delivered (-EBUSY otherwise); RLC SNs continue. */
int s3_lte_srb1_queue(struct s3_lte_srb1_tx *tx, const uint8_t *pdcp, size_t length);
/* s3_lte_srb1_queue() on a copy in store (lives as long as the SDU). -ENOSPC: too big. */
int s3_lte_srb1_queue_copy(struct s3_lte_srb1_tx *tx, uint8_t *store, size_t capacity,
			   const uint8_t *pdcp, size_t length);
/* SRB1: queue the AMD PDU nack_sn on tx->retx, then drop the ACKed blocks. Returns the PDUs waiting. */
unsigned s3_lte_srb1_nacked(struct s3_lte_srb1_tx *tx, unsigned nack_sn, unsigned delta);
/* Queue an SRB1 reply into the unused store slot and keep the previous reply's PDUs in r; blocks abandoned at
 * maxHARQ-Tx (force: any un-ACKed one) are owed as RLC resends. Returns the blocks owed, -ENOSPC or -EBUSY. */
int s3_lte_srb1_queue_carry(struct s3_lte_srb1_tx *tx, struct s3_lte_rlc_retx *r, uint8_t *const store[2],
			    const uint8_t *pdcp, size_t length, unsigned delta, bool force);
/* Sent data blocks with >= min_tx HARQ tx and no ACK are queued as RLC resends; returns their bytes. */
unsigned s3_lte_srb1_requeue(struct s3_lte_srb1_tx *tx, unsigned delta, unsigned min_tx);
/* Drop ACKed blocks, so a new grant with their NDI carries what is owed. */
void s3_lte_srb1_drop_acked(struct s3_lte_srb1_tx *tx);
/* Move the resend record to the new SDU, keeping the previous one; else restart at next_sn. */
void s3_lte_rlc_retx_carry(struct s3_lte_rlc_retx *r, unsigned next_sn, const uint8_t *prev, unsigned prev_size);
/* The capture time >= earliest whose phase mod 8 is not yet covered. */
unsigned s3_lte_listen_next(unsigned earliest, uint8_t *covered);
/* Bytes in blocks owed under their SN. */
size_t s3_lte_srb1_owed_bytes(const struct s3_lte_srb1_tx *tx);

/* The eNodeB has every submitted byte: mark all blocks ACKed so the next PDU can be queued. -EBUSY while bytes
 * are unsubmitted. */
int s3_lte_srb1_delivered(struct s3_lte_srb1_tx *tx);

/* Send an RLC control PDU in the next new TB, in a block of its own: [BSR] + control PDU + padding. */
int s3_lte_srb1_control(struct s3_lte_srb1_tx *tx, const uint8_t *pdu, size_t size);

/* Arm or disarm sending tx->retx's queue; arming keeps a DRB loop open until PHICH ACKs the resends. */
void s3_lte_srb1_resend_arm(struct s3_lte_srb1_tx *tx, bool armed);

/* TA-CE ACK predictor, in subframes after Msg4. The eNodeB sends a TA CE every 928 ms (five copies 8 ms apart)
 * from base; deadline D = sn_done_tx + 8 + 1920 (TA timer). Blocks after D are not aimed at until a CE decoded
 * at or after D re-phases. Pure: no globals, no I/O. */
enum s3_lte_ta_src { S3_LTE_TA_LATCH, S3_LTE_TA_DEC, S3_LTE_TA_EXTRA };
enum {
	S3_LTE_TA_PERIOD = 928, S3_LTE_TA_COPY = 8, S3_LTE_TA_COPIES = 5,
	S3_LTE_TA_TIMER = 1920, S3_LTE_TA_EXTRA_SPAN = 12,
	/* Minimum gap of a target after the last fire or decode. */
	S3_LTE_TA_GAP = 16,
	/* G1: max fires per block; G2: no block k >= MAX_BLOCK without a re-phase; fires within BLOCK_SPAN are one block. */
	S3_LTE_TA_BLOCK_FIRES = 2, S3_LTE_TA_MAX_BLOCK = 4, S3_LTE_TA_BLOCK_SPAN = 40,
};

struct s3_lte_ta_state {
	uint16_t base;		/* first-copy TTI of the last known TA CE block */
	uint16_t last_rephase;	/* d of the last re-phase (valid when rephase > 0) */
	uint16_t deadline;	/* D, set by the seed, moved by s3_lte_ta_alive */
	/* The block's first ACK fire, 0 none (G4), and its fire count. */
	uint16_t last_fire;
	uint8_t src;		/* enum s3_lte_ta_src of base */
	uint8_t rephase;	/* re-phases so far (saturates at 255) */
	uint8_t block_fires;
	bool fresh;		/* re-phased since the last deadline move (G2) */
};

/* Latch base and deadline (keeps a base a decode already set). */
void s3_lte_ta_seed(struct s3_lte_ta_state *state, uint16_t sn_done_tx);
/* The next copy TTI T >= from to carry the HARQ-ACK (P_k + 8j + e). Sets *k, *j. Returns T, -ETIME past the
 * deadline, -ENOENT past uint16 or G2. */
int s3_lte_ta_next(const struct s3_lte_ta_state *state, uint16_t from, uint8_t *k, uint8_t *j);
/* A decoded TA-CE-only block at d re-phases base. Returns S3_LTE_TA_MOVE_EXTRA/DEC when it lifted the deadline
 * cut, else 0. */
int s3_lte_ta_rephase(struct s3_lte_ta_state *state, uint16_t d);

/* Deadline-move reasons (ta_ack why=). */
enum {
	S3_LTE_TA_MOVE_FIRE = 1,	/* ours: a grant alive at >= D + 30 after a fire before D */
	S3_LTE_TA_MOVE_EXTRA = 2,	/* the eNodeB's extra CE decoded at D .. D + 12: cut lifted */
	S3_LTE_TA_MOVE_DEC = 3,		/* a CE decoded later than D + 12: cut lifted */
	S3_LTE_TA_ALIVE_AFTER = 30,	/* ms past D before a grant counts as evidence */
};
/* An ACK fired on the copy at g (recorded only). */
void s3_lte_ta_fired(struct s3_lte_ta_state *state, uint16_t g);
/* A UL grant at delta >= D + 30 after a fire before D: the eNodeB took that ACK, D moves to its first
 * fire + 4 + 1920. Returns S3_LTE_TA_MOVE_FIRE or 0. */
int s3_lte_ta_alive(struct s3_lte_ta_state *state, uint16_t delta);
/* A knock's Msg3 restarts the eNodeB's TA timer: base = msg3, D = msg3 + S3_LTE_TA_TIMER. */
void s3_lte_ta_knocked(struct s3_lte_ta_state *state, uint16_t msg3);

#endif
