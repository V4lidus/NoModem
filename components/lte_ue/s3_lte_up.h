/* SPDX-License-Identifier: AGPL-3.0-or-later */
#ifndef S3_LTE_UP_H_
#define S3_LTE_UP_H_

/* User plane of the default EPS bearer: IPv4/UDP (RFC 791/768/1071), DNS (RFC 1035), PDCP data PDUs of an AM
 * DRB (TS 36.323 6.2.3, 12-bit SN, 128-EEA2, BEARER = DRB id - 1, TS 33.401 B.1.3) and the DRB's RLC AM
 * entities. Pure logic, caller-owned state; keys stay in s3_lte_as_sec. */

#include "lte_ue.h"
#include "s3_lte_attach.h"
#include "s3_lte_nas.h"

/* IPv4 / UDP */

enum {
	S3_LTE_IPV4_HEADER = 20,
	S3_LTE_UDP_HEADER = 8,
	S3_LTE_IP_PROTO_UDP = 17,
	S3_LTE_DNS_PORT = 53,
};

/* Internet checksum (RFC 1071) of data plus `initial` (a partial sum such as the pseudo-header's). */
uint16_t s3_lte_inet_checksum(const uint8_t *data, size_t size, uint32_t initial);

/* IPv4 (no options, DF, TTL 64) and UDP headers around the payload already at out + 28, checksums filled.
 * Returns the IPv4 length or -EINVAL / -ENOSPC. */
int s3_lte_udp_build(const uint8_t src[4], const uint8_t dst[4], uint16_t sport, uint16_t dport,
		     uint16_t ip_id, size_t payload_size, uint8_t *out, size_t capacity);

struct s3_lte_udp {
	const uint8_t *payload;	/* Points into the packet. */
	uint16_t size;		/* UDP payload bytes */
	uint16_t sport, dport;
	uint8_t src[4], dst[4];
};

/* Parse an IPv4 UDP packet with checksums. Returns 0, -EBADMSG, -EPROTONOSUPPORT (not IPv4/UDP) or
 * -ENOTSUP (a fragment). */
int s3_lte_udp_parse(const uint8_t *ip, size_t size, struct s3_lte_udp *out);

/* DNS */

enum { S3_LTE_DNS_HEADER = 12, S3_LTE_DNS_TYPE_A = 1, S3_LTE_DNS_CLASS_IN = 1, S3_LTE_DNS_MAX_A = 4 };

/* Standard recursive query, one question; name: dotted labels, no trailing dot. Returns the length or
 * -EINVAL / -ENOSPC. */
int s3_lte_dns_query(uint16_t id, const char *name, uint16_t qtype, uint8_t *out,
		     size_t capacity);

struct s3_lte_dns_reply {
	uint16_t id;
	bool truncated;		/* TC */
	uint16_t questions, answers;
	uint8_t a_count;	/* A records (class IN) kept in a[], in answer order */
	uint8_t a[S3_LTE_DNS_MAX_A][4];
};

/* Parse a DNS response. Returns 0, -EBADMSG or -ENODATA (truncated answers, header still valid). */
int s3_lte_dns_parse(const uint8_t *msg, size_t size, struct s3_lte_dns_reply *out);

/* PDCP data PDUs of a DRB with a 12-bit SN */

enum { S3_LTE_PDCP_DRB_HEADER = 2, S3_LTE_PDCP_DRB_SN_BITS = 12 };

/* Header (D/C = 1, SN = count mod 4096) at pdu[0..1]; the SDU at pdu + 2 is ciphered in place with 128-EEA2
 * when key is not NULL. Returns 0, -EINVAL or -EIO. */
int s3_lte_pdcp_drb_protect(const uint8_t *key, uint8_t bearer, uint8_t direction,
			    uint32_t count, uint8_t *pdu, size_t size);

/* DL RLC AM receiver of the DRB */

/* In-order receiver with one SDU buffer; with a store PDUs ahead of VR(R) are held, without one dropped
 * (counted in gaps) and the STATUS NACKs VR(R). Segments of SN VR(R) are taken in byte order. An SDU over
 * S3_LTE_UP_SDU_BYTES (PDCP header + 1500-byte IP) is counted as -EMSGSIZE. */
enum { S3_LTE_UP_SDU_BYTES = 1502 };

struct s3_lte_up_rlc_rx {
	uint16_t vr_r;		/* Next expected SN */
	uint16_t sdu_size;	/* Bytes of the open SDU (may exceed the buffer) */
	bool sdu_open;
	bool status_needed;	/* A poll arrived: s3_lte_up_status() owes the eNodeB a STATUS */
	bool partial;		/* Some of SN VR(R) arrived (seg_so bytes of it in order) */
	uint16_t seg_so;
	uint16_t pdus;
	int16_t sent_ack_sn;	/* ACK_SN of our last STATUS PDU on the air, -1 none */
	/* reply_watch: the eNodeB's STATUS ACKed every query PDU while no DRB data had come; cleared by a data PDU or
	 * our NACK STATUS (expect_n per query, at most S3_LTE_UP_EXPECT_NACKS). */
	bool expect;
	uint8_t expect_n;
	uint16_t expect_at;
	/* Highest SN heard ahead of VR(R), VR(R) when none. */
	uint16_t high;
	/* The last data PDU whose poll armed status_needed; its HARQ copies do not arm it again. */
	uint16_t poll_sn, poll_so, poll_at;
	/* after_msg4 of our last NACK STATUS on the air, 0 none. */
	uint16_t nack_at;
	/* after_msg4 of the PDU that left an SDU open. */
	uint16_t open_at;
};

/* Receive store (sockets hold only): AMD PDUs and segments 1..31 SNs ahead of VR(R) kept raw and delivered in SN
 * order; a record per piece (slot[], size 0 = free), bytes packed in pool[]. Pieces bringing nothing new are not
 * kept. Attached zeroed by the owner after s3_lte_up_start(); NULL: no store. max: most records in use.
 * S3_LTE_UP_POOL_BYTES: a 1500-byte IP packet whose first piece comes last. */
enum {
	S3_LTE_UP_HELD = 16,		/* Piece records */
	S3_LTE_UP_POOL_BYTES = 1600,
};

struct s3_lte_up_held {
	uint16_t sn;
	uint16_t size;		/* Raw PDU bytes, 0 = a free record */
	uint16_t at;		/* They start at pool[at] */
	uint16_t so, end;	/* Its data field is bytes so..end - 1 of the PDU's */
	bool lsf;		/* ... and ends with the PDU's last byte */
};

struct s3_lte_up_store {
	struct s3_lte_up_held slot[S3_LTE_UP_HELD];
	uint8_t max;
	uint16_t used;		/* Pool bytes in use: pool[0..used - 1] */
	uint8_t pool[S3_LTE_UP_POOL_BYTES];
};

/* One DNS round trip on the default bearer */

#ifndef S3_LTE_UP_DNS_NAME
#define S3_LTE_UP_DNS_NAME "example.com"
#endif

/* PDCP + IPv4 + UDP + DNS header + name (length + 2) + QTYPE/QCLASS: 59 bytes for example.com. */
enum {
	S3_LTE_UP_UL_BYTES = 2 + S3_LTE_IPV4_HEADER + S3_LTE_UDP_HEADER + S3_LTE_DNS_HEADER +
			     sizeof(S3_LTE_UP_DNS_NAME) + 1 + 4,
	/* DNS queries per bearer, one every S3_LTE_SESSION_TICK_MS. */
	S3_LTE_UP_QUERIES_MAX = S3_LTE_SESSION_MAX,
};

enum s3_lte_up_state { S3_LTE_UP_IDLE = 0, S3_LTE_UP_QUERY = 1, S3_LTE_UP_ANSWERED = 2 };

struct s3_lte_up_rx_result {
	int16_t error;		/* 0, or the negative errno of the last failed SDU */
	uint16_t delta;		/* after_msg4 of the first DNS answer */
	uint16_t sport;
	uint8_t src[4];
	struct s3_lte_dns_reply dns;
};

/* Caller-owned; zero it to start. */
struct s3_lte_up {
	uint8_t state;		/* enum s3_lte_up_state */
	uint8_t lcid, lcg, bearer;	/* LCID, LCG for the BSR, PDCP BEARER (drb_id - 1) */
	bool cipher;		/* 128-EEA2 with K_UPenc (AS security active, EEA2) */
	uint8_t ue_ip[4], dns_ip[4];
	uint32_t ul_count, dl_count;	/* Next PDCP COUNT each way */
	uint16_t dns_id, sport;
	uint16_t ul_size;	/* PDCP PDU bytes of the first packet (ul_pdu, or the held link's slot) */
	bool held;		/* Hold mode (s3_softsim_hold_first): s3_lte_up_watching, the open-SDU NACK */
	/* Session: the fields above are query 0's. answered: bit k, query k's answer arrived; holes: NACKs of PDUs no
	 * longer kept; heard: DRB PDUs received when the current query started. */
	uint8_t query, holes;
	uint16_t hole_sn;
	uint32_t answered;
	struct s3_lte_up_store *store;	/* DL receive store, NULL none (above) */
	uint16_t heard_pdus, heard_status;
	uint8_t tried;		/* Owner's flag: a query was attempted */
	int8_t error;		/* Owner's: why no query was built, 0 if none */
	struct s3_lte_up_rlc_rx rx;
	uint16_t status_pdus;
	struct s3_lte_up_rx_result reply;	/* First DNS answer to our ID */
	/* The DRB's UL RLC AM transmitter (swapped into the SRB1 send loop) and the PDCP PDU it sends. */
	struct s3_lte_srb1_tx tx;
	struct s3_lte_rlc_retx retx;
	/* 0 off; the query loop's end (after_msg4), poll resends queued, bytes requeued at the loop end. */
	uint8_t watch, polls;
	uint16_t query_end, requeued;
	uint8_t ul_pdu[S3_LTE_UP_UL_BYTES];	/* the one-shot query's PDCP PDU */
	uint8_t sdu[S3_LTE_UP_SDU_BYTES];	/* DL reassembly, deciphered in place */
};

/* Configure from the attach (IPv4 address, DNS server, DRB, AS security); COUNTs and RLC restart.
 * Returns 0, -ENODATA (no IPv4 bearer, DNS server or DRB) or -ENOTSUP (not AM 12-bit, or EEA not 0/2). */
int s3_lte_up_start(struct s3_lte_up *up, const struct s3_lte_bearer *bearer,
		    const struct s3_lte_as_sec *as);

/* Build the PDCP PDU of a DNS query (type A) to the DNS server at the next UL COUNT into up->ul_pdu; up->tx
 * becomes a fresh RLC AM transmitter, not yet queued. Returns the PDCP length or -errno. */
int s3_lte_up_dns_query(struct s3_lte_up *up, const struct s3_lte_as_sec *as, const char *name,
			uint16_t id, uint16_t sport, uint16_t ip_id);

/* Keep the query's AMD PDUs for RLC retransmission: a DRB STATUS then queues each NACK_SN up to
 * S3_LTE_RLC_MAX_RETX times. */
void s3_lte_up_resend_start(struct s3_lte_up *up);

/* Exchange the DRB transmitter with *tx (byte by byte: no stack copy). */
void s3_lte_up_swap_tx(struct s3_lte_up *up, struct s3_lte_srb1_tx *tx);

/* One DL-SCH MAC PDU: the DRB SDU goes through RLC, PDCP, IPv4/UDP and DNS. Returns 1 when it completed our
 * DNS answer, 0 otherwise (errors in up->reply.error), or the MAC demux errno. */
int s3_lte_up_rx_mac(struct s3_lte_up *up, const struct s3_lte_as_sec *as, const uint8_t *mac,
		     size_t size, unsigned delta);

/* RLC AMD PDU of the DRB (no MAC header); as s3_lte_up_rx_mac(). */
int s3_lte_up_rx_rlc(struct s3_lte_up *up, const struct s3_lte_as_sec *as, const uint8_t *pdu,
		     size_t size, unsigned delta);

/* STATUS PDU for the DRB's DL: ACK_SN = VR(R), or every SN VR(R)..high not held NACKed (36.322 6.2.1.6) as
 * many as fit, ACK_SN the first SN not listed. 4 bytes with 1 NACK, 5 with 2, 7 with 3, 8 with 4. With a store,
 * SNs partly received are NACKed by their missing byte ranges while that fits. Returns its length, -ENOSPC or
 * -EINVAL. Does not clear status_needed: s3_lte_up_status_sent() does once it is on the air. */
int s3_lte_up_status(const struct s3_lte_up *up, uint8_t *out, size_t capacity);
void s3_lte_up_status_sent(struct s3_lte_up *up, const uint8_t *pdu, size_t size, unsigned delta);

/* Getting the answer after the query (from s3_lte_up_watch): requeue un-ACKed HARQ blocks to RLC; NACK VR(R)
 * while expect is set (S3_LTE_UP_EXPECT_MS after the eNodeB's STATUS); poll (the last PDU, P = 1) if nothing
 * is heard; hold other uplink S3_LTE_UP_HOLD_MS after the loop, up to S3_LTE_UP_HOLD_MAX_MS while partial. */
enum {
	S3_LTE_UP_EXPECT_MS = 110, S3_LTE_UP_OPEN_MS = 60, S3_LTE_UP_POLL_MS = 150, S3_LTE_UP_POLL_EVERY_MS = 100,
	S3_LTE_UP_POLLS = 4, S3_LTE_UP_HOLD_MS = 300, S3_LTE_UP_HOLD_MAX_MS = 450,
	S3_LTE_UP_HOLD_NACK_MS = 120, S3_LTE_UP_EXPECT_NACKS = 2,
	/* A polled PDU's HARQ copies come 8 ms apart (5 copies). */
	S3_LTE_UP_POLL_COPY_MS = 40,
};

/* Start the watch at the query loop's end and requeue its open blocks. Returns the bytes requeued. */
unsigned s3_lte_up_watch(struct s3_lte_up *up, unsigned query_end);

/* The watch is on and the answer has not come; in hold mode also while a DL burst is unfinished (a TCP peer's
 * bare ACK often comes before its data). */
static inline bool s3_lte_up_watching(const struct s3_lte_up *up)
{
	return up->watch && (up->state == S3_LTE_UP_QUERY ||
			     (up->held && up->state == S3_LTE_UP_ANSWERED &&
			      (up->rx.partial || up->rx.high != up->rx.vr_r || up->rx.sdu_open)));
}

/* Other uplink (SRB1 replies and STATUS) waits at delta; next: when the next session query starts, 0 none. */
bool s3_lte_up_hold(const struct s3_lte_up *up, unsigned delta, unsigned next);

/* Query 0's reply has a hole. */
#define s3_lte_up_hole(up) ((up)->rx.partial || (up)->rx.high != (up)->rx.vr_r)
/* The hole wait lasts S3_LTE_UP_HOLE_MS from the last PDU with the hole, at most to query end + HOLE_CAP_MS. */
enum { S3_LTE_UP_HOLE_MS = 250, S3_LTE_UP_HOLE_CAP_MS = 2000 };
/* The hole wait (query 0 only, until answered or closed): only our own sends wait it out. */
bool s3_lte_up_hole_hold(const struct s3_lte_up *up, unsigned delta, unsigned hole_at);
/* Knocks wait out the hole only before the TA deadline less one full send (at least S3_LTE_UP_TA_MARGIN_MS). */
enum { S3_LTE_UP_TA_MARGIN_MS = 80 };
bool s3_lte_up_knock_held(const struct s3_lte_up *up, unsigned delta, unsigned hole_at, unsigned ta_deadline,
			  unsigned send_ms);

/* A STATUS NACK of VR(R) is due at delta without a poll (see above). */
bool s3_lte_up_nack_due(const struct s3_lte_up *up, unsigned delta);

/* Queue the poll resend when due at delta: 0, or -EALREADY (not due, heard, or used up). */
int s3_lte_up_poll(struct s3_lte_up *up, unsigned delta);

/* Aimed listen after a DRB uplink loop seeded at base: (t - base) % 8 alternating 0, 1 per slot. The eNodeB's
 * resend after our STATUS mostly sits at base + 8k, else + 1. */
static inline unsigned s3_lte_up_next_aim(unsigned delta, unsigned base, unsigned left,
					  unsigned round)
{
	return delta + ((base + ((left + round + 1U) & 1U) - delta) & 7U);
}

/* Hold mode (lte_ue.h, lte_ue_hold): packet k of a held link takes query k's slot. s3_lte_up_ip_next copies the IP
 * packet behind the PDCP header (at most LTE_UE_HOLD_MTU bytes, the caller's slot). With a sink, every DL IP packet goes to it and
 * the first after packet k marks k answered. NULL sink: DNS only. */
typedef void (*s3_lte_up_sink_fn)(void *arg, const uint8_t *ip, size_t size);
void s3_lte_up_set_sink(s3_lte_up_sink_fn sink, void *arg);
int s3_lte_up_ip_first(struct s3_lte_up *up, const struct s3_lte_as_sec *as, uint8_t *slot, size_t capacity,
		       const uint8_t *ip, size_t size);
int s3_lte_up_ip_next(struct s3_lte_up *up, const struct s3_lte_as_sec *as, uint8_t *slot, size_t capacity,
		      const uint8_t *ip, size_t size, unsigned k, unsigned delta);

/* Firmware only (s3_softsim_provision.c): the attach's user plane */

/* s3_lte_up_start() from the last attach, random DNS ID, source port and IP ID, then the DNS query for
 * S3_LTE_UP_DNS_NAME. *pdu valid until the next attach. Returns its length or -errno. */
int s3_softsim_udp_query(const uint8_t **pdu);

/* Hold mode: packet 0 / k from the hold's source. The first call of a try starts the user plane and tells the
 * hold the address, then returns -EAGAIN (also while no packet waits). */
int s3_softsim_hold_first(const uint8_t **pdu);
int s3_softsim_hold_next(unsigned k, unsigned delta);
/* The running hold's callbacks, NULL outside lte_ue_hold. */
struct lte_ue_hold;
void s3_softsim_hold_set(const struct lte_ue_hold *hold);
/* Hold mode: the link is still wanted (no hold, or no keep callback: true). */
bool s3_softsim_hold_keep(void);

/* s3_lte_up_swap_tx() on the session's DRB transmitter. */
struct s3_lte_srb1_tx;
void s3_softsim_udp_swap(struct s3_lte_srb1_tx *tx);

/* s3_lte_up_rx_mac() with the session's K_UPenc; 0 when no query is out. */
int s3_softsim_udp_rx_mac(const uint8_t *mac, size_t size, unsigned delta);

/* A poll asked for a DRB STATUS not yet sent, or s3_lte_up_nack_due at delta. */
bool s3_softsim_udp_status_due(unsigned delta);

/* The DRB's STATUS PDU (s3_lte_up_status) once a query is out, else 0. */
int s3_softsim_udp_status(uint8_t *out, size_t capacity);

/* The session's user plane (rach_dl_listen reads and drives it). */
struct s3_lte_up *s3_softsim_udp(void);

/* That STATUS PDU went out: clears the poll. */
void s3_softsim_udp_status_sent(const uint8_t *pdu, size_t size, unsigned delta);

/* RLC retransmission of the query: at most S3_SOFTSIM_UDP_RESEND_LOOPS send loops per attempt. */
enum { S3_SOFTSIM_UDP_RESEND_LOOPS = 4 };
void s3_softsim_udp_resend_start(void);
bool s3_softsim_udp_resend_due(void);
void s3_softsim_udp_resend_done(int sr, int seed);
/* Knock resume: the DRB transmitter's HARQ as s3_lte_srb1_knocked(), and two more resend loops. */
void s3_softsim_udp_knocked(void);

#endif
