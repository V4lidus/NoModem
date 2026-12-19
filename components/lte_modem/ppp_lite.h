/* SPDX-License-Identifier: AGPL-3.0-or-later */
/*
 * ppp_lite: the modem's end of a PPP link over a serial line (RFC 1661 LCP, RFC 1662 HDLC-like framing, RFC 1332
 * IPCP, RFC 1877 DNS). Pure logic: no OS, no I/O; the owner feeds received bytes and a millisecond clock, and
 * gets bytes to write and IPv4 packets out through callbacks. One owner task at a time.
 *
 * What the host's pppd sees: a modem that waits for the host to speak first, asks for MRU (the uplink MTU, so the
 * host's ppp0 gets that MTU) and no async control map, hands out the address and DNS server it is given
 * (ppp_lite_set_address), and re-runs IPCP when the address changes. No authentication, IPv4 only.
 */
#ifndef PPP_LITE_H_
#define PPP_LITE_H_

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

enum {
	PPP_LITE_RX_MAX = 1500 + 8,	/* largest frame taken in (address, control, protocol, 1500, FCS) */
	PPP_LITE_RESTART_MS = 3000,	/* Configure-Request resend (RFC 1661 4.6) */
	PPP_LITE_MAX_CONFIGURE = 10,
};

/* The modem's own end of the link, as the host sees it (IPCP: our IP-Address). */
#define PPP_LITE_OWN_IP 0x0a404040U	/* 10.64.64.64 */

enum ppp_lite_state { PPP_LITE_STARTING, PPP_LITE_REQ_SENT, PPP_LITE_ACK_RCVD, PPP_LITE_ACK_SENT, PPP_LITE_OPENED };

struct ppp_lite_ops {
	/* Bytes for the serial line (one frame may come in several calls, never mixed with another). */
	void (*write)(void *arg, const uint8_t *bytes, size_t size);
	/* An IPv4 packet from the host. */
	void (*ip)(void *arg, const uint8_t *packet, size_t size);
	/* A line for the log (may be NULL). */
	void (*log)(void *arg, const char *line);
	void *arg;
};

struct ppp_lite_cp {
	uint8_t state;		/* enum ppp_lite_state */
	uint8_t id;		/* our last Configure-Request's identifier */
	uint8_t tries;		/* Configure-Requests sent without an Ack */
	uint8_t want;		/* bits of the options we still ask for */
	uint32_t resend_at;	/* ms; 0: no timer */
};

struct ppp_lite_stats {
	uint32_t rx_frames, rx_bad_fcs, rx_too_long, rx_ip, tx_ip, tx_ip_drop, rx_ip_drop;
};

struct ppp_lite {
	struct ppp_lite_ops ops;
	uint16_t mru;		/* the most we take in an IPv4 packet: what we ask the host to send at most */
	uint16_t peer_mru;	/* the most the host takes (1500 until it says) */
	uint32_t magic, peer_magic;
	uint32_t ip, dns;	/* the host's address and DNS server, network order; ip 0: none yet */
	uint32_t ipcp_ip;	/* the address the open IPCP gave */
	struct ppp_lite_cp lcp, ipcp;
	uint32_t now;
	/* Receive deframer */
	bool escape, hunting;
	uint16_t rx_len;
	uint8_t rx[PPP_LITE_RX_MAX];
	struct ppp_lite_stats stats;
};

/* Start fresh. mru: the largest IPv4 packet the host may send us (the uplink MTU); magic: a random number. */
void ppp_lite_init(struct ppp_lite *p, const struct ppp_lite_ops *ops, uint16_t mru, uint32_t magic);

/* The address and DNS server to hand out (network byte order, as in memory); ip 0: none (IPCP waits). A new
 * address while IPCP is open re-runs IPCP. */
void ppp_lite_set_address(struct ppp_lite *p, uint32_t ip, uint32_t dns);

/* Bytes from the serial line, and the clock (ms, any start). */
void ppp_lite_input(struct ppp_lite *p, const uint8_t *bytes, size_t size, uint32_t now_ms);

/* The clock alone: resends Configure-Requests when due. */
void ppp_lite_tick(struct ppp_lite *p, uint32_t now_ms);

/* An IPv4 packet for the host. 0, -1 when IPCP is not open or it is bigger than the host takes. */
int ppp_lite_send_ip(struct ppp_lite *p, const uint8_t *packet, size_t size);

/* IPCP is open: IPv4 packets flow. */
static inline bool ppp_lite_up(const struct ppp_lite *p)
{
	return p->ipcp.state == PPP_LITE_OPENED;
}

#ifdef __cplusplus
}
#endif

#endif /* PPP_LITE_H_ */
