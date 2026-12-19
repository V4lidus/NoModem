/* SPDX-License-Identifier: AGPL-3.0-or-later */
/* ppp_lite: the modem's end of a PPP link (ppp_lite.h). */
#include "ppp_lite.h"

#include <stdarg.h>
#include <stdio.h>
#include <string.h>

enum { proto_ip = 0x0021, proto_lcp = 0xc021, proto_ipcp = 0x8021 };
enum {
	code_conf_req = 1, code_conf_ack, code_conf_nak, code_conf_rej, code_term_req, code_term_ack,
	code_code_rej, code_proto_rej, code_echo_req, code_echo_rep, code_discard_req,
};
/* LCP options (RFC 1661 6, RFC 1662 7.1) */
enum { lcp_mru = 1, lcp_accm = 2, lcp_magic = 5, lcp_pfc = 7, lcp_acfc = 8 };
enum { want_mru = 1, want_accm = 2, want_magic = 4 };
/* IPCP options (RFC 1332, RFC 1877) */
enum { ipcp_address = 3, ipcp_dns1 = 129, ipcp_dns2 = 131 };
enum { want_address = 1 };
/* Room for one option list (ours or the answer to the host's). */
enum { opts_max = 128 };

static void say(struct ppp_lite *p, const char *fmt, ...) __attribute__((format(printf, 2, 3)));
static void say(struct ppp_lite *p, const char *fmt, ...)
{
	if (!p->ops.log) return;
	char line[96];
	va_list ap;
	va_start(ap, fmt);
	vsnprintf(line, sizeof(line), fmt, ap);
	va_end(ap);
	p->ops.log(p->ops.arg, line);
}

static uint16_t get16(const uint8_t *b)
{
	return (uint16_t)(b[0] << 8 | b[1]);
}

static uint32_t get32(const uint8_t *b)
{
	return (uint32_t)b[0] << 24 | (uint32_t)b[1] << 16 | (uint32_t)b[2] << 8 | b[3];
}

static void put16(uint8_t *b, unsigned v)
{
	b[0] = (uint8_t)(v >> 8);
	b[1] = (uint8_t)v;
}

static void put32(uint8_t *b, uint32_t v)
{
	put16(b, v >> 16);
	put16(b + 2, v & 0xffffU);
}

/* An address in network order (as in memory) as a 32-bit big-endian number, and back. */
static uint32_t net_to_host(uint32_t net)
{
	uint8_t b[4];
	memcpy(b, &net, 4);
	return get32(b);
}

static const char *dotted(uint32_t net, char *out)
{
	const uint32_t v = net_to_host(net);
	sprintf(out, "%u.%u.%u.%u", (unsigned)(v >> 24), (unsigned)(v >> 16 & 255U), (unsigned)(v >> 8 & 255U),
		(unsigned)(v & 255U));
	return out;
}

/* HDLC-like framing (RFC 1662): FCS-16, flags, every control character escaped (always allowed). */

static uint16_t fcs16(uint16_t fcs, uint8_t b)
{
	fcs ^= b;
	for (int i = 0; i < 8; i++) fcs = (fcs & 1U) ? (uint16_t)((fcs >> 1) ^ 0x8408U) : (uint16_t)(fcs >> 1);
	return fcs;
}

struct out {
	struct ppp_lite *p;
	uint16_t fcs;
	size_t n;
	uint8_t buf[64];
};

static void out_flush(struct out *o)
{
	if (o->n) o->p->ops.write(o->p->ops.arg, o->buf, o->n);
	o->n = 0;
}

static void out_raw(struct out *o, uint8_t b)
{
	if (o->n == sizeof(o->buf)) out_flush(o);
	o->buf[o->n++] = b;
}

static void out_byte(struct out *o, uint8_t b)
{
	if (b < 0x20U || b == 0x7dU || b == 0x7eU) {
		out_raw(o, 0x7d);
		out_raw(o, b ^ 0x20U);
	} else {
		out_raw(o, b);
	}
}

static void out_data(struct out *o, const uint8_t *b, size_t n)
{
	for (size_t i = 0; i < n; i++) {
		o->fcs = fcs16(o->fcs, b[i]);
		out_byte(o, b[i]);
	}
}

/* One frame: address, control and protocol never compressed; payload a then b. */
static void frame_send(struct ppp_lite *p, uint16_t proto, const uint8_t *a, size_t an, const uint8_t *b, size_t bn)
{
	struct out o = {.p = p, .fcs = 0xffffU};
	const uint8_t head[4] = {0xff, 0x03, (uint8_t)(proto >> 8), (uint8_t)proto};
	out_raw(&o, 0x7e);
	out_data(&o, head, sizeof(head));
	if (an) out_data(&o, a, an);
	if (bn) out_data(&o, b, bn);
	const uint16_t fcs = (uint16_t)~o.fcs;
	out_byte(&o, (uint8_t)fcs);
	out_byte(&o, (uint8_t)(fcs >> 8));
	out_raw(&o, 0x7e);
	out_flush(&o);
}

static void cp_send(struct ppp_lite *p, uint16_t proto, uint8_t code, uint8_t id, const uint8_t *data, size_t n)
{
	uint8_t head[4] = {code, id};
	put16(head + 2, (unsigned)(4U + n));
	frame_send(p, proto, head, sizeof(head), data, n);
}

/* Our Configure-Requests */

static size_t lcp_options(const struct ppp_lite *p, uint8_t *o)
{
	size_t n = 0;
	if (p->lcp.want & want_mru) {
		o[n] = lcp_mru, o[n + 1] = 4, put16(o + n + 2, p->mru);
		n += 4;
	}
	if (p->lcp.want & want_accm) {
		o[n] = lcp_accm, o[n + 1] = 6, put32(o + n + 2, 0);
		n += 6;
	}
	if (p->lcp.want & want_magic) {
		o[n] = lcp_magic, o[n + 1] = 6, put32(o + n + 2, p->magic);
		n += 6;
	}
	return n;
}

static size_t ipcp_options(const struct ppp_lite *p, uint8_t *o)
{
	size_t n = 0;
	if (p->ipcp.want & want_address) {
		o[n] = ipcp_address, o[n + 1] = 6, put32(o + n + 2, PPP_LITE_OWN_IP);
		n += 6;
	}
	return n;
}

static struct ppp_lite_cp *cp_of(struct ppp_lite *p, uint16_t proto)
{
	return proto == proto_lcp ? &p->lcp : &p->ipcp;
}

static void send_conf_req(struct ppp_lite *p, uint16_t proto)
{
	struct ppp_lite_cp *cp = cp_of(p, proto);
	uint8_t o[opts_max];
	const size_t n = proto == proto_lcp ? lcp_options(p, o) : ipcp_options(p, o);
	cp->id++;
	cp->tries++;
	cp->resend_at = (p->now + PPP_LITE_RESTART_MS) | 1U;
	cp_send(p, proto, code_conf_req, cp->id, o, n);
}

/* A layer starts negotiating: fresh counters and the options we want. */
static void cp_begin(struct ppp_lite *p, uint16_t proto)
{
	struct ppp_lite_cp *cp = cp_of(p, proto);
	cp->tries = 0;
	cp->want = proto == proto_lcp ? (want_mru | want_accm | want_magic) : want_address;
	cp->state = PPP_LITE_REQ_SENT;
	send_conf_req(p, proto);
}

/* Layer events */

static void ipcp_down(struct ppp_lite *p, const char *why)
{
	if (p->ipcp.state == PPP_LITE_OPENED) say(p, "ppp: IP down (%s)", why);
	p->ipcp.state = PPP_LITE_STARTING;
	p->ipcp.resend_at = 0;
}

/* LCP open: IPCP starts once there is an address to give. */
static void ipcp_maybe_begin(struct ppp_lite *p)
{
	if (p->lcp.state != PPP_LITE_OPENED || p->ipcp.state != PPP_LITE_STARTING || !p->ip) return;
	cp_begin(p, proto_ipcp);
}

static void cp_opened(struct ppp_lite *p, uint16_t proto)
{
	char a[16], d[16];
	cp_of(p, proto)->resend_at = 0;
	if (proto == proto_lcp) {
		say(p, "ppp: link up (host MRU %u)", (unsigned)p->peer_mru);
		ipcp_maybe_begin(p);
	} else {
		p->ipcp_ip = p->ip;
		say(p, "ppp: IP up, host %s, DNS %s", dotted(p->ip, a), dotted(p->dns, d));
	}
}

/* Leaving Opened (renegotiation): the layer above goes down. */
static void cp_leave_opened(struct ppp_lite *p, uint16_t proto)
{
	if (proto == proto_lcp) ipcp_down(p, "link renegotiates");
	else ipcp_down(p, "IPCP renegotiates");
	cp_of(p, proto)->state = PPP_LITE_REQ_SENT;	/* the caller sets the final state */
}

/* The host's Configure-Request: the answer (Ack, Nak or Reject) in out, its code returned. */
static uint8_t lcp_check(struct ppp_lite *p, const uint8_t *opt, size_t n, uint8_t *out, size_t *out_n,
			 uint16_t *mru)
{
	size_t nak = 0, rej = 0;
	uint8_t naks[opts_max], rejs[opts_max];
	*mru = 1500;
	for (size_t i = 0; i < n;) {
		const uint8_t type = opt[i], len = i + 1 < n ? opt[i + 1] : 0;
		if (len < 2 || i + len > n) {	/* malformed: reject the rest */
			const size_t rest = n - i < opts_max - rej ? n - i : opts_max - rej;
			memcpy(rejs + rej, opt + i, rest);
			rej += rest;
			break;
		}
		const uint8_t *o = opt + i;
		bool ok = false;
		switch (type) {
		case lcp_mru:
			ok = len == 4;
			if (ok) *mru = get16(o + 2);
			break;
		case lcp_accm:
			ok = len == 6;
			break;
		case lcp_magic:
			ok = len == 6;
			if (ok && get32(o + 2) == p->magic && p->magic) {	/* looped back */
				if (nak + 6 <= opts_max) {
					naks[nak] = lcp_magic, naks[nak + 1] = 6, put32(naks + nak + 2, ~p->magic);
					nak += 6;
				}
				i += len;
				continue;
			}
			break;
		case lcp_pfc:
		case lcp_acfc:
			ok = len == 2;
			break;
		default:	/* authentication, quality, callback, ...: not offered */
			break;
		}
		if (!ok && rej + len <= opts_max) {
			memcpy(rejs + rej, o, len);
			rej += len;
		}
		i += len;
	}
	if (rej) {
		memcpy(out, rejs, rej);
		*out_n = rej;
		return code_conf_rej;
	}
	if (nak) {
		memcpy(out, naks, nak);
		*out_n = nak;
		return code_conf_nak;
	}
	memcpy(out, opt, n);
	*out_n = n;
	return code_conf_ack;
}

static uint8_t ipcp_check(struct ppp_lite *p, const uint8_t *opt, size_t n, uint8_t *out, size_t *out_n)
{
	size_t nak = 0, rej = 0;
	uint8_t naks[opts_max], rejs[opts_max];
	const uint32_t ip = net_to_host(p->ip), dns = net_to_host(p->dns);
	for (size_t i = 0; i < n;) {
		const uint8_t type = opt[i], len = i + 1 < n ? opt[i + 1] : 0;
		if (len < 2 || i + len > n) {
			const size_t rest = n - i < opts_max - rej ? n - i : opts_max - rej;
			memcpy(rejs + rej, opt + i, rest);
			rej += rest;
			break;
		}
		const uint8_t *o = opt + i;
		uint32_t want = 0;
		bool known = len == 6 && (type == ipcp_address || ((type == ipcp_dns1 || type == ipcp_dns2) && dns));
		if (known) {
			want = type == ipcp_address ? ip : dns;
			if (get32(o + 2) != want && nak + 6 <= opts_max) {
				naks[nak] = type, naks[nak + 1] = 6, put32(naks + nak + 2, want);
				nak += 6;
			}
		} else if (rej + len <= opts_max) {	/* compression, NBNS, DNS without one, ... */
			memcpy(rejs + rej, o, len);
			rej += len;
		}
		i += len;
	}
	if (rej) {
		memcpy(out, rejs, rej);
		*out_n = rej;
		return code_conf_rej;
	}
	if (nak) {
		memcpy(out, naks, nak);
		*out_n = nak;
		return code_conf_nak;
	}
	memcpy(out, opt, n);
	*out_n = n;
	return code_conf_ack;
}

/* RFC 1661 4.1, the Receive-Configure-Request rows. */
static void rx_conf_req(struct ppp_lite *p, uint16_t proto, uint8_t id, const uint8_t *opt, size_t n)
{
	struct ppp_lite_cp *cp = cp_of(p, proto);
	if (proto == proto_ipcp && !p->ip) return;	/* no address yet: the host asks again */
	if (n > opts_max) return;
	uint8_t answer[opts_max];
	size_t answer_n = 0;
	uint16_t mru = 1500;
	const uint8_t code = proto == proto_lcp ? lcp_check(p, opt, n, answer, &answer_n, &mru) :
						 ipcp_check(p, opt, n, answer, &answer_n);
	const bool good = code == code_conf_ack;
	switch (cp->state) {
	case PPP_LITE_STARTING:
		cp->tries = 0;
		cp->want = proto == proto_lcp ? (want_mru | want_accm | want_magic) : want_address;
		send_conf_req(p, proto);
		cp->state = PPP_LITE_REQ_SENT;
		break;
	case PPP_LITE_OPENED:
		cp_leave_opened(p, proto);
		cp->tries = 0;
		send_conf_req(p, proto);
		break;
	default:
		break;
	}
	cp_send(p, proto, code, id, answer, answer_n);
	if (good && proto == proto_lcp) p->peer_mru = mru;
	if (cp->state == PPP_LITE_ACK_RCVD && good) {
		cp->state = PPP_LITE_OPENED;
		cp_opened(p, proto);
	} else if (cp->state == PPP_LITE_REQ_SENT || cp->state == PPP_LITE_ACK_SENT) {
		cp->state = good ? PPP_LITE_ACK_SENT : PPP_LITE_REQ_SENT;
	}
}

/* Answers to our Configure-Request. */
static void rx_conf_answer(struct ppp_lite *p, uint16_t proto, uint8_t code, uint8_t id, const uint8_t *opt,
			   size_t n)
{
	struct ppp_lite_cp *cp = cp_of(p, proto);
	if (id != cp->id || cp->state == PPP_LITE_STARTING) return;	/* stale */
	if (code == code_conf_ack) {
		switch (cp->state) {
		case PPP_LITE_REQ_SENT:
			cp->state = PPP_LITE_ACK_RCVD;
			cp->tries = 0;
			break;
		case PPP_LITE_ACK_SENT:
			cp->state = PPP_LITE_OPENED;
			cp_opened(p, proto);
			break;
		case PPP_LITE_ACK_RCVD:	/* crossed */
			cp->state = PPP_LITE_REQ_SENT;
			send_conf_req(p, proto);
			break;
		case PPP_LITE_OPENED:
			cp_leave_opened(p, proto);
			send_conf_req(p, proto);
			break;
		}
		return;
	}
	/* Nak: take a new magic number, drop what we cannot change; Reject: drop the options named. */
	for (size_t i = 0; i + 2 <= n && opt[i + 1] >= 2 && i + opt[i + 1] <= n; i += opt[i + 1]) {
		const uint8_t type = opt[i];
		if (proto == proto_lcp) {
			if (code == code_conf_nak && type == lcp_magic && opt[i + 1] == 6) p->magic = get32(opt + i + 2);
			else if (type == lcp_mru) cp->want &= (uint8_t)~want_mru;
			else if (type == lcp_accm) cp->want &= (uint8_t)~want_accm;
			else if (type == lcp_magic) cp->want &= (uint8_t)~want_magic;
		} else if (type == ipcp_address) {
			cp->want &= (uint8_t)~want_address;	/* the host does not need our end's address */
		}
	}
	if (cp->state == PPP_LITE_OPENED) cp_leave_opened(p, proto);
	if (cp->state == PPP_LITE_ACK_RCVD) cp->state = PPP_LITE_REQ_SENT;
	send_conf_req(p, proto);
}

static void rx_cp(struct ppp_lite *p, uint16_t proto, const uint8_t *b, size_t n)
{
	if (n < 4) return;
	const uint8_t code = b[0], id = b[1];
	const size_t len = get16(b + 2);
	if (len < 4 || len > n) return;
	const uint8_t *data = b + 4;
	const size_t data_n = len - 4;
	struct ppp_lite_cp *cp = cp_of(p, proto);
	switch (code) {
	case code_conf_req:
		rx_conf_req(p, proto, id, data, data_n);
		break;
	case code_conf_ack:
	case code_conf_nak:
	case code_conf_rej:
		rx_conf_answer(p, proto, code, id, data, data_n);
		break;
	case code_term_req:
		cp_send(p, proto, code_term_ack, id, NULL, 0);
		if (proto == proto_lcp) {
			if (cp->state == PPP_LITE_OPENED) say(p, "ppp: link closed by the host");
			ipcp_down(p, "link closed");
		} else {
			ipcp_down(p, "closed by the host");
		}
		cp->state = PPP_LITE_STARTING;
		cp->resend_at = 0;
		break;
	case code_term_ack:
	case code_code_rej:
		break;
	case code_proto_rej:
	case code_echo_req:
	case code_echo_rep:
	case code_discard_req:
		if (proto != proto_lcp) goto unknown;
		if (code == code_echo_req && cp->state == PPP_LITE_OPENED) {
			uint8_t magic[4];
			put32(magic, (p->lcp.want & want_magic) ? p->magic : 0);
			cp_send(p, proto, code_echo_rep, id, magic, 4);	/* data beyond the magic need not come back */
		}
		break;
	default:
	unknown:
		if (p->lcp.state == PPP_LITE_OPENED) {
			const size_t keep = len < 64 ? len : 64;
			cp_send(p, proto, code_code_rej, ++cp->id, b, keep);
		}
		break;
	}
}

static void frame_in(struct ppp_lite *p, uint8_t *f, size_t n)
{
	uint16_t fcs = 0xffffU;
	for (size_t i = 0; i < n; i++) fcs = fcs16(fcs, f[i]);
	if (fcs != 0xf0b8U) {
		p->stats.rx_bad_fcs++;
		return;
	}
	n -= 2;
	p->stats.rx_frames++;
	if (n >= 2 && f[0] == 0xff && f[1] == 0x03) f += 2, n -= 2;
	if (!n) return;
	uint16_t proto;
	if (f[0] & 1U) {	/* compressed protocol field */
		proto = f[0];
		f++, n--;
	} else {
		if (n < 2) return;
		proto = get16(f);
		f += 2, n -= 2;
	}
	if (proto == proto_lcp) {
		rx_cp(p, proto, f, n);
	} else if (proto == proto_ipcp) {
		if (p->lcp.state == PPP_LITE_OPENED) rx_cp(p, proto, f, n);
	} else if (proto == proto_ip) {
		if (ppp_lite_up(p)) {
			p->stats.rx_ip++;
			p->ops.ip(p->ops.arg, f, n);
		} else {
			p->stats.rx_ip_drop++;
		}
	} else if (p->lcp.state == PPP_LITE_OPENED) {	/* IPv6 and the rest: Protocol-Reject */
		uint8_t head[2];
		put16(head, proto);
		uint8_t pr[4 + 2] = {code_proto_rej, ++p->lcp.id};
		const size_t keep = n < 64 ? n : 64;
		put16(pr + 2, (unsigned)(4U + 2U + keep));
		memcpy(pr + 4, head, 2);
		frame_send(p, proto_lcp, pr, sizeof(pr), f, keep);
	}
}

/* Calls */

void ppp_lite_init(struct ppp_lite *p, const struct ppp_lite_ops *ops, uint16_t mru, uint32_t magic)
{
	memset(p, 0, sizeof(*p));
	p->ops = *ops;
	p->mru = mru;
	p->peer_mru = 1500;
	p->magic = magic ? magic : 0x4e4d4f44U;
	p->hunting = true;
}

void ppp_lite_set_address(struct ppp_lite *p, uint32_t ip, uint32_t dns)
{
	const bool changed = ip != p->ip || dns != p->dns;
	p->ip = ip;
	p->dns = dns;
	if (!ip || !changed) return;
	if (p->ipcp.state == PPP_LITE_OPENED && ip != p->ipcp_ip) {
		char a[16];
		say(p, "ppp: new address %s: IPCP again", dotted(ip, a));
		ipcp_down(p, "new address");
	}
	if (p->ipcp.state == PPP_LITE_STARTING) ipcp_maybe_begin(p);
}

void ppp_lite_input(struct ppp_lite *p, const uint8_t *bytes, size_t size, uint32_t now_ms)
{
	p->now = now_ms;
	for (size_t i = 0; i < size; i++) {
		uint8_t b = bytes[i];
		if (b == 0x7eU) {
			if (!p->hunting && p->rx_len >= 4) frame_in(p, p->rx, p->rx_len);
			p->rx_len = 0;
			p->escape = p->hunting = false;
			continue;
		}
		if (p->hunting) continue;
		if (b == 0x7dU) {
			p->escape = true;
			continue;
		}
		if (p->escape) {
			b ^= 0x20U;
			p->escape = false;
		}
		if (p->rx_len == sizeof(p->rx)) {
			p->stats.rx_too_long++;
			p->hunting = true;	/* drop up to the next flag */
			continue;
		}
		p->rx[p->rx_len++] = b;
	}
	ppp_lite_tick(p, now_ms);
}

void ppp_lite_tick(struct ppp_lite *p, uint32_t now_ms)
{
	p->now = now_ms;
	static const uint16_t protos[2] = {proto_lcp, proto_ipcp};
	for (int k = 0; k < 2; k++) {
		struct ppp_lite_cp *cp = cp_of(p, protos[k]);
		if (!cp->resend_at || cp->state == PPP_LITE_OPENED || cp->state == PPP_LITE_STARTING ||
		    (int32_t)(now_ms - cp->resend_at) < 0) {
			continue;
		}
		if (cp->tries >= PPP_LITE_MAX_CONFIGURE) {	/* the host went quiet: wait for it to start again */
			say(p, "ppp: %s gave up after %u requests", k ? "IPCP" : "LCP", (unsigned)cp->tries);
			cp->state = PPP_LITE_STARTING;
			cp->resend_at = 0;
			if (!k) ipcp_down(p, "link gave up");
			continue;
		}
		if (cp->state == PPP_LITE_ACK_RCVD) cp->state = PPP_LITE_REQ_SENT;
		send_conf_req(p, protos[k]);
	}
}

int ppp_lite_send_ip(struct ppp_lite *p, const uint8_t *packet, size_t size)
{
	if (!ppp_lite_up(p) || !size || size > p->peer_mru) {
		p->stats.tx_ip_drop++;
		return -1;
	}
	frame_send(p, proto_ip, packet, size, NULL, 0);
	p->stats.tx_ip++;
	return 0;
}
