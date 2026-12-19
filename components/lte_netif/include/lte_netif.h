/* SPDX-License-Identifier: AGPL-3.0-or-later */
/*
 * The LTE link as a network interface, used like Wi-Fi (guide and limits: docs/sockets.md): lte_netif_create,
 * lte_netif_set_sim, lte_netif_start, wait for IP_EVENT_PPP_GOT_IP, then plain sockets. Add
 * components/lte_netif/sdkconfig.lte to SDKCONFIG_DEFAULTS.
 */
#ifndef LTE_NETIF_H_
#define LTE_NETIF_H_

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include "sdkconfig.h"
#include "esp_err.h"
#include "esp_event.h"
#include "esp_netif.h"
#include "lte_ue.h"

#ifdef __cplusplus
extern "C" {
#endif

/* Events */

ESP_EVENT_DECLARE_BASE(LTE_EVENT);

enum lte_event {
	LTE_EVENT_STARTED,	/* no data */
	LTE_EVENT_CONNECTING,	/* struct lte_event_connecting */
	LTE_EVENT_CONNECTED,	/* struct lte_event_connected */
	LTE_EVENT_DISCONNECTED,	/* struct lte_event_disconnected */
	LTE_EVENT_STOPPED,	/* no data */
};

/* The standard IP events of this interface, under our name. */
#define LTE_IP_EVENT_GOT_IP  IP_EVENT_PPP_GOT_IP
#define LTE_IP_EVENT_LOST_IP IP_EVENT_PPP_LOST_IP

struct lte_event_connecting {
	uint16_t attempt;	/* sign-ins since lte_netif_start, this one included */
	uint16_t fails;		/* sign-ins in a row without an address before this one */
};

struct lte_event_connected {
	esp_ip4_addr_t ip;	/* our address */
	esp_ip4_addr_t dns;	/* the network's DNS server (already set on the interface) */
};

struct lte_event_disconnected {
	lte_ue_err_t reason;	/* LTE_UE_OK: a link that had an address ended (its time or its packet slots were used
				 * up, the tower was lost, or stop was asked). LTE_UE_ERR_NO_ANSWER with had_ip: the
				 * link had an address but brought nothing down, and the library gave it up (the
				 * settings' dead_link_s). Any other value: the sign-in failed, and
				 * lte_ue_err_text(reason) says why in a short sentence (LTE_UE_ERR_LINK_LOST also
				 * when the network's address message came but the link ended before it came up;
				 * LTE_UE_ERR_NOT_CONFIRMED: the tower did not
				 * confirm the last sign-in message, the link would have stayed silent and was
				 * not started: no address was given, the next sign-in follows at once;
				 * LTE_UE_ERR_PREAMBLE_MADE: not a failure, the access preamble was made for the
				 * tower's settings (once after they change), the next sign-in follows at once; a
				 * second one in a row counts as a failed sign-in). */
	lte_ue_stage_t stage;	/* how far the sign-in got (LTE_UE_STAGE_...) */
	bool had_ip;		/* true: IP_EVENT_PPP_LOST_IP came just before this event */
	bool retry;		/* true: a new sign-in follows by itself in retry_in_ms. false: none follows
				 * (stop was asked; no SIM; tower not supported; or the network refused the SIM
				 * or the subscriber three times in a row); LTE_EVENT_STOPPED comes next */
	uint16_t fails;		/* sign-ins in a row without an address, this one included (not a first
				 * LTE_UE_ERR_PREAMBLE_MADE) */
	uint32_t retry_in_ms;	/* 0: at once */
};

/* Settings */

struct lte_netif_config {
	struct lte_ue_tower tower;	/* the tower to sign in to */
	uint8_t tx_queue;		/* uplink packets waiting at most, 0: 4 */
	/* Board values: keep LTE_NETIF_CONFIG_DEFAULT's unless your board differs. */
	bool allow_tx;			/* the radio may transmit. false: lte_netif_start refuses */
	int8_t tx_gain;			/* transmit gain step 0..17 (17 = the S3 maximum) */
	int32_t xtal_ppb;		/* the board's crystal correction, parts per billion (LTE_NETIF_CONFIG_DEFAULT: the stored or set value) */
	lte_ue_trace_fn trace;		/* the radio's developer lines: NULL = to the console */
	void *trace_arg;
	uint8_t retry_fast;		/* after every this many failed sign-ins in a row the library waits once; the
					 * others are followed by a new sign-in at once. 0: the menuconfig value (10) */
	uint16_t retry_wait_s;		/* that wait, in seconds; 0: the menuconfig value (10) */
	uint8_t dead_link_s;		/* the silent-link watch: a link that was handed 3 or more packets and brought
					 * nothing down for this many seconds is ended, and a new sign-in follows
					 * (LTE_EVENT_DISCONNECTED with had_ip and LTE_UE_ERR_NO_ANSWER; TCP connections
					 * on it are closed, as at every link end). The library cannot tell a silent
					 * link from a peer that does not answer, so the time doubles with every link in a
					 * row ended this way, until a link brings something down. 0: off (an application
					 * that only sends, or talks to peers that may stay silent).
					 * LTE_NETIF_CONFIG_DEFAULT: menuconfig's value */
};

/* The settings of menuconfig ("LTE network interface", "LTE cell and board"); the library runs the radio itself. */
#define LTE_NETIF_CONFIG_DEFAULT()                                                                             \
	{                                                                                                      \
		.tower = {.dl_khz = CONFIG_LTE_CELL_DL_MHZ * 1000, .pci = CONFIG_LTE_CELL_PCI,                 \
			  .bandwidth_mhz = 10},                                                                \
		.allow_tx = LTE_NETIF_ALLOW_TX_DEFAULT,                                                        \
		.tx_gain = CONFIG_LTE_NETIF_TX_GAIN,                                                           \
		.xtal_ppb = LTE_UE_XTAL_PPB,                                                                   \
		.dead_link_s = CONFIG_LTE_NETIF_DEAD_LINK_S,                                                   \
	}
#ifdef CONFIG_LTE_NETIF_ALLOW_TX
#define LTE_NETIF_ALLOW_TX_DEFAULT true
#else
#define LTE_NETIF_ALLOW_TX_DEFAULT false
#endif

/* Calls */

/* Make the interface (once; later calls return it with new settings for the next start). Calls esp_netif_init
 * and makes the default event loop if needed; the radio is not touched. ~9 KB heap. NULL: config NULL or no
 * memory. */
esp_netif_t *lte_netif_create(const struct lte_netif_config *config);

/* Load (copy) the SIM into RAM; NULL empties it. Not from an event handler. ESP_ERR_INVALID_ARG (IMSI not 6 to 15 digits),
 * ESP_ERR_INVALID_STATE while the library runs. */
esp_err_t lte_netif_set_sim(const struct lte_ue_sim *sim);

/* The same from an Onomondo SoftSIM hex profile ("softsim next --format=hex", even length <= 512).
 * ESP_ERR_INVALID_ARG (not a profile), ESP_ERR_INVALID_STATE while running. */
esp_err_t lte_netif_set_sim_profile(const char *hex, size_t len);

bool lte_netif_has_sim(void);

/* Start: brings the radio up (first call, ~50 ms), then signs in on the library's task ("lte", 16 KB, top
 * application priority, core 1: keep your tasks and lwIP on core 0), retrying by itself (one wait of
 * retry_wait_s after every retry_fast failures). Stops by itself only without a SIM, for an unsupported tower, or
 * after three network refusals in a row. Errors: ESP_ERR_INVALID_ARG, ESP_ERR_INVALID_STATE (running, or no
 * SIM), ESP_ERR_NOT_ALLOWED (allow_tx false), ESP_ERR_NO_MEM, ESP_FAIL (radio or library did not come up).
 * Not from an event handler (it can wait). */
esp_err_t lte_netif_start(esp_netif_t *netif);

/* Stop: ends the link and goes to rest; returns at once. LTE_EVENT_STOPPED follows (0.1-2 s, a sign-in under way
 * up to ~25 s). Nothing is sent to the network. */
void lte_netif_stop(esp_netif_t *netif);

/* Counters since create: packets each way, dropped, duplicate resends dropped, sign-ins, sign-ins with an
 * address. */
struct lte_netif_stats {
	uint32_t ul, dl, ul_drop, dl_drop, ul_dup;
	uint16_t links, bearers;
	uint16_t silent;	/* links given up by the silent-link watch (the settings' dead_link_s) */
};
void lte_netif_stats(struct lte_netif_stats *out);

/* Pass-through (a modem for another host, components/lte_modem): the link's IPv4 packets bypass lwIP. The
 * interface still signs in, retries and posts every event above (LTE_EVENT_CONNECTED gives the address and DNS
 * server to hand on); lwIP's own output on it is dropped. */

/* Downlink packet on the radio task: copy it and return at once (never block). Bytes valid during the call only. */
typedef void (*lte_netif_tap_fn)(void *arg, const uint8_t *ip, size_t size);

/* Set (or with NULL clear) the tap; after lte_netif_create, before lte_netif_start. ESP_ERR_INVALID_STATE: no
 * interface yet, or the library runs. */
esp_err_t lte_netif_set_tap(lte_netif_tap_fn tap, void *arg);

/* Queue one IPv4 packet (at most LTE_UE_HOLD_MTU bytes) for the uplink, from one task only (core 0). ESP_OK also
 * when it is dropped because no link is up (as on a lossy link); ESP_ERR_NO_MEM: the queue is full;
 * ESP_ERR_INVALID_SIZE: too big; ESP_ERR_INVALID_STATE: no tap set. */
esp_err_t lte_netif_tap_send(const uint8_t *ip, size_t len);

#ifdef __cplusplus
}
#endif

#endif /* LTE_NETIF_H_ */
