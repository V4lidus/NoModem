/* SPDX-License-Identifier: AGPL-3.0-or-later */
/*
 * lte_ue.h: the LTE library (most users go through lte_netif). One tower only. Every call blocks; call from one
 * task (>= 16 KB stack, top priority, the radio core). Only the first lte_ue_start allocates memory.
 */
#ifndef LTE_UE_H_
#define LTE_UE_H_

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include "sdkconfig.h"

#ifdef __cplusplus
extern "C" {
#endif

typedef struct lte_ue lte_ue_t;

/* The result of a call; lte_ue_err_text gives a short sentence for each. */
typedef enum {
	LTE_UE_OK = 0,
	LTE_UE_ERR_INVALID_ARGUMENT,	/* a bad argument, or the radio is not started: fix the call */
	LTE_UE_ERR_RADIO_BUSY,		/* the radio is in use: wait for the running call to end */
	LTE_UE_ERR_RADIO_FAILED,	/* radio or internal fault: try again; if it repeats, restart the board */
	LTE_UE_ERR_NO_SIM,		/* no SIM loaded: call lte_ue_load_sim */
	LTE_UE_ERR_NO_TOWER,		/* no tower found on this frequency: check the frequency and the antenna */
	LTE_UE_ERR_TOWER_NOT_SUPPORTED,	/* this tower type is not supported: use the lab tower */
	LTE_UE_ERR_NO_SYSTEM_INFO,	/* tower found, but its settings could not be read: try again */
	LTE_UE_ERR_NO_ACCESS_RESPONSE,	/* the tower did not answer the access request: try again */
	LTE_UE_ERR_ACCESS_LOST,		/* access not confirmed by the tower: try again */
	LTE_UE_ERR_NO_UPLINK_GRANT,	/* the tower gave no uplink turn: try again */
	LTE_UE_ERR_SIM_AUTH_FAILED,	/* the SIM keys were not accepted: check the IMSI, K and OPc */
	LTE_UE_ERR_NETWORK_REJECTED,	/* the network refused the subscriber: check the SIM's account */
	LTE_UE_ERR_NO_ANSWER,		/* the network stopped answering: try again */
	LTE_UE_ERR_NO_BEARER,		/* attached, but no data connection: check the network's data settings */
	LTE_UE_ERR_REPLY_TIMEOUT,	/* message sent, no reply: try again */
	LTE_UE_ERR_LINK_LOST,		/* the link to the tower was lost: try again */
	LTE_UE_ERR_NOT_CONFIRMED,	/* lte_ue_hold: the tower did not confirm the sign-in: try again */
	LTE_UE_ERR_PREAMBLE_MADE,	/* not a fault: the access preamble was made for new tower settings: try again */
} lte_ue_err_t;

/* How far an attempt got, in order. */
typedef enum {
	LTE_UE_STAGE_IDLE,		/* nothing done yet */
	LTE_UE_STAGE_RADIO,		/* radio prepared (calibration, gains) */
	LTE_UE_STAGE_SYNC,		/* listening for the tower's timing */
	LTE_UE_STAGE_SYSTEM_INFO,	/* reading the tower's settings */
	LTE_UE_STAGE_ACCESS,		/* access request sent */
	LTE_UE_STAGE_SETUP,		/* access confirmed, connection being set up */
	LTE_UE_STAGE_AUTH,		/* the network asked for the SIM's proof */
	LTE_UE_STAGE_SECURITY,		/* the network turned on security */
	LTE_UE_STAGE_ATTACH,		/* the network accepted the subscriber */
	LTE_UE_STAGE_BEARER,		/* data connection ready, IP address known */
	LTE_UE_STAGE_MESSAGE,		/* the message was sent */
	LTE_UE_STAGE_REPLY,		/* the reply arrived */
} lte_ue_stage_t;

/* What the library is doing (lte_ue_status: state). */
enum lte_ue_state {
	LTE_UE_STATE_OFF,		/* not started */
	LTE_UE_STATE_IDLE,		/* started, no call running */
	LTE_UE_STATE_CONNECTING,	/* a sign-in is running */
};

/* Trace callback, printf style: level 0 normal, 1 error; fmt carries its own "\n". */
typedef void (*lte_ue_trace_fn)(void *arg, int level, const char *fmt, ...);

/* Start settings; LTE_UE_CONFIG_DEFAULT fills menuconfig's board values ("LTE cell and board"). */
struct lte_ue_config {
	int32_t xtal_ppb;			/* crystal correction in parts per billion */
	int8_t tx_gain;				/* transmit gain step 0..17 (17 = the S3 maximum) while signed in, default 17 */
	bool allow_tx;				/* default false: the sign-in refuses to transmit until you set it */
	lte_ue_trace_fn trace;			/* optional, NULL for none (nothing is written) */
	void *trace_arg;			/* given back to trace */
};

/* A crystal setting of 0 is auto: the value apps/cell_scan measured and stored on the board (components/board_xtal);
 * lte_ue_board_xtal_ppb() gives it, or fallback when none is stored. */
#if CONFIG_LTE_BOARD_XTAL_PPB == 0 || (defined(CONFIG_MHZ20_XTAL_PPB) && CONFIG_MHZ20_XTAL_PPB == 0)
#define LTE_UE_XTAL_AUTO 1
int32_t lte_ue_board_xtal_ppb(int32_t fallback);
#endif
#if CONFIG_LTE_BOARD_XTAL_PPB == 0
#define LTE_UE_XTAL_PPB lte_ue_board_xtal_ppb(0)
#else
#define LTE_UE_XTAL_PPB CONFIG_LTE_BOARD_XTAL_PPB
#endif
#define LTE_UE_CONFIG_DEFAULT { LTE_UE_XTAL_PPB, 17, false, NULL, NULL }

struct lte_ue_sim {
	char imsi[16];		/* IMSI as decimal digits, ending with '\0' (up to 15 digits) */
	uint8_t k[16];		/* subscriber key K */
	uint8_t opc[16];	/* operator key OPc */
};

/* A tower. Uplink frequency from the band (band 1: downlink - 190 MHz). */
struct lte_ue_tower {
	uint32_t dl_khz;	/* downlink frequency in kHz, e.g. 2140000 */
	uint16_t pci;		/* cell number (physical cell id) */
	uint8_t bandwidth_mhz;	/* channel width in MHz, e.g. 10 */
};

/* What the library is doing and how the last attempt ended. */
struct lte_ue_status {
	uint8_t state;			/* enum lte_ue_state */
	lte_ue_err_t last_error;	/* the last sign-in's result, LTE_UE_OK if none yet */
	lte_ue_stage_t stage;		/* how far the last sign-in got */
	int16_t sub_code;		/* detail number for developers: an errno, a network cause or a message kind */
	uint16_t attempt;		/* number of the last attempt since boot */
};

/* Start the library (the radio must already be up); the handle goes to *ue, radio at rest (TX gain 0).
 * The first call reserves PHY memory and fills tables; later calls replace the settings.
 * Errors: INVALID_ARGUMENT, RADIO_BUSY, RADIO_FAILED (no memory). */
lte_ue_err_t lte_ue_start(const struct lte_ue_config *config, lte_ue_t **ue);

/* Load (copy) the SIM; NULL clears it. Errors: INVALID_ARGUMENT (IMSI not 6 to 15 digits), RADIO_BUSY. */
lte_ue_err_t lte_ue_load_sim(lte_ue_t *ue, const struct lte_ue_sim *sim);

/* Disconnect: TX gain 0, state IDLE (nothing is sent to the network). Errors: INVALID_ARGUMENT, RADIO_BUSY. */
lte_ue_err_t lte_ue_disconnect(lte_ue_t *ue);

/* Copy the current state and how the last sign-in ended into *out. */
void lte_ue_status(const lte_ue_t *ue, struct lte_ue_status *out);

/* One short sentence for err; never NULL. */
const char *lte_ue_err_text(lte_ue_err_t err);

/*
 * lte_ue_hold: a held link carrying IPv4 packets each way (lte_netif puts lwIP on top).
 * Signs in, then keeps the link up for up to LTE_UE_HOLD_PACKETS uplink packets, until about 60 s after Msg4
 * (S3_LTE_HOLD_END_MS) or lost. Blocks on the radio task; callbacks run there between radio passes: keep them
 * short and never block.
 *  - up: the bearer is up: our IPv4 address and DNS server (once per try that reaches a bearer).
 *  - next_ul: copy the next uplink packet into buf (at most capacity) and return its length, 0 none.
 *  - dl: one downlink packet (bytes valid only during the call).
 *  - keep (optional): false ends the link at the next listen pass.
 */
enum {
	/* largest uplink IPv4 packet (menuconfig, 80..256): two in flight must fit the resend record
	 * (S3_LTE_RLC_RETX_PDUS AMD PDUs, 16-bit offsets) */
	LTE_UE_HOLD_MTU = CONFIG_LTE_UE_HOLD_MTU,
	/* uplink packets per link: one per session slot, at most one slot per 500 ms (menuconfig, 20..120) */
	LTE_UE_HOLD_PACKETS = CONFIG_LTE_UE_HOLD_SLOTS,
};

struct lte_ue_hold {
	void (*up)(void *arg, const uint8_t ip[4], const uint8_t dns[4]);
	size_t (*next_ul)(void *arg, uint8_t *buf, size_t capacity);
	void (*dl)(void *arg, const uint8_t *ip, size_t size);
	bool (*keep)(void *arg);
	void *arg;
};

/* Sign in and hold the link. Returns LTE_UE_OK once a bearer was up, else the sign-in's error;
 * LTE_UE_ERR_NOT_CONFIRMED when the tower never confirmed the Attach Complete (sign in again). Checked first:
 * INVALID_ARGUMENT, NO_SIM, TOWER_NOT_SUPPORTED, RADIO_BUSY. */
lte_ue_err_t lte_ue_hold(lte_ue_t *ue, const struct lte_ue_tower *tower, const struct lte_ue_hold *hold);

#ifdef __cplusplus
}
#endif

#endif /* LTE_UE_H_ */
