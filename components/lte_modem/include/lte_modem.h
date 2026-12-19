/* SPDX-License-Identifier: AGPL-3.0-or-later */
/*
 * lte_modem: the board as a serial LTE modem for another computer. PPP on a UART: the host runs pppd and gets a
 * ppp0 interface with the network's address, DNS server and an MTU of LTE_UE_HOLD_MTU; its IPv4 packets go
 * straight to the LTE link and back (lte_netif's pass-through), with no IP stack on the board in between.
 * Host setup and wiring: docs/modem.md.
 */
#ifndef LTE_MODEM_H_
#define LTE_MODEM_H_

#include <stdbool.h>
#include <stdint.h>

#include "sdkconfig.h"
#include "esp_err.h"
#include "esp_netif.h"

#ifdef __cplusplus
extern "C" {
#endif

struct lte_modem_config {
	int uart;		/* UART port (not the console's) */
	int tx_pin, rx_pin;	/* GPIOs: board TX to the host's RX, board RX to the host's TX */
	int rts_pin, cts_pin;	/* hardware flow control; -1: none */
	uint32_t baud;
};

/* The settings of menuconfig ("LTE modem (PPP on a UART)"). */
#define LTE_MODEM_CONFIG_DEFAULT()                                                                             \
	{                                                                                                      \
		.uart = CONFIG_LTE_MODEM_UART, .tx_pin = CONFIG_LTE_MODEM_TX_PIN,                              \
		.rx_pin = CONFIG_LTE_MODEM_RX_PIN, .rts_pin = CONFIG_LTE_MODEM_RTS_PIN,                        \
		.cts_pin = CONFIG_LTE_MODEM_CTS_PIN, .baud = CONFIG_LTE_MODEM_BAUD,                            \
	}

/* Take over the LTE interface (lte_netif_create'd, not started) as a pass-through and serve PPP on the UART
 * from a task on core 0. Call before lte_netif_start; the app then starts the LTE link as usual and should
 * not use sockets on it. ESP_ERR_INVALID_STATE: already started, or the interface runs; ESP_ERR_NO_MEM; or
 * the UART driver's error. */
esp_err_t lte_modem_start(esp_netif_t *lte, const struct lte_modem_config *config);

struct lte_modem_stats {
	uint32_t host_to_lte, lte_to_host;	/* IPv4 packets */
	uint32_t host_dropped;			/* from the host with no link up, or too big */
	uint32_t lte_dropped;			/* to the host while PPP was down, or the queue was full */
	uint32_t bad_frames;			/* checksum errors and over-long frames on the serial line */
	bool ppp_up;				/* the host's IP layer is open */
};
void lte_modem_stats(struct lte_modem_stats *out);

#ifdef __cplusplus
}
#endif

#endif /* LTE_MODEM_H_ */
