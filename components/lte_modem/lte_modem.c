/* SPDX-License-Identifier: AGPL-3.0-or-later */
/* lte_modem: PPP on a UART to the LTE link's pass-through (lte_modem.h). One task on core 0 owns the PPP state:
 * it reads the UART, writes frames, takes downlink packets off a ring buffer the radio task fills, and hands the
 * host's packets to lte_netif_tap_send. */
#include <string.h>

#include "freertos/FreeRTOS.h"
#include "freertos/ringbuf.h"
#include "freertos/task.h"

#include "driver/uart.h"
#include "esp_event.h"
#include "esp_log.h"
#include "esp_random.h"
#include "esp_timer.h"

#include "lte_modem.h"
#include "lte_netif.h"
#include "ppp_lite.h"

static const char *TAG = "lte_modem";

enum {
	uart_rx_buffer = 4096,
	uart_tx_buffer = 4096,
	dl_ring_bytes = 6144,	/* downlink packets waiting for the UART: a few full-size ones */
	dl_max = 1500,
	task_stack = 4096,
	task_prio = 5,		/* below lwIP and the event loop; the radio task is on the other core */
	read_wait_ms = 5,
};

static struct {
	struct lte_modem_config config;
	struct ppp_lite ppp;
	RingbufHandle_t dl;
	TaskHandle_t task;
	/* The link's address, from LTE_EVENT_CONNECTED (event task); seq tells the modem task it changed. */
	volatile uint32_t ip, dns, seq;
	volatile uint32_t host_dropped;
	volatile uint32_t lte_dropped;	/* the radio task's: the ring was full */
	uint32_t host_to_lte, lte_to_host;
} m;

/* The radio task: copy and return. */
static void tap(void *arg, const uint8_t *ip, size_t size)
{
	(void)arg;
	if (size > dl_max || xRingbufferSend(m.dl, ip, size, 0) != pdTRUE) m.lte_dropped++;
}

static void on_lte(void *arg, esp_event_base_t base, int32_t id, void *data)
{
	(void)arg;
	(void)base;
	if (id != LTE_EVENT_CONNECTED) return;
	const struct lte_event_connected *c = data;
	m.ip = c->ip.addr;
	m.dns = c->dns.addr;
	m.seq++;
}

/* ppp_lite's callbacks, all on the modem task */

static void ppp_write(void *arg, const uint8_t *bytes, size_t size)
{
	(void)arg;
	(void)uart_write_bytes(m.config.uart, bytes, size);
}

static void ppp_ip(void *arg, const uint8_t *packet, size_t size)
{
	(void)arg;
	if (lte_netif_tap_send(packet, size) == ESP_OK) m.host_to_lte++;
	else m.host_dropped++;
}

static void ppp_log(void *arg, const char *line)
{
	(void)arg;
	ESP_LOGI(TAG, "%s", line);
}

static uint32_t now_ms(void)
{
	return (uint32_t)(esp_timer_get_time() / 1000);
}

static void modem_task(void *arg)
{
	(void)arg;
	static uint8_t rx[256];
	uint32_t seen = 0;
	for (;;) {
		const int n = uart_read_bytes(m.config.uart, rx, sizeof(rx), pdMS_TO_TICKS(read_wait_ms));
		if (n > 0) ppp_lite_input(&m.ppp, rx, (size_t)n, now_ms());
		else ppp_lite_tick(&m.ppp, now_ms());
		if (seen != m.seq) {
			seen = m.seq;
			ppp_lite_set_address(&m.ppp, m.ip, m.dns);
		}
		size_t size;
		void *item;
		while ((item = xRingbufferReceive(m.dl, &size, 0)) != NULL) {
			if (ppp_lite_send_ip(&m.ppp, item, size) == 0) m.lte_to_host++;	/* else in ppp.stats */
			vRingbufferReturnItem(m.dl, item);
		}
	}
}

esp_err_t lte_modem_start(esp_netif_t *lte, const struct lte_modem_config *config)
{
	if (!lte || !config) return ESP_ERR_INVALID_ARG;
	if (m.task) return ESP_ERR_INVALID_STATE;
	const bool flow = config->rts_pin >= 0 && config->cts_pin >= 0;
	m.config = *config;
	if (!m.dl) m.dl = xRingbufferCreate(dl_ring_bytes, RINGBUF_TYPE_NOSPLIT);
	if (!m.dl) return ESP_ERR_NO_MEM;

	const uart_config_t uart = {
		.baud_rate = (int)config->baud,
		.data_bits = UART_DATA_8_BITS,
		.parity = UART_PARITY_DISABLE,
		.stop_bits = UART_STOP_BITS_1,
		.flow_ctrl = flow ? UART_HW_FLOWCTRL_CTS_RTS : UART_HW_FLOWCTRL_DISABLE,
		.rx_flow_ctrl_thresh = 100,
		.source_clk = UART_SCLK_DEFAULT,
	};
	esp_err_t err = uart_driver_install(config->uart, uart_rx_buffer, uart_tx_buffer, 0, NULL, 0);
	if (err != ESP_OK) {
		ESP_LOGE(TAG, "UART %d: %s", config->uart, esp_err_to_name(err));
		return err;
	}
	err = uart_param_config(config->uart, &uart);
	if (err == ESP_OK) {
		err = uart_set_pin(config->uart, config->tx_pin, config->rx_pin, flow ? config->rts_pin : UART_PIN_NO_CHANGE,
				   flow ? config->cts_pin : UART_PIN_NO_CHANGE);
	}
	if (err != ESP_OK) {
		ESP_LOGE(TAG, "UART %d: %s", config->uart, esp_err_to_name(err));
		(void)uart_driver_delete(config->uart);
		return err;
	}

	const struct ppp_lite_ops ops = {.write = ppp_write, .ip = ppp_ip, .log = ppp_log};
	ppp_lite_init(&m.ppp, &ops, LTE_UE_HOLD_MTU, esp_random());
	err = lte_netif_set_tap(tap, NULL);
	if (err == ESP_OK) err = esp_event_handler_register(LTE_EVENT, LTE_EVENT_CONNECTED, on_lte, NULL);
	if (err != ESP_OK) {
		(void)lte_netif_set_tap(NULL, NULL);
		(void)uart_driver_delete(config->uart);
		return err;
	}
	if (xTaskCreatePinnedToCore(modem_task, "modem", task_stack, NULL, task_prio, &m.task, 0) != pdPASS) {
		(void)esp_event_handler_unregister(LTE_EVENT, LTE_EVENT_CONNECTED, on_lte);
		(void)lte_netif_set_tap(NULL, NULL);
		(void)uart_driver_delete(config->uart);
		return ESP_ERR_NO_MEM;
	}
	ESP_LOGI(TAG, "PPP on UART%d (TX GPIO %d, RX GPIO %d, %s), %u baud, MTU %u", config->uart, config->tx_pin,
		 config->rx_pin, flow ? "RTS/CTS" : "no flow control", (unsigned)config->baud, (unsigned)LTE_UE_HOLD_MTU);
	return ESP_OK;
}

void lte_modem_stats(struct lte_modem_stats *out)
{
	if (!out) return;
	*out = (struct lte_modem_stats){
		.host_to_lte = m.host_to_lte, .lte_to_host = m.lte_to_host,
		.host_dropped = m.host_dropped, .lte_dropped = m.lte_dropped + m.ppp.stats.tx_ip_drop,
		.bad_frames = m.ppp.stats.rx_bad_fcs + m.ppp.stats.rx_too_long,
		.ppp_up = ppp_lite_up(&m.ppp),
	};
}
