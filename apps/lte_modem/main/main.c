/* SPDX-License-Identifier: AGPL-3.0-or-later */
/* lte_modem: the board as a serial LTE modem. The LTE link signs in and reconnects as in apps/lte_sockets; its
 * packets go to and from a host computer over PPP on a UART (components/lte_modem). Host side: docs/modem.md. */
#include <stdio.h>
#include <string.h>

#include "freertos/FreeRTOS.h"
#include "freertos/task.h"

#include "esp_event.h"
#include "esp_heap_caps.h"
#include "esp_log.h"
#include "esp_netif.h"

#include "lab_shell.h"
#include "lte_modem.h"
#include "lte_netif.h"
#include "sdr_os.h"

void lab_console_start(void);

static const char *TAG = "lte_modem_app";

#define STATUS_EVERY_MS 60000

static void on_event(void *arg, esp_event_base_t base, int32_t id, void *data)
{
	(void)arg;
	(void)base;
	if (id == LTE_EVENT_CONNECTING) {
		const struct lte_event_connecting *e = data;
		ESP_LOGI(TAG, "signing in (try %u, %u failed in a row)", (unsigned)e->attempt, (unsigned)e->fails);
	} else if (id == LTE_EVENT_CONNECTED) {
		const struct lte_event_connected *e = data;
		ESP_LOGI(TAG, "LTE connected: address " IPSTR ", DNS server " IPSTR, IP2STR(&e->ip), IP2STR(&e->dns));
	} else if (id == LTE_EVENT_DISCONNECTED) {
		const struct lte_event_disconnected *e = data;
		ESP_LOGI(TAG, "%s: %s; %s", e->had_ip ? "link ended" : "sign-in failed", lte_ue_err_text(e->reason),
			 e->retry ? "signing in again" : "no new sign-in");
	} else if (id == LTE_EVENT_STOPPED) {
		ESP_LOGW(TAG, "LTE stopped (see the lines above); reset the board to start again");
	}
}

static void print_status(void)
{
	struct lte_modem_stats m;
	struct lte_netif_stats l;
	lte_modem_stats(&m);
	lte_netif_stats(&l);
	ESP_LOGI(TAG, "PPP %s; packets host->LTE %u, LTE->host %u, dropped from host %u, to host %u, bad frames %u",
		 m.ppp_up ? "up" : "down", (unsigned)m.host_to_lte, (unsigned)m.lte_to_host, (unsigned)m.host_dropped,
		 (unsigned)m.lte_dropped, (unsigned)m.bad_frames);
	ESP_LOGI(TAG, "LTE: sign-ins %u, with an address %u, packets up %u down %u, dropped up %u (copies %u) down %u",
		 (unsigned)l.links, (unsigned)l.bearers, (unsigned)l.ul, (unsigned)l.dl, (unsigned)l.ul_drop,
		 (unsigned)l.ul_dup, (unsigned)l.dl_drop);
	ESP_LOGI(TAG, "internal heap: free %u, lowest %u bytes", (unsigned)heap_caps_get_free_size(MALLOC_CAP_INTERNAL),
		 (unsigned)heap_caps_get_minimum_free_size(MALLOC_CAP_INTERNAL));
}

void app_main(void)
{
	ESP_ERROR_CHECK(esp_netif_init());
	ESP_ERROR_CHECK(esp_event_loop_create_default());

	const struct lte_netif_config config = LTE_NETIF_CONFIG_DEFAULT();
	esp_netif_t *lte = lte_netif_create(&config);
	if (lte == NULL) {
		ESP_LOGE(TAG, "no memory for the LTE interface");
		return;
	}
	ESP_ERROR_CHECK(esp_event_handler_instance_register(LTE_EVENT, ESP_EVENT_ANY_ID, on_event, NULL, NULL));
	const struct lte_modem_config modem = LTE_MODEM_CONFIG_DEFAULT();
	const esp_err_t merr = lte_modem_start(lte, &modem);
	if (merr != ESP_OK) {
		ESP_LOGE(TAG, "modem start failed: %s", esp_err_to_name(merr));
		return;
	}

	/* The SIM: the lab sends it over USB after every reset; a product calls lte_netif_set_sim(&sim) here. */
	lab_console_start();
	if (!lte_netif_has_sim()) ESP_LOGI(TAG, "waiting for the SIM (scripts/load_sim.py)");
	while (!lte_netif_has_sim()) vTaskDelay(pdMS_TO_TICKS(200));

	const esp_err_t err = lte_netif_start(lte);
	if (err != ESP_OK) {
		ESP_LOGE(TAG, "lte_netif_start failed: %s", esp_err_to_name(err));
		return;
	}
	for (;;) {
		vTaskDelay(pdMS_TO_TICKS(STATUS_EVERY_MS));
		print_status();
	}
}

/* ---- The lab's USB console (not LTE API): version, reset, softsim load <n> | status | clear, modem
 * (apps/lab_shell.c). A product loads its SIM with lte_netif_set_sim and needs none of this. ---- */

static int sim_install(const char *hex, size_t len)
{
	return lte_netif_set_sim_profile(hex, len) == ESP_OK ? 0 : -1;
}

static const char *sim_clear(void)
{
	return lte_netif_set_sim(NULL) == ESP_OK ? "SoftSIM profile empty" : "SoftSIM busy: the LTE library runs";
}

static bool run(char **w, int n)
{
	if (n == 1 && strcmp(w[0], "modem") == 0) {
		print_status();
		return true;
	}
	return false;
}

static const struct lab_shell shell = {
	.stamp = LTE_BUILD_STAMP,	/* commit and dirty-diff hash (main/CMakeLists.txt) */
	.sim_install = sim_install, .sim_loaded = lte_netif_has_sim, .sim_clear = sim_clear, .run = run,
};

static void console_task(void *arg)
{
	(void)arg;
	lab_shell_run(&shell);
}

void lab_console_start(void)
{
	sdr_os_init();
	/* IDF's log lines through the console's writer: whole lines. */
	esp_log_set_vprintf(sdr_console_vprintf);
	if (xTaskCreatePinnedToCore(console_task, "console", 4096, NULL, 2, NULL, 0) != pdPASS) {
		sdr_console_printf("lte_modem: no memory for the console task\n");
	}
}
