/* SPDX-License-Identifier: AGPL-3.0-or-later */
/* The LTE link as an L2-less esp_netif + lwIP interface (lte_netif.h) with its own radio task. Transmit (tcpip
 * thread) only queues; the radio task never waits for lwIP while a link runs. */
#include <stdarg.h>
#include <stdio.h>
#include <string.h>

#include "freertos/FreeRTOS.h"
#include "freertos/queue.h"
#include "freertos/semphr.h"
#include "freertos/task.h"

#include "sdkconfig.h"
#include "esp_event.h"
#include "esp_log.h"
#include "esp_netif.h"
#include "esp_netif_net_stack.h"
#include "lwip/esp_netif_net_stack.h"
#include "lwip/netif.h"
#include "lwip/pbuf.h"
#include "lwip/tcpip.h"

#include "lte_netif.h"
#include "lte_ue_priv.h"
#include "lte_phy_internal.h"

/* The project settings the radio timing was built on (all in sdkconfig.lte). */
#if CONFIG_FREERTOS_HZ != 1000
#error "lte_netif: CONFIG_FREERTOS_HZ must be 1000 (add components/lte_netif/sdkconfig.lte to SDKCONFIG_DEFAULTS)"
#endif
#ifndef CONFIG_ESP_DEFAULT_CPU_FREQ_MHZ_240
#error "lte_netif: the CPU must run at 240 MHz (add components/lte_netif/sdkconfig.lte to SDKCONFIG_DEFAULTS)"
#endif
#ifdef CONFIG_FREERTOS_UNICORE
#error "lte_netif: both cores are needed (add components/lte_netif/sdkconfig.lte to SDKCONFIG_DEFAULTS)"
#endif
#ifdef CONFIG_ESP_TASK_WDT_CHECK_IDLE_TASK_CPU1
#error "lte_netif: the radio task holds core 1 for a whole link: unset CONFIG_ESP_TASK_WDT_CHECK_IDLE_TASK_CPU1"
#endif
#ifndef CONFIG_LWIP_TCPIP_TASK_AFFINITY_CPU0
#error "lte_netif: lwIP's task must be on core 0 (CONFIG_LWIP_TCPIP_TASK_AFFINITY_CPU0, see sdkconfig.lte)"
#endif

ESP_EVENT_DEFINE_BASE(LTE_EVENT);

static const char *TAG = "lte_netif";

struct packet {
	uint16_t size;
	uint8_t ip[LTE_UE_HOLD_MTU];
};

/* Drop copies. UDP: the same transport bytes sent under dup_ms ago (a copy costs ~1 s of uplink). Others (TCP
 * resends are its recovery): only while the first copy is still queued or on the air (< dup_air_ms). */
enum { dup_keep = 4, dup_ms = 6000, dup_air_ms = 3000 };
struct seen {
	uint32_t hash;
	TickType_t at;
	uint32_t n;	/* its number in the queue (queued count), 0 for UDP */
};

static struct {
	esp_netif_driver_base_t base;	/* first: esp_netif's driver handle */
	struct lte_netif_config config;
	esp_netif_t *netif;
	QueueHandle_t queue;
	volatile bool up, want_up, stop;
	bool claimed;	/* under claim_mux */
	uint8_t ip[4], dns[4];
	struct lte_netif_stats stats;
	struct seen seen[dup_keep];	/* the tcpip thread only */
	uint8_t seen_next;
	volatile uint32_t queued, taken;	/* packets queued (tcpip thread) and taken by the radio (radio task) */
	volatile TickType_t taken_at;
	/* The silent-link watch: packets handed to the link since the last downlink packet. */
	volatile uint32_t asked;		/* packets the stack gave us (tcpip thread) */
	volatile TickType_t asked_first;	/* when the first one after a downlink packet came (tcpip thread) */
	volatile uint32_t asked_at_dl;		/* `asked` at the last downlink packet, or at link up (radio task) */
	volatile TickType_t dl_at;		/* when that was (radio task) */
	volatile bool silent;			/* the watch ended the link (radio task) */
	uint8_t silent_run;			/* links in a row that it ended (radio task) */
	bool made;				/* the last sign-in only made the preamble (radio task) */
	/* Pass-through (lte_netif_set_tap): downlink packets go to tap, not lwIP; uplink comes from
	 * lte_netif_tap_send, and lwIP's own output is dropped. */
	lte_netif_tap_fn tap;
	void *tap_arg;
} lte;

static portMUX_TYPE claim_mux = portMUX_INITIALIZER_UNLOCKED;

/* One owner at a time: lte_netif_start's task or a SIM load. */
static bool claim(void)
{
	taskENTER_CRITICAL(&claim_mux);
	const bool ok = !lte.claimed;
	lte.claimed = true;
	taskEXIT_CRITICAL(&claim_mux);
	return ok;
}

static void release(void)
{
	taskENTER_CRITICAL(&claim_mux);
	lte.claimed = false;
	taskEXIT_CRITICAL(&claim_mux);
}

/* An LTE_EVENT to the default loop, without waiting (dropped when the loop's queue is full). */
static void post(enum lte_event id, const void *data, size_t size)
{
	(void)esp_event_post(LTE_EVENT, id, data, size, 0);
}

/* FNV-1a of the destination and everything after the IP header (ID and checksum change per copy). */
static uint32_t transport_hash(const uint8_t *ip, size_t len)
{
	const size_t ihl = (size_t)(ip[0] & 15U) * 4U;
	uint32_t h = 2166136261U;
	for (size_t i = 16; i < 20; i++) h = (h ^ ip[i]) * 16777619U;
	for (size_t i = ihl; i < len; i++) h = (h ^ ip[i]) * 16777619U;
	return h;
}

/* A copy of a packet still counted as going (above): true, drop it. */
static bool duplicate(const uint8_t *ip, size_t len, uint32_t *hash)
{
	if (len < 20 || (ip[0] >> 4) != 4) return false;
	const uint32_t h = *hash = transport_hash(ip, len);
	const TickType_t now = xTaskGetTickCount();
	const uint32_t taken = lte.taken;
	for (unsigned i = 0; i < dup_keep; i++) {
		const struct seen *s = &lte.seen[i];
		if (!s->at || s->hash != h) continue;
		if (!s->n ? now - s->at < pdMS_TO_TICKS(dup_ms) :
			    s->n > taken || (s->n == taken && now - lte.taken_at < pdMS_TO_TICKS(dup_air_ms))) {
			return true;
		}
	}
	return false;
}

/* Our SYN's MSS (MTU - 40 = 40 B) raised to dl_mss: the MTU limits only our uplink, so the peer sends a few
 * large segments instead of 48-byte ones. TCP checksum updated in place (RFC 1624). */
enum { dl_mss = 1400 };
static void syn_mss(uint8_t *ip, size_t len)
{
	const size_t ihl = (size_t)(ip[0] & 15U) * 4U;
	if (ip[9] != 6 || len < ihl + 20) return;
	uint8_t *tcp = ip + ihl;
	const size_t doff = (size_t)(tcp[12] >> 4) * 4U;
	if (!(tcp[13] & 0x02) || doff < 20 || len < ihl + doff) return;
	for (size_t i = 20; i + 4 <= doff && tcp[i] != 0;) {
		if (tcp[i] == 1) {
			i++;
			continue;
		}
		if (tcp[i] == 2 && tcp[i + 1] == 4 && (i & 1) == 0) {
			const uint16_t old = (uint16_t)(tcp[i + 2] << 8 | tcp[i + 3]);
			if (old >= dl_mss) return;
			uint32_t sum = (uint16_t)~(tcp[16] << 8 | tcp[17]);
			sum += (uint16_t)~old;
			sum += dl_mss;
			while (sum >> 16) sum = (sum & 0xffffU) + (sum >> 16);
			const uint16_t check = (uint16_t)~sum;
			tcp[i + 2] = dl_mss >> 8;
			tcp[i + 3] = dl_mss & 0xff;
			tcp[16] = (uint8_t)(check >> 8);
			tcp[17] = (uint8_t)check;
			return;
		}
		if (tcp[i + 1] < 2) return;
		i += tcp[i + 1];
	}
}

static void remember(const uint8_t *ip, uint32_t hash)
{
	const TickType_t now = xTaskGetTickCount();
	lte.seen[lte.seen_next++ % dup_keep] =
		(struct seen){.hash = hash, .at = now ? now : 1, .n = ip[9] == 17 ? 0U : lte.queued};
}

/* The queue emptied (a new link, or the link ended): nothing in it counts as going. */
static void queue_flush(void)
{
	xQueueReset(lte.queue);
	lte.taken = lte.queued;
	lte.taken_at = 0;
	lte.asked_at_dl = lte.asked;
	lte.dl_at = xTaskGetTickCount();
}

/* Silent-link watch: after silent_packets packets with no downlink packet, the first dead_link_s ago, the link
 * is given up and we sign in again (a new sign-in often works). The wait doubles per link in a row ended this
 * way, so a peer that never answers costs two short links. dead_link_s 0: off. */
enum { silent_packets = 3 };
static bool link_silent(void)
{
	const uint32_t wait_s = (uint32_t)lte.config.dead_link_s << (lte.silent_run < 4 ? lte.silent_run : 4);
	if (!wait_s || lte.asked - lte.asked_at_dl < silent_packets) return false;
	/* No lock between the threads: a downlink packet's time stands in when asked_first is stale. */
	const TickType_t first = lte.asked_first, dl = lte.dl_at;
	const TickType_t since = (int32_t)(first - dl) > 0 ? first : dl;
	return xTaskGetTickCount() - since >= pdMS_TO_TICKS(1000U * wait_s);
}

/* Stack side (lwIP netif) */

static err_t lte_output(struct netif *netif, struct pbuf *p, const ip4_addr_t *next_hop)
{
	(void)next_hop;	/* point to point: everything goes to the network */
	if (lte.tap) return ERR_OK;	/* pass-through: the link carries only the tap's packets */
	esp_netif_t *esp_netif = esp_netif_get_handle_from_netif_impl(netif);
	if (!esp_netif) return ERR_IF;
	if (p->next == NULL) return esp_netif_transmit(esp_netif, p->payload, p->len) == ESP_OK ? ERR_OK : ERR_MEM;
	struct pbuf *q = pbuf_clone(PBUF_RAW, PBUF_RAM, p);	/* a chain: one flat copy */
	if (!q) return ERR_MEM;
	const esp_err_t ret = esp_netif_transmit(esp_netif, q->payload, q->len);
	pbuf_free(q);
	return ret == ESP_OK ? ERR_OK : ERR_MEM;
}

static err_t lte_netif_init(struct netif *netif)
{
	netif->name[0] = 'l';
	netif->name[1] = 't';
	netif->hwaddr_len = 0;
	netif->mtu = LTE_UE_HOLD_MTU;
	netif->flags = 0;	/* no ARP, no broadcast: raw IP */
	netif->output = lte_output;
	return ERR_OK;
}

static esp_err_t lte_netif_input(void *h, void *buffer, size_t len, void *eb)
{
	(void)eb;
	struct netif *netif = h;
	if (!buffer || !netif_is_up(netif)) return ESP_FAIL;
	struct pbuf *p = pbuf_alloc(PBUF_RAW, (u16_t)len, PBUF_RAM);
	if (!p) return ESP_ERR_NO_MEM;
	memcpy(p->payload, buffer, len);
	if (netif->input(p, netif) != ERR_OK) {	/* tcpip_input: a post to the tcpip thread */
		pbuf_free(p);
		return ESP_FAIL;
	}
	return ESP_OK;
}

static const struct esp_netif_netstack_config lte_netstack = {
	.lwip = {.init_fn = lte_netif_init, .input_fn = lte_netif_input},
};

/* Driver side */

/* From the tcpip thread, or in pass-through from the tap's one task (lwIP's output is dropped then). */
static esp_err_t lte_transmit(void *handle, void *buffer, size_t len)
{
	(void)handle;
	static struct packet out;	/* one caller at a time (above) */
	if (!lte.up || len > sizeof(out.ip) || !len) {
		lte.stats.ul_drop++;
		return ESP_OK;	/* no link, or too big: dropped as on a lossy link (lwIP retries) */
	}
	uint32_t hash = 0;
	if (duplicate(buffer, len, &hash)) {
		lte.stats.ul_dup++;
		return ESP_OK;	/* as delivered: the first copy is on its way */
	}
	if (lte.asked == lte.asked_at_dl) lte.asked_first = xTaskGetTickCount();	/* the silent-link watch */
	lte.asked++;
	out.size = (uint16_t)len;
	memcpy(out.ip, buffer, len);
	if (len >= 20) syn_mss(out.ip, len);
	if (xQueueSend(lte.queue, &out, 0) != pdTRUE) {
		lte.stats.ul_drop++;
		return ESP_ERR_NO_MEM;
	}
	lte.queued++;
	if (len >= 20) remember(buffer, hash);
	return ESP_OK;
}

static esp_err_t lte_post_attach(esp_netif_t *netif, void *args)
{
	esp_netif_driver_base_t *base = args;
	base->netif = netif;
	const esp_netif_driver_ifconfig_t ifconfig = {.handle = base, .transmit = lte_transmit};
	return esp_netif_set_driver_config(netif, &ifconfig);
}

/* The radio side's callbacks (lte_ue_hold, on the radio task) */

/* On the tcpip thread: address, DNS, netif up (posts IP_EVENT_PPP_GOT_IP). */
static void link_up(void *arg)
{
	(void)arg;
	if (!lte.want_up) return;	/* the link ended before lwIP got here */
	esp_netif_ip_info_t info = {0};
	memcpy(&info.ip.addr, lte.ip, 4);
	info.gw = info.ip;
	info.netmask.addr = 0xffffffffU;
	esp_netif_dns_info_t dns = {0};
	memcpy(&dns.ip.u_addr.ip4.addr, lte.dns, 4);
	dns.ip.type = ESP_IPADDR_TYPE_V4;
	(void)esp_netif_set_ip_info(lte.netif, &info);
	(void)esp_netif_set_dns_info(lte.netif, ESP_NETIF_DNS_MAIN, &dns);
	esp_netif_action_connected(lte.netif, NULL, 0, NULL);	/* netif up, link up */
	(void)esp_netif_set_default_netif(lte.netif);
	lte.up = true;
	const struct lte_event_connected evt = {.ip = info.ip, .dns = dns.ip.u_addr.ip4};
	post(LTE_EVENT_CONNECTED, &evt, sizeof(evt));
	(void)esp_netif_set_ip_info(lte.netif, &info);	/* up now: this one posts the event */
}

static void hold_up(void *arg, const uint8_t ip[4], const uint8_t dns[4])
{
	(void)arg;
	memcpy(lte.ip, ip, 4);
	memcpy(lte.dns, dns, 4);
	lte.stats.bearers++;
	lte.want_up = true;
	queue_flush();	/* nothing from an older link */
	if (tcpip_try_callback(link_up, NULL) != ERR_OK) ESP_LOGW(TAG, "link up: tcpip queue full");
}

static size_t hold_next_ul(void *arg, uint8_t *buf, size_t capacity)
{
	(void)arg;
	struct packet p;
	if (xQueueReceive(lte.queue, &p, 0) != pdTRUE) return 0;
	lte.taken_at = xTaskGetTickCount();
	lte.taken++;
	if (p.size > capacity) {
		lte.stats.ul_drop++;
		return 0;
	}
	memcpy(buf, p.ip, p.size);
	lte.stats.ul++;
	return p.size;
}

static void hold_dl(void *arg, const uint8_t *ip, size_t size)
{
	(void)arg;
	lte.asked_at_dl = lte.asked;	/* the link answers */
	lte.dl_at = xTaskGetTickCount();
	lte.silent_run = 0;
	if (lte.tap) {
		lte.tap(lte.tap_arg, ip, size);
		lte.stats.dl++;
	} else if (esp_netif_receive(lte.netif, (void *)ip, size, NULL) == ESP_OK) {
		lte.stats.dl++;
	} else {
		lte.stats.dl_drop++;
	}
}

static bool hold_keep(void *arg)
{
	(void)arg;
	if (lte.stop) return false;	/* lte_netif_stop: the current link ends too, not only the next ones */
	if (!lte.up || !link_silent()) return true;
	lte.silent = true;	/* said after the link (lte_netif_link_): nothing is written from here */
	return false;
}

static const struct lte_ue_hold hold = {
	.up = hold_up, .next_ul = hold_next_ul, .dl = hold_dl, .keep = hold_keep,
};

/* API */

esp_netif_t *lte_netif_create(const struct lte_netif_config *config)
{
	if (!config) return NULL;
	if (lte.netif) {	/* made before: the new settings, unless a start or a run is using the old ones */
		if (claim()) {
			lte.config = *config;
			release();
		}
		return lte.netif;
	}
	lte.config = *config;
	if (!lte.config.tx_queue) lte.config.tx_queue = 4;
	if (esp_netif_init() != ESP_OK) return NULL;
	const esp_err_t loop = esp_event_loop_create_default();
	if (loop != ESP_OK && loop != ESP_ERR_INVALID_STATE) return NULL;
	if (!lte.queue) lte.queue = xQueueCreate(lte.config.tx_queue, sizeof(struct packet));
	if (!lte.queue) return NULL;
	static const esp_netif_inherent_config_t base = {
		.flags = ESP_NETIF_FLAG_EVENT_IP_MODIFIED,
		.get_ip_event = IP_EVENT_PPP_GOT_IP,
		.lost_ip_event = IP_EVENT_PPP_LOST_IP,
		.if_key = "LTE_DEF",
		.if_desc = "lte",
		.route_prio = 20,
	};
	const esp_netif_config_t cfg = {.base = &base, .stack = &lte_netstack};
	esp_netif_t *netif = esp_netif_new(&cfg);
	if (!netif) return NULL;
	lte.base.post_attach = lte_post_attach;
	if (esp_netif_attach(netif, &lte.base) != ESP_OK) {
		esp_netif_destroy(netif);
		return NULL;
	}
	esp_netif_action_start(netif, NULL, 0, NULL);
	lte.netif = netif;
	return netif;
}

/* The link ended: netif down, IP_EVENT_PPP_LOST_IP, the queue emptied. */
static void link_down(void)
{
	lte.want_up = false;
	if (!lte.up) return;
	lte.up = false;
	esp_netif_action_disconnected(lte.netif, NULL, 0, NULL);
	ip_event_got_ip_t evt = {.esp_netif = lte.netif};
	(void)esp_event_post(IP_EVENT, IP_EVENT_PPP_LOST_IP, &evt, sizeof(evt), 0);
	queue_flush();
}

/* One sign-in and its link (on the radio task) */

/* LTE_EVENT_CONNECTING, lte_ue_hold, interface down again. Fills *out except the retry fields and counts fails
 * in a row. Returns lte_ue_hold's result. */
static lte_ue_err_t link_once(lte_ue_t *ue, struct lte_event_connecting *count, struct lte_event_disconnected *out)
{
	count->attempt++;
	post(LTE_EVENT_CONNECTING, count, sizeof(*count));
	lte.stats.links++;
	const uint16_t bearers = lte.stats.bearers;
	lte.silent = false;
	lte_ue_err_t err = lte_ue_hold(ue, &lte.config.tower, &hold);
	const bool had_ip = lte.up;	/* IP_EVENT_PPP_GOT_IP was posted: link_down posts the LOST_IP */
	link_down();
	if (lte.silent && err == LTE_UE_OK) {	/* the silent-link watch ended it */
		err = LTE_UE_ERR_NO_ANSWER;
		lte.stats.silent++;
		if (lte.silent_run < 255) lte.silent_run++;
	}
	struct lte_ue_status status;
	lte_ue_status(ue, &status);
	/* lte_ue_hold says OK once the address message was read, even if the link ended before it came up: the app is
	 * told "link lost". */
	const bool unborn = err == LTE_UE_OK && lte.stats.bearers == bearers && !lte.stop;
	/* A sign-in that only made the preamble (new tower settings) is not a failure; a second in a row is. */
	const bool excused = err == LTE_UE_ERR_PREAMBLE_MADE && !lte.made;
	lte.made = err == LTE_UE_ERR_PREAMBLE_MADE;
	if (lte.stats.bearers != bearers) count->fails = 0;
	else if (!excused) count->fails++;
	*out = (struct lte_event_disconnected){
		.reason = unborn ? LTE_UE_ERR_LINK_LOST : err, .stage = status.stage, .had_ip = had_ip, .fails = count->fails,
	};
	ESP_LOGI(TAG, "link %u ended: %s%s", (unsigned)count->attempt, lte_ue_err_text(err),
		 lte.silent ? " (it had an address and brought nothing down: given up)"
		 : unborn   ? " (the address message came, the link did not come up)" : "");
	return err;
}

/* The radio task (lte_netif_start) */

/* Core 1 (IDF's tick work, timer task and boot interrupts are on core 0), 16 KB, priority 23. */
#define RADIO_CORE  1
#define RADIO_STACK 16384U
#define RADIO_PRIO  (SDR_TASK_PRIO_BASE - SDR_TASK_PRIO_RADIO)

static struct {
	SemaphoreHandle_t up;		/* given by the task when the bring-up has ended */
	SemaphoreHandle_t wake;		/* given by lte_netif_stop: ends the wait between sign-ins */
	StaticSemaphore_t up_mem, wake_mem;
	esp_err_t up_err;
	bool radio_up;			/* the radio part of the bring-up is done (once per boot) */
	lte_ue_t *ue;
} st;

/* Radio lines to the console from a static buffer: no heap on the radio task. */
static void trace_console(void *arg, int level, const char *fmt, ...)
{
	static char line[1024];
	(void)arg;
	(void)level;
	va_list ap;
	va_start(ap, fmt);
	const int n = vsnprintf(line, sizeof(line), fmt, ap);
	va_end(ap);
	if (n > 0) (void)sdr_console_write(line, (size_t)n < sizeof(line) ? (size_t)n : sizeof(line) - 1U);
}

static esp_err_t radio_up(void)
{
	if (st.radio_up) return ESP_OK;
	/* Decoder boot values and fast-lock profiles (not all zero). */
	esp_sdr_dl_set_cfo(0.0f);
	esp_sdr_fastlock_reset();
	int ret = esp_sdr_init();
	if (ret != 0) {
		ESP_LOGE(TAG, "radio init failed (%d)", ret);
		return ESP_FAIL;
	}
	/* Every filter wide open: the PHY's own settings are narrower than the LTE carrier. */
	ret = esp_sdr_rx_set_lpf(0);
	if (ret == 0) ret = esp_sdr_tx_set_lpf(0, 0);
	if (ret != 0) {
		ESP_LOGE(TAG, "radio filters failed (%d)", ret);
		return ESP_FAIL;
	}
	st.radio_up = true;
	return ESP_OK;
}

/* The radio, the LTE library (new settings each start) and the PHY worker on the other core. On the radio task. */
static esp_err_t bring_up(const struct lte_netif_config *c)
{
	if (radio_up() != ESP_OK) return ESP_FAIL;
	struct lte_ue_config config = LTE_UE_CONFIG_DEFAULT;
	config.xtal_ppb = c->xtal_ppb;
	config.tx_gain = c->tx_gain;
	config.allow_tx = c->allow_tx;
	config.trace = c->trace;
	config.trace_arg = c->trace_arg;
	if (!config.trace) config.trace = trace_console;
	const lte_ue_err_t err = lte_ue_start(&config, &st.ue);
	if (err != LTE_UE_OK) {
		ESP_LOGE(TAG, "LTE start failed (%s)", lte_ue_err_text(err));
		return ESP_FAIL;
	}
	const int ret = sdr_phy_worker_start_on(1 - RADIO_CORE);
	if (ret != 0) {
		ESP_LOGE(TAG, "PHY worker failed (%d)", ret);
		return ESP_FAIL;
	}
	return ESP_OK;
}

static void radio_task(void *arg)
{
	(void)arg;
	const struct lte_netif_config *c = &lte.config;
	st.up_err = bring_up(c);
	const bool up = st.up_err == ESP_OK;
	if (!up) release();	/* lte_netif_start returns the error: no event */
	xSemaphoreGive(st.up);
	if (!up) vTaskDelete(NULL);

	/* Retry rule: failed sign-ins in bursts of `fast` without a wait, then one wait. A network refusal always waits;
	 * refused_max in a row end the run. A refusal before the radio is touched ends it at once. */
	const unsigned fast = c->retry_fast ? c->retry_fast : (unsigned)CONFIG_LTE_NETIF_RETRY_FAST;
	const uint32_t wait_ms = 1000U * (c->retry_wait_s ? c->retry_wait_s : (uint32_t)CONFIG_LTE_NETIF_RETRY_WAIT_S);
	enum { refused_max = 3 };
	unsigned refused = 0;
	struct lte_event_connecting count = {0};
	post(LTE_EVENT_STARTED, NULL, 0);
	while (!lte.stop) {
		struct lte_event_disconnected end;
		const uint16_t fails = count.fails;
		const lte_ue_err_t err = link_once(st.ue, &count, &end);
		const bool refusal = err == LTE_UE_ERR_SIM_AUTH_FAILED || err == LTE_UE_ERR_NETWORK_REJECTED;
		const bool bad_call = err == LTE_UE_ERR_INVALID_ARGUMENT || err == LTE_UE_ERR_NO_SIM ||
				      err == LTE_UE_ERR_TOWER_NOT_SUPPORTED;
		refused = refusal ? refused + 1U : 0U;
		end.retry = !bad_call && refused < refused_max && !lte.stop;
		const bool wait = refusal || (count.fails > fails && count.fails % fast == 0);
		end.retry_in_ms = end.retry && wait ? wait_ms : 0;
		post(LTE_EVENT_DISCONNECTED, &end, sizeof(end));
		if (!end.retry) break;
		/* The wait gives core 1 back; lte_netif_stop ends it early. */
		if (end.retry_in_ms) (void)xSemaphoreTake(st.wake, pdMS_TO_TICKS(end.retry_in_ms));
	}
	(void)lte_ue_disconnect(st.ue);	/* transmit gain 0 */
	release();
	/* At rest now, so this one may wait for room in the event queue. */
	(void)esp_event_post(LTE_EVENT, LTE_EVENT_STOPPED, NULL, 0, pdMS_TO_TICKS(1000));
	vTaskDelete(NULL);
}

esp_err_t lte_netif_start(esp_netif_t *netif)
{
	const struct lte_netif_config *c = &lte.config;
	if (!netif || netif != lte.netif) return ESP_ERR_INVALID_ARG;
	if (!claim()) return ESP_ERR_INVALID_STATE;
	esp_err_t ret = ESP_OK;
	if (!c->allow_tx) {
		ESP_LOGE(TAG, "transmit not allowed: set allow_tx (menuconfig: LTE network interface) only where you "
			      "may transmit on the tower's band");
		ret = ESP_ERR_NOT_ALLOWED;
	} else if (!s3_softsim_loaded()) {
		ESP_LOGE(TAG, "no SIM loaded: call lte_netif_set_sim first");
		ret = ESP_ERR_INVALID_STATE;
	}
	if (ret != ESP_OK) {
		release();
		return ret;
	}
	sdr_os_init();
	/* IDF's log lines through our console writer: whole lines (IDF's USB path drops lines during interrupts-off). */
	esp_log_set_vprintf(sdr_console_vprintf);
	if (!st.up) {	/* once: we hold the claim */
		st.up = xSemaphoreCreateBinaryStatic(&st.up_mem);
		st.wake = xSemaphoreCreateBinaryStatic(&st.wake_mem);
	}
	(void)xSemaphoreTake(st.up, 0);
	(void)xSemaphoreTake(st.wake, 0);
	lte.stop = false;
	if (xTaskCreatePinnedToCore(radio_task, "lte", RADIO_STACK, NULL, RADIO_PRIO, NULL, RADIO_CORE) != pdPASS) {
		release();
		return ESP_ERR_NO_MEM;
	}
	(void)xSemaphoreTake(st.up, portMAX_DELAY);
	return st.up_err;
}

/* The SIM */

esp_err_t lte_netif_set_sim(const struct lte_ue_sim *sim)
{
	if (!claim()) return ESP_ERR_INVALID_STATE;
	const lte_ue_err_t err = lte_ue_load_sim(lte_ue_get(), sim);
	release();
	return err == LTE_UE_OK ? ESP_OK : err == LTE_UE_ERR_RADIO_BUSY ? ESP_ERR_INVALID_STATE : ESP_ERR_INVALID_ARG;
}

esp_err_t lte_netif_set_sim_profile(const char *hex, size_t len)
{
	if (!hex || !len || len > S3_SOFTSIM_HEX_MAX || (len & 1U)) return ESP_ERR_INVALID_ARG;
	if (!claim()) return ESP_ERR_INVALID_STATE;
	const int ret = lte_ue_get()->busy ? 1 : s3_softsim_install(hex, len);
	release();
	return ret == 0 ? ESP_OK : ret > 0 ? ESP_ERR_INVALID_STATE : ESP_ERR_INVALID_ARG;
}

bool lte_netif_has_sim(void)
{
	return s3_softsim_loaded();
}

void lte_netif_stop(esp_netif_t *netif)
{
	(void)netif;
	lte.stop = true;
	if (st.wake) (void)xSemaphoreGive(st.wake);	/* ends the radio task's wait between sign-ins */
}

void lte_netif_stats(struct lte_netif_stats *out)
{
	if (out) *out = lte.stats;
}

/* Pass-through */

esp_err_t lte_netif_set_tap(lte_netif_tap_fn tap, void *arg)
{
	if (!lte.netif) return ESP_ERR_INVALID_STATE;
	if (!claim()) return ESP_ERR_INVALID_STATE;
	lte.tap_arg = arg;
	lte.tap = tap;
	release();
	return ESP_OK;
}

esp_err_t lte_netif_tap_send(const uint8_t *ip, size_t len)
{
	if (!lte.tap || !ip) return ESP_ERR_INVALID_STATE;
	if (len > LTE_UE_HOLD_MTU) {
		lte.stats.ul_drop++;
		return ESP_ERR_INVALID_SIZE;
	}
	return lte_transmit(NULL, (void *)ip, len);
}
