/* SPDX-License-Identifier: AGPL-3.0-or-later */
/* The one context, the public calls (lte_ue.h), the sign-in (lte_ue_connect) and the held link (lte_ue_hold: one
 * sign-in, packets from the hold's source, downlink to its sink). */
#include <errno.h>
#include <stdarg.h>
#include <stdio.h>
#include <string.h>

#include <esp_sdr/dl_decode.h>
#include <esp_sdr/esp_sdr.h>
#include <esp_sdr/esp_sdr_rx.h>
#include <esp_sdr/esp_sdr_tx.h>
#include <esp_sdr/msg3_real.h>

#include "lte_ue_priv.h"
#include "s3_lte_nas.h"
#include "s3_lte_up.h"
#if LTE_UE_XTAL_AUTO
#include "board_xtal.h"

#include "sdr_os.h"
int32_t lte_ue_board_xtal_ppb(int32_t fallback)
{
	const bool stored = board_xtal_load(&fallback) == 0;
	sdr_console_printf("lte: crystal %ld ppb (%s)\n", (long)fallback, stored ? "stored by the scanner" : "nothing stored");
	return fallback;
}
#else
#include "sdr_os.h"
#endif

/* lte_phy, no header: warm sequence tables (else the first Msg3 or decode stalls about 4 ms). */
void esp_sdr_seq_pregen(void);

/* The cell of this build, the only one (menuconfig "LTE cell and board"). */
enum { lab_dl_khz = cell_dl_mhz * 1000, lab_pci = ESP_SDR_DL_PCI, lab_bandwidth_mhz = 10 };

static const struct rach_options lte_ue_tuning_default = {
	.rapid = LTE_PRACH_RAPID_DEFAULT, .prach_rb = -1,
	.common = {.prach_index = 3, .contention_timer = 64, .max_msg3_tx = 5,
		   .n1pucch = CONFIG_LTE_CELL_N1_PUCCH_AN, .pucch_cqi_prbs = CONFIG_LTE_CELL_NRB_CQI,
		   .pucch_delta_shift = CONFIG_LTE_CELL_DELTA_SHIFT},
	.prach_subframe = 1,
};

static struct rach_dl_state dl_state;
static struct lte_ue lte_ue_instance;

struct lte_ue *lte_ue_get(void)
{
	return &lte_ue_instance;
}

static void quiet(void *arg, int level, const char *fmt, ...)
{
	(void)arg;
	(void)level;
	(void)fmt;
}

static bool started(const struct lte_ue *ue)
{
	return ue && ue->state != LTE_UE_STATE_OFF;
}

lte_ue_err_t lte_ue_start(const struct lte_ue_config *config, lte_ue_t **handle)
{
	struct lte_ue *ue = lte_ue_get();

	if (!config || !handle) return LTE_UE_ERR_INVALID_ARGUMENT;
	if (ue->busy) return LTE_UE_ERR_RADIO_BUSY;
	ue->dl_state = &dl_state;
	ue->config = *config;
	ue->out = config->trace ? config->trace : quiet;
	ue->out_arg = config->trace_arg;
	if (lte_phy_mem_init() != 0) return LTE_UE_ERR_RADIO_FAILED;
	esp_sdr_seq_pregen();
	(void)esp_sdr_tx_set_gain(0);
	ue->state = LTE_UE_STATE_IDLE;
	*handle = ue;
	return LTE_UE_OK;
}

lte_ue_err_t lte_ue_load_sim(lte_ue_t *ue, const struct lte_ue_sim *sim)
{
	if (!ue) return LTE_UE_ERR_INVALID_ARGUMENT;
	if (ue->busy) return LTE_UE_ERR_RADIO_BUSY;
	if (!sim) {
		s3_softsim_clear();
		return LTE_UE_OK;
	}
	const size_t digits = strnlen(sim->imsi, sizeof(sim->imsi));
	if (digits < 6 || digits >= sizeof(sim->imsi) || strspn(sim->imsi, "0123456789") != digits) {
		return LTE_UE_ERR_INVALID_ARGUMENT;
	}
	struct s3_softsim_profile profile = {0};
	memcpy(profile.imsi, sim->imsi, digits);
	memcpy(profile.key, sim->k, sizeof(profile.key));
	memcpy(profile.opc, sim->opc, sizeof(profile.opc));
	s3_softsim_set(&profile);
	s3_softsim_profile_clear(&profile);
	return LTE_UE_OK;
}

lte_ue_err_t lte_ue_disconnect(lte_ue_t *ue)
{
	if (!started(ue)) return LTE_UE_ERR_INVALID_ARGUMENT;
	if (ue->busy) return LTE_UE_ERR_RADIO_BUSY;
	(void)esp_sdr_tx_set_gain(0);
	ue->state = LTE_UE_STATE_IDLE;
	return LTE_UE_OK;
}

void lte_ue_status(const lte_ue_t *ue, struct lte_ue_status *out)
{
	if (!out) return;
	if (!ue) {
		memset(out, 0, sizeof(*out));
		return;
	}
	*out = ue->status;
	out->state = ue->state;
}

/* One attempt */

void lte_facts_session(struct lte_ue *ue, bool listen)
{
	struct lte_facts *f = &ue->facts;
	const struct rach_dl_state *dl = ue->dl_state;

	if (ue->knock.trying) return;
	f->setup_submitted = dl->setup_run.submitted;
	f->setup_acked = dl->setup_run.acknowledged;
	f->setup_total = dl->setup_run.total;
	if (!listen) return;
	f->session = true;
	for (unsigned i = 0; i < dl->nas_count && i < dl_nas_events; i++) {
		const struct dl_nas_event *e = &dl->nas[i];
		switch (e->type) {
		case S3_LTE_EMM_AUTHENTICATION_REQUEST:
			f->auth = true;
			f->auth_failed = e->auth == S3_LTE_NAS_AUTH_OK ? 0 : e->auth;
			break;
		case S3_LTE_EMM_SECURITY_MODE_COMMAND:
			f->smc = true;
			f->smc_failed = e->integrity == S3_LTE_NAS_MAC_FAIL || e->reply < 0;
			break;
		case S3_LTE_EMM_ATTACH_ACCEPT:
			f->attach_accepted = true;
			break;
		case S3_LTE_EMM_ATTACH_REJECT:
		case S3_LTE_EMM_AUTHENTICATION_REJECT:
		case 0x45:	/* Detach Request */
		case S3_LTE_EMM_IDENTITY_REQUEST:
		case S3_LTE_ESM_PDN_CONNECTIVITY_REJECT:
			if (!f->reject_type) {
				f->reject_type = e->type;
				f->reject_cause = e->cause;
			}
			break;
		default:
			break;
		}
	}
	for (unsigned i = 0; i < dl->rrc_count && i < dl_rrc_events; i++) {
		f->rrc_release |= dl->rrc[i].rrc == S3_LTE_RRC_DL_CONNECTION_RELEASE;
	}
	f->record_full = dl->nas_count >= dl_nas_events || dl->rrc_count >= dl_rrc_events;
	f->replies = dl->tx_count;
	if (dl->tx_count) {
		const struct dl_tx_event *last = &dl->tx[MIN(dl->tx_count, dl_replies) - 1U];
		f->last_reply = last->auth;
		f->last_acked = last->acked;
		f->last_total = last->total;
	}
	const struct s3_lte_bearer *bearer = s3_softsim_bearer();
	static const uint8_t no_ip[4];
	f->bearer = bearer != NULL;
	f->attach_accepted |= f->bearer;
	f->bearer_ip = bearer && memcmp(bearer->ipv4, no_ip, sizeof(no_ip)) != 0;
	const struct s3_lte_up *up = s3_softsim_udp();
	f->up_error = up->error != 0;
	f->query_tried = up->tried && up->ul_size != 0;
	f->query_sent = dl->query_sent;
	f->answered = (up->answered & 1U) != 0;
	const unsigned stops = MIN(ue->knock.stops, S3_LTE_KNOCK_SESSION_STOPS);
	f->knock_failed = stops && !ue->knock.stop[stops - 1U].live && !ue->knock.stop[stops - 1U].resumed;
	f->noseed2 = dl->noseed2;
}

lte_ue_err_t lte_ue_connect(lte_ue_t *ue, const struct lte_ue_tower *tower)
{
	if (!started(ue) || !ue->config.allow_tx || !tower) return LTE_UE_ERR_INVALID_ARGUMENT;
	if (!s3_softsim_loaded()) return LTE_UE_ERR_NO_SIM;
	if (tower->dl_khz != lab_dl_khz || tower->pci != lab_pci || tower->bandwidth_mhz != lab_bandwidth_mhz) {
		return LTE_UE_ERR_TOWER_NOT_SUPPORTED;
	}
	if (ue->busy) return LTE_UE_ERR_RADIO_BUSY;

	struct rach_options options = lte_ue_tuning_default;	/* rach_run writes into it */
	/* steps 0..17; a refused value keeps the previous step */
	if (esp_sdr_tx_set_gain(ue->config.tx_gain) != 0) return LTE_UE_ERR_INVALID_ARGUMENT;

	const uint8_t state = ue->state;
	ue->busy = true;
	ue->state = LTE_UE_STATE_CONNECTING;
	ue->abort_run.retries = 0;
	const struct rach_options given = options;	/* every try starts from the given */
	int ret;
	/* A try found dead before the bearer is followed by a new RACH, up to abort_retries; the last try is judged. */
	for (;;) {
		ue->abort_run.dead = false;
		memset(&ue->facts, 0, sizeof(ue->facts));
		uint8_t random_id[5];
		sdr_random_fill(random_id, sizeof(random_id));
		esp_sdr_msg3_request(options.ccch, random_id);
		memset(&ue->knock, 0, sizeof(ue->knock));
		ue->knock.options = &options;
		ret = rach_run(ue, &options);
		ue->knock.options = NULL;
		if (!ue->abort_run.dead || ue->abort_run.retries >= abort_retries) break;
		ue->abort_run.retries++;
		options = given;
		lte_print(ue, "lte: link silent, new RACH (try %u)", ue->abort_run.retries + 1U);
	}
	(void)esp_sdr_tx_set_gain(0);

	ue->facts.access_ret = (int16_t)CLAMP(ret, INT16_MIN, INT16_MAX);
	const struct lte_outcome result = lte_outcome(&ue->facts);
	ue->attempts++;
	ue->status = (struct lte_ue_status){.last_error = result.error, .stage = result.stage,
					    .sub_code = result.sub, .attempt = ue->attempts};
	ue->state = state;
	ue->busy = false;
	return result.error;
}

/* The held link */

static void hold_sink(void *arg, const uint8_t *ip, size_t size)
{
	const struct lte_ue_hold *h = arg;
	h->dl(h->arg, ip, size);
}

lte_ue_err_t lte_ue_hold(lte_ue_t *ue, const struct lte_ue_tower *tower, const struct lte_ue_hold *hold)
{
	if (!hold || !hold->next_ul || !hold->dl || !hold->up) return LTE_UE_ERR_INVALID_ARGUMENT;
	if (!ue || ue->busy) return ue ? LTE_UE_ERR_RADIO_BUSY : LTE_UE_ERR_INVALID_ARGUMENT;
	s3_softsim_hold_set(hold);
	s3_lte_up_set_sink(hold_sink, (void *)hold);
	const uint16_t before = ue->status.attempt;
	/* Zero the gate so a sign-in that fails early does not show the last link's. */
	memset(&ue->attach_gate, 0, sizeof(ue->attach_gate));
	lte_ue_err_t err = lte_ue_connect(ue, tower);
	if (ue->status.attempt != before && ue->status.stage >= LTE_UE_STAGE_BEARER) err = LTE_UE_OK;
	/* The eNodeB never acknowledged the Attach Complete: the link was not started. */
	if (ue->attach_gate.state == ac_dead) err = ue->status.last_error = LTE_UE_ERR_NOT_CONFIRMED;
	s3_lte_up_set_sink(NULL, NULL);
	s3_softsim_hold_set(NULL);
	return err;
}

_Static_assert((int)LTE_UE_HOLD_PACKETS <= (int)S3_LTE_SESSION_MAX, "one packet per session query slot");
_Static_assert(2 * ((int)LTE_UE_HOLD_MTU + (int)S3_LTE_PDCP_DRB_HEADER) <= UINT16_MAX, "the resend record's 16-bit offsets");
