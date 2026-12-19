# Sockets over LTE

`components/lte_netif` makes the LTE link a normal ESP-IDF network interface. Bring it up almost like Wi-Fi,
wait for the "got IP" event, then use ordinary sockets: `getaddrinfo`, `socket`, `sendto`, `recvfrom`,
`connect`, `send`, `recv`. 10 MHz cell only. Lab use only (see the [README](../README.md)).

## Quick start

```c
static void on_ip(void *arg, esp_event_base_t base, int32_t id, void *data)
{
    /* the link has an address: wake the task that uses sockets */
}

void app_main(void)
{
    ESP_ERROR_CHECK(esp_netif_init());
    ESP_ERROR_CHECK(esp_event_loop_create_default());
    struct lte_netif_config config = LTE_NETIF_CONFIG_DEFAULT();
    esp_netif_t *lte = lte_netif_create(&config);
    ESP_ERROR_CHECK(esp_event_handler_instance_register(IP_EVENT, IP_EVENT_PPP_GOT_IP, on_ip, NULL, NULL));
    ESP_ERROR_CHECK(lte_netif_set_sim(&sim));      /* IMSI + K + OPc, from your own storage */
    ESP_ERROR_CHECK(lte_netif_start(lte));         /* signs in, and again whenever the link ends */
    /* ... wait for on_ip, then getaddrinfo / socket / sendto / connect as on Wi-Fi */
}
```

Once per project:

1. **Project settings.** The radio needs a 240 MHz CPU, a 1000 Hz tick, both cores, lwIP on core 0 and a few
   more options, all in one file. In your project's `CMakeLists.txt`, before `project.cmake`:
   `set(SDKCONFIG_DEFAULTS "<repo>/components/lte_netif/sdkconfig.lte" "sdkconfig.defaults")`.
   The five that matter most are checked: a wrong one stops the build with a message that names it.
   The app partition must be 1.5 MB or more.
2. **Permission to transmit.** In `menuconfig` → "Component config" → "LTE network interface", tick "The radio may transmit" only in
   an authorized, cabled lab. Without it `lte_netif_start` returns `ESP_ERR_NOT_ALLOWED` and nothing is sent.
3. **Components.** `REQUIRES lte_netif esp_netif esp_event lwip` in `main/CMakeLists.txt`, and the repo's
   `components/` folder in `EXTRA_COMPONENT_DIRS`.

The full example is `apps/lte_sockets`.

## Wi-Fi and LTE side by side

| Step | Wi-Fi | LTE |
|---|---|---|
| Interface | `esp_netif_create_default_wifi_sta()` | `lte_netif_create(&config)` |
| Settings | `WIFI_INIT_CONFIG_DEFAULT()` | `LTE_NETIF_CONFIG_DEFAULT()` |
| Who you are | `esp_wifi_set_config()` | `lte_netif_set_sim()` |
| Go | `esp_wifi_start()` + `esp_wifi_connect()` | `lte_netif_start()` (connects and reconnects by itself) |
| Ready | `IP_EVENT_STA_GOT_IP` | `IP_EVENT_PPP_GOT_IP` |
| Link lost | `WIFI_EVENT_STA_DISCONNECTED`, you reconnect | `IP_EVENT_PPP_LOST_IP` + `LTE_EVENT_DISCONNECTED`; reconnects by itself |
| Stop | `esp_wifi_stop()` | `lte_netif_stop()`, then `LTE_EVENT_STOPPED` |
| Sockets, DNS | BSD sockets, `getaddrinfo` | the same |

## The calls

All in `components/lte_netif/include/lte_netif.h`; all may be called from any task, but `lte_netif_start` and `lte_netif_set_sim*` not from an
event handler.

| Call | What it does | Errors |
|---|---|---|
| `lte_netif_create(&config)` | Makes the interface (once). Does not touch the radio. | `NULL`: no memory or no config |
| `lte_netif_set_sim(&sim)` | Loads the SIM (`struct lte_ue_sim`: IMSI digits, K, OPc) into RAM; `NULL` clears it. | `ESP_ERR_INVALID_ARG` bad IMSI; `ESP_ERR_INVALID_STATE` while running |
| `lte_netif_set_sim_profile(hex, len)` | The same from a SoftSIM profile (hex text). | as above |
| `lte_netif_has_sim()` | True when a SIM is loaded. | none |
| `lte_netif_start(lte)` | Brings the radio up (tens of ms), then signs in and keeps signing in on its own task. | `ESP_ERR_INVALID_STATE` already started or no SIM; `ESP_ERR_NOT_ALLOWED` transmit not allowed; `ESP_ERR_NO_MEM`; `ESP_FAIL` radio did not come up; `ESP_ERR_INVALID_ARG` not an LTE interface |
| `lte_netif_stop(lte)` | Ends the link and stops; `LTE_EVENT_STOPPED` follows (usually within 2 s). | none |
| `lte_netif_stats(&out)` | Packet and sign-in counters. | none |

## Events

| Event | When | Data |
|---|---|---|
| `LTE_EVENT_STARTED` | radio up, first sign-in begins | none |
| `LTE_EVENT_CONNECTING` | a sign-in begins | try number, failures in a row |
| `LTE_EVENT_CONNECTED` | the link has an address | address, DNS server |
| `IP_EVENT_PPP_GOT_IP` | the same moment (standard event) | `ip_event_got_ip_t` |
| `IP_EVENT_PPP_LOST_IP` | the link ended | `ip_event_got_ip_t` |
| `LTE_EVENT_DISCONNECTED` | a sign-in failed or a link ended | reason (`lte_ue_err_text(reason)`), whether it had an address, whether a new sign-in follows |
| `LTE_EVENT_STOPPED` | stopped: after `lte_netif_stop`, or an error retrying cannot fix | none |

**Reconnecting is automatic.** After a failed sign-in or a link's end the library signs in again at once; after
every 10 failures in a row it waits 10 s (both in `menuconfig`). It stops for good only for: no SIM, cell not
supported, or the network refusing the SIM three times in a row.

**Silent links are given up.** If 3 or more packets were handed to the link and nothing came down for 15 s, the library
ends the link and signs in again (reason "the network stopped answering"). If the next link goes silent too, the
time doubles (up to 16 times). The time is `dead_link_s` in the config
(0 = never; use 0 if your app only sends, or talks to peers that may stay silent).

**What your sockets see when a link ends.** Packets sent with no link are dropped; a UDP socket stays usable,
send again after the next "got IP". TCP connections are closed by lwIP when the address goes away: connect again
after the next "got IP".

## Limits

| Topic | Limit |
|---|---|
| Cell | One: the 10 MHz cell the build is made for ([your cell](getting-started.md#your-cell)). Others are refused ("this tower type is not supported"). |
| Packet size | Uplink MTU 256 bytes (`menuconfig`, 80 to 256): keep UDP payloads to 228 bytes. lwIP cuts TCP data into 216-byte pieces. Downlink packets up to 1500 bytes. |
| Speed | A small packet takes 0.4 to 2 s to go up. |
| Link life | About 60 s, then a new sign-in (the address usually stays the same, don't rely on it). Uplink packets start at most every 0.5 s. |
| Reliability | Expect lost packets: retry UDP; TCP retries by itself while the link lasts. |
| IP | IPv4 only. |
| CPU | The radio task owns core 1 during a sign-in and a link; run your tasks on core 0. |
| Memory | Lowest free internal heap during the example app: about 37 KB. |
| Missing | Cell search, roaming, power saving, IPv6, SMS. Web pages and TLS are too slow to be practical. |
