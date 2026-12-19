# How it works

## The idea

An LTE phone has a modem chip. Here the ESP32-S3 does the modem's job itself:

- **Radio:** the S3's 2.4 GHz Wi-Fi radio is driven directly (registers, from the
  [esp-sdr](https://github.com/ESPARGOS/esp-sdr) project) and tuned to the LTE frequencies. It records raw
  samples of the cell's signal and plays back uplink samples the software has computed. `components/esp_sdr`.
- **Signal processing (PHY):** finding the cell, decoding the control and data channels, building the uplink
  signals. `components/lte_phy` (shared), `phy10` (10 MHz), `components/lte20` (20 MHz). Parts come from srsRAN.
- **Protocol stack:** MAC, RLC, PDCP, RRC, NAS and the SIM's authentication (Milenage), in
  `components/lte_ue`.
- **Network interface:** `components/lte_netif` hands IP packets between lwIP (the ESP-IDF TCP/IP stack) and
  the LTE link, so apps use ordinary sockets.

The radio work runs on CPU core 1 in one task ("lte"); a helper task on core 0 does part of the signal
processing. LTE timing is strict (1 ms subframes, uplink answers due 4 ms after the cell asks), so the hot code
is hand-tuned and placed in fast internal RAM.

## A sign-in, step by step

| Step | What happens |
|---|---|
| 1. Find the cell | Record a few ms of signal, find the cell's sync signals, measure timing and frequency error. |
| 2. Read the cell's settings | Decode its broadcast messages (MIB, SIB1, SIB2). |
| 3. Knock | Send a random-access preamble (made on the chip for the cell's settings, once, and kept in flash). |
| 4. First answer | The cell answers with a temporary ID, a timing correction and an uplink slot. |
| 5. Ask to connect | Send "RRC connection request" in that slot; the cell answers with the connection set-up. |
| 6. Attach | NAS attach: the network checks the SIM (authentication with K/OPc), turns on encryption and integrity, and gives an IP address and a DNS server. |
| 7. Link | Packets flow: every 1 ms the S3 checks whether the cell has data or an uplink slot for it, receives data, acknowledges it, and sends queued packets. |
| 8. End | After about 60 s, or silence, the link ends; `lte_netif` signs in again by itself. |

A failed step just ends that try; the next try starts at once (with a pause after 10 failures in a row).

## Why the limits

- **One cell only:** some tables are precomputed for one cell's settings, to save time and memory on the chip.
- **Slow uplink:** each packet usually needs a new request for an uplink slot.
- **Short links:** long links are not supported yet (keeping a link alive needs periodic duties this code
  does not do); the library ends each link after about a minute and signs in again.
- **Crystal correction:** the S3 has no precise clock; the error is corrected with a per-board value (measured and
  stored by the cell scanner, or a menuconfig setting), and the remaining error is measured on every sign-in.

## Where to look in the code

| You want to | Look at |
|---|---|
| Use LTE from your app | `components/lte_netif/include/lte_netif.h`, `apps/lte_sockets/main/main.c` |
| Follow a sign-in | `components/lte_netif/lte_netif.c` (`radio_task`: the retry loop), `components/lte_ue/lte_ue_api.c` (one sign-in), `lte_ue_access.c`, `lte_ue_setup.c`, `lte_ue_session.c` |
| See the 10 MHz PHY steps | `components/phy10/` |
| See the 20 MHz path | `apps/mhz20/main/attach20.c`, `components/lte20/` |
| See the radio driver | `components/esp_sdr/include/esp_sdr/` |
