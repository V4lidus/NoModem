# Roadmap

What comes next, roughly in order. Items marked **good first issue** need no lab and no transmitting: a board, an
antenna and a PC are enough.

## Cell scanner (`apps/cell_scan`)

| Item | Notes | |
|---|---|---|
| SIB1 details for 20 MHz cells | The decoders exist (`components/lte20`); the scan needs a 100-PRB SIB1 path within its memory | good first issue |
| SIB1 details for 5 and 15 MHz cells (and 3 / 1.4 MHz) | Today `details: 10 MHz cells only for now`; the any-cell tables already cover 6-100 PRB | good first issue |
| SIB1 for 1-port and 4-port cells | Today 2-port only (`details: 2-port cells only for now`) | good first issue |
| Weak cells: MIB over several frames | One frame today: cells below about -4 dB SNR show `no MIB (weak?)` | |
| TDD cells | Found and named today (`TDD: not supported`); MIB/SIB1 need the TDD subframe layout | |
| Extended cyclic prefix | Rare; detection is weak today and there are no details | |
| More bands | Only what the S3 radio tunes to (1840-2690 MHz in parts); a board that reaches more, or a report of what yours reaches | good first issue (board report) |
| Faster full scan | About 3000 points; the search per point could skip quiet points earlier | |
| Re-measure the crystal while signed in | The connecting firmwares start from the stored value but do not store what they learn | |

## Connecting (lab only)

| Item | Status |
|---|---|
| 20 MHz: DNS answered every time | in progress |
| 20 MHz: sockets (needs a smaller memory footprint first) | |
| Longer links (no reconnect every minute): a held link's times are 16-bit ms after Msg4 (`lte_ue_priv.h`), so 60 s is near their limit; they need 32 bits, in the timing code throughout `lte_ue_session.c` | |
| Uplink MTU above 256: blocks over 128 bytes (a 15-bit MAC L field, a larger PUSCH buffer in `lte_ue_setup.c`), then a larger BSR cap (`S3_LTE_BSR_CAP_BYTES`) | |
| Faster uplink | |
| Signing in without per-cell tables (use the scanner's any-cell tables) | |
| IPv6 | |

Reports help too: a [scan report](../.github/ISSUE_TEMPLATE/scan-report.yml) or a
[board report](../.github/ISSUE_TEMPLATE/board-report.yml) tells which boards, antennas and bands work.
