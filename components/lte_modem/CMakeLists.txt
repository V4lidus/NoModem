# lte_modem: the board as a serial LTE modem (include/lte_modem.h, docs/modem.md). ppp_lite.c: the PPP end, pure
# logic (host test: test/test_ppp_lite.py). lte_modem.c: the UART, the downlink queue and the task between them.
idf_component_register(SRCS "lte_modem.c" "ppp_lite.c"
                       INCLUDE_DIRS "include"
                       PRIV_INCLUDE_DIRS "."
                       REQUIRES esp_netif
                       PRIV_REQUIRES lte_netif esp_driver_uart esp_ringbuf esp_event esp_timer)
