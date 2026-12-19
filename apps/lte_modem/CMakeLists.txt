# lte_modem: the board as a serial LTE modem for another computer (PPP on a UART; docs/modem.md).
cmake_minimum_required(VERSION 3.22)

# Everything is vendored: no component manager, no network at configure time.
set(ENV{IDF_COMPONENT_MANAGER} 0)
set(EXTRA_COMPONENT_DIRS "${CMAKE_CURRENT_LIST_DIR}/../../components")

# The project settings the radio needs, then this app's own. LTE_MODEM_LAB=1 in the environment adds
# sdkconfig.lab (the radio may transmit: the cabled, shielded lab only) and the lab cell (private/lab_cell).
set(SDKCONFIG_DEFAULTS "${CMAKE_CURRENT_LIST_DIR}/../../components/lte_netif/sdkconfig.lte"
                       "${CMAKE_CURRENT_LIST_DIR}/sdkconfig.defaults")
if(DEFINED ENV{LTE_MODEM_LAB})
  set(lab_cell "${CMAKE_CURRENT_LIST_DIR}/../../private/lab_cell/sdkconfig.cell")
  if(NOT EXISTS "${lab_cell}")
    message(FATAL_ERROR "LTE_MODEM_LAB: no lab cell ${lab_cell} (docs/getting-started.md, \"Your cell\")")
  endif()
  list(APPEND SDKCONFIG_DEFAULTS "${CMAKE_CURRENT_LIST_DIR}/sdkconfig.lab" "${lab_cell}")
endif()

include($ENV{IDF_PATH}/tools/cmake/project.cmake)
# Only main and what it REQUIRES (plus IDF's common components).
idf_build_set_property(MINIMAL_BUILD ON)
project(lte_modem)
