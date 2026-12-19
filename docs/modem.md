# The board as a serial LTE modem

`apps/lte_modem` turns the board into a modem for another computer, for example an ARM single-board computer.
The board signs in to the LTE cell as in [Sockets over LTE](sockets.md) and passes IPv4 packets between the
LTE link and a UART. The host runs the standard `pppd` and gets a normal `ppp0` network interface: the network's
address, its DNS server, a default route and an MTU of 256 bytes. The board runs no IP stack in between.

Lab use only, like every firmware that transmits (see the [README](../README.md#connect-to-a-real-network-lab)).

## What to expect

| | |
|---|---|
| Uplink | packets up to 256 bytes; one starts at most every 0.5 s, and takes 0.4 to 2 s to go up |
| Downlink | packets up to 1500 bytes, much faster than the uplink |
| Link | ends after about 60 s; the board signs in again by itself (about 6 to 8 s with no data). `ppp0` stays up meanwhile; the address usually stays the same, and if it changes the board renegotiates it |
| IP | IPv4 only |

Interactive work is usable with [mosh](#interactive-shells-mosh) (it echoes your typing at once and rides out
the reconnects), file copies and port forwards with [SSH in WireGuard](#ssh-and-file-copies-wireguard).
Plain SSH straight over `ppp0` also works, but drops whenever the address changes.

## Wiring

Three wires, both sides 3.3 V. Never connect a 5 V or RS-232 port directly.

| Board (ESP32-S3) | Host |
|---|---|
| GPIO 17 (TX) | RX (Raspberry Pi: GPIO 15, pin 10) |
| GPIO 18 (RX) | TX (Raspberry Pi: GPIO 14, pin 8) |
| GND | GND |
| RTS (optional, a GPIO set in menuconfig) | CTS |
| CTS (optional, a GPIO set in menuconfig) | RTS |

Pins, UART and baud rate are in `menuconfig` → "LTE modem (PPP on a UART)". 921600 baud is the default; with
flow control wired, set both pins there and add `crtscts` on the host. The board's console stays on its USB
port (SIM loading and logs as before).

## Build, flash, load the SIM

As for `apps/lte_sockets` ([README](../README.md#connect-to-a-real-network-lab)):

```sh
cd apps/lte_modem
export LTE_MODEM_LAB=1     # your cell, transmit allowed: lab only
idf.py set-target esp32s3
idf.py build flash
python3 ../../scripts/load_sim.py --port /dev/ttyACM0 ../../private/sim/profile.txt
```

Type `modem` on the board's console for counters (PPP state, packets each way, drops); it also prints them every
minute.

## The host: pppd

Install `ppp` (Debian, Ubuntu, Raspberry Pi OS: `sudo apt install ppp`). On a Raspberry Pi, free the UART
first: `sudo raspi-config` → Interface options → Serial port → login shell **no**, hardware **yes**, then reboot;
the port is `/dev/serial0`.

`/etc/ppp/peers/nomodem`:

```
/dev/serial0          # your UART: /dev/ttyS1, /dev/ttyAMA0, /dev/ttyUSB0 ...
921600                # the board's baud rate
local                 # no modem control lines
# crtscts             # only with RTS/CTS wired (and set in menuconfig)
noauth
noipdefault           # the board gives the address ...
ipcp-accept-local     # ... and a new one after a reconnect
ipcp-accept-remote
ipcp-max-configure 1000   # the board answers IPCP only once LTE has an address (first sign-in: up to minutes)
defaultroute
replacedefaultroute   # Debian's pppd; drop the line if yours refuses it
usepeerdns            # the network's DNS server into /etc/ppp/resolv.conf
noipv6
novj
noccp
lcp-echo-interval 30  # local only: costs nothing on LTE
lcp-echo-failure 4
persist               # bring ppp0 back if the board resets
maxfail 0
holdoff 5
nodetach
```

Run it with `sudo pppd call nomodem`. You should see `local IP address 192.0.2.17`, `remote IP address
10.64.64.64` (the board's end) and `ip a show ppp0` with `mtu 256`. To start it at boot:

```ini
# /etc/systemd/system/nomodem.service
[Unit]
Description=NoModem LTE link
After=dev-serial0.device

[Service]
ExecStart=/usr/sbin/pppd call nomodem
Restart=always

[Install]
WantedBy=multi-user.target
```

`sudo systemctl enable --now nomodem`. If `ModemManager` runs on the host, stop it from probing the port
(`sudo systemctl disable --now ModemManager`): its AT probes are not PPP and only delay the link.

## Interactive shells: mosh

[mosh](https://mosh.org) runs over UDP, shows your typing at once, and keeps the session through reconnects and
address changes. Install `mosh` on the host and on the server, open UDP 60000-61000 on the server, then:

```sh
mosh --ssh="ssh -o ObscureKeystrokeTiming=no" user@server -- tmux new -A -s main
```

mosh sends a small heartbeat every few seconds while idle; with `tmux` on the server the session also survives
the host itself rebooting.

## SSH and file copies: WireGuard

A WireGuard tunnel to a server you control gives the host a fixed inner address, so TCP connections (SSH, `scp`,
`rsync`, port forwards) survive the LTE link's reconnects and address changes. WireGuard adds 60 bytes to every
packet, so the tunnel's MTU on the host is 256 - 60 = **196**.

Host `/etc/wireguard/wg0.conf`:

```ini
[Interface]
PrivateKey = <host private key>
Address = 10.99.0.2/32           # IPv4 only: IPv6 needs an MTU of 1280
MTU = 196
# Ask peers for large segments: the 196-byte MTU limits only our sends (the downlink takes 1500).
PostUp = iptables -t mangle -A OUTPUT -o wg0 -p tcp --tcp-flags SYN,RST SYN -j TCPMSS --set-mss 1360
PreDown = iptables -t mangle -D OUTPUT -o wg0 -p tcp --tcp-flags SYN,RST SYN -j TCPMSS --set-mss 1360

[Peer]
PublicKey = <server public key>
Endpoint = server.example.org:51820
AllowedIPs = 10.99.0.1/32
PersistentKeepalive = 25
```

The server's `wg0` keeps its usual MTU (1420). Then SSH to `10.99.0.1`, or to the host at `10.99.0.2` from the
server. `PersistentKeepalive` keeps the board's link from looking silent (it is given up after 15 s without
downlink, `menuconfig` → "LTE network interface"); each keepalive costs one uplink packet.

## SSH settings for this link

In `~/.ssh/config` on the side that types:

```
Host server 10.99.0.1
    ObscureKeystrokeTiming no   # OpenSSH 9.5+: else a fake packet every 20 ms while typing fills the uplink
    ServerAliveInterval 30
    ServerAliveCountMax 6       # ride out a reconnect or two
    IPQoS none
    Compression yes
```

## How it works

- `components/lte_modem/ppp_lite.c`: the board's end of PPP (LCP, IPCP with the DNS option, HDLC-like framing).
  It waits for the host to speak first, asks for MRU = the uplink MTU (that is how `ppp0` gets 256), rejects
  authentication, compression and IPv6, and answers IPCP only once LTE has an address. Tested on a PC against a
  scripted pppd-like peer: `python3 -I components/lte_modem/test/test_ppp_lite.py` (needs gcc and
  `pip install crc`).
- `components/lte_modem/lte_modem.c`: the UART, and one task on core 0 between PPP and the LTE link.
- `lte_netif_set_tap` / `lte_netif_tap_send` (components/lte_netif): the LTE interface's pass-through. Packets keep
  the interface's other behaviour: a copy of a packet still on its way is dropped, a TCP SYN's MSS is raised to
  1400 (the downlink takes large segments), and a link that brings nothing down is given up.

## Troubleshooting

| Symptom | Check |
|---|---|
| pppd: `LCP: timeout sending Config-Requests` | wiring (TX to RX), baud rate on both sides, the UART pins in menuconfig, nothing else (a login shell) on the host's port |
| LCP up, IPCP waits | normal until the board's first sign-in; watch the board's console |
| `modem` shows bad frames | baud too high for the wires: lower it on both sides, or wire RTS/CTS |
| Big uploads stall | expected: the uplink carries a few hundred bytes a second |
