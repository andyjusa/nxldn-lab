# OpenWrt radio endpoint

`nxldn-router` prepares a user-owned OpenWrt/mac80211 router as a wired,
remote 802.11 capture endpoint. The tested target is the GL.iNet GL-AR300M
(QCA9533/ath9k), but the commands do not assume a particular board name.

This is experimental infrastructure, not proof that LDN association or frame
injection works. Start with the stock GL.iNet firmware. Do not flash a generic
OpenWrt image until the label and board reported by `doctor` both confirm the
exact model. GL-AR300M, GL-AR300M16, and GL-AR300M-Lite use different images.

## First connection

1. Connect the Mac to the router's LAN port with Ethernet. Do not use its Wi-Fi
   for administration during radio tests.
2. Complete the vendor's initial password setup. The stock GL.iNet address is
   normally `192.168.8.1`; vanilla OpenWrt normally uses `192.168.1.1`.
3. Enable SSH in the router UI if it is not already available.
4. Register a project-local SSH key at `private/router_id_ed25519`. The helper
   uses this ignored file by default and never stores the router password.
5. Run the read-only check first:

```sh
uv sync
uv run nxldn-router doctor
```

For a different address, put the global option before the command:

```sh
uv run nxldn-router --target root@192.168.1.1 doctor
```

Confirm that the output identifies the purchased board, lists `ath9k`, and
includes `monitor` under supported interface modes. Stop if any of those do not
match. The first SSH connection records the router host key on this Mac.

## Prepare and capture

`prepare` installs `iw-full` and/or `tcpdump` only when missing. On `opkg`
systems it prefers the smaller `tcpdump-mini`, which preserves flash space on
small routers. It supports both newer `apk`-based OpenWrt and older
`opkg`-based releases, so the router needs temporary Internet access for this
one step. Make sure the router clock is correct before HTTPS package downloads.

```sh
uv run nxldn-router prepare
uv run nxldn-router configure --channel 1
uv run nxldn-router capture private/sword-ldn.pcap --channel 1 --duration 90
uv run nxldn inspect private/sword-ldn.pcap
```

`configure` first saves `/etc/config/wireless` as
`/root/nxldn-wireless.backup`, backs up GL.iNet repeater state when present,
then stops station/repeater interfaces sharing the capture radio and pins
`radio0` to channel 1 and HT20. This disconnects the router from a wireless
uplink; administer it over Ethernet. `capture` creates a temporary `mon0`,
streams radiotap PCAP data directly to the Mac, and removes an interface that
it created. Existing output files are never overwritten.

For discovery when the game's channel is unknown, use `--hop`. It temporarily
stops the router AP, scans channels 1 through 13, and restores the AP afterward:

```sh
uv run nxldn-router capture private/discovery.pcap --hop --duration 60
```

Sword/Shield was observed on channel 1 in the current research captures, but
that is not a protocol guarantee. If no ActionFrames are found, inspect the
surrounding channels rather than assuming the hardware failed.

## Restore

Restore the exact wireless and GL.iNet repeater state saved by the first
`configure` run:

```sh
uv run nxldn-router restore
```

The backup is intentionally retained on the router. A factory reset remains
the vendor-supported recovery option if SSH or networking becomes unavailable.

## Public raw-LDN host notes

The tested raw host is the public `sbjessee/LDN-TL-LTD` revision
`06c92bdae510b995f8256049388c2109c9dfb5a8`, stored on USB at
`/mnt/sda1/nxldn/LDN-TL-LTD`. Apply the repository's four compatibility patches
to a clean upstream checkout; do not vendor or rewrite the upstream protocol.

The GL-AR300M has one ath9k PHY. Its normal `wlan0` AP and the LDN AP cannot be
up simultaneously with the same hardware address, so raw hosting requires
Ethernet administration and this lifecycle:

1. Put the user-supplied `prod.keys` in a mode-0600 directory under `/tmp`.
2. Register an exit trap that runs `wifi up` and removes the temporary key.
3. Run `wifi down` and wait until `wlan0` disappears.
4. Start upstream `examples/host.py` with `NXLDN_PHY=phy0`,
   `NXLDN_CHANNEL=6`, and `NXLDN_PROD_KEYS` pointing at the RAM copy.
5. Stop the host with Enter; confirm `ldn`, `ldn-mon`, and `ldn-tap` are gone
   and `wlan0` is back.

`tomodachi-link host --prod-keys /absolute/path/to/prod.keys` automates this
lifecycle. It uses legacy SCP mode because the tested Dropbear image has no
SFTP server, but the SSH target and remote destination are validated/fixed.
It also stops the GL.iNet repeater before `wifi down` and restarts it during
cleanup; leaving the repeater active was observed to reboot this firmware.
`--duration N` sends the stop input automatically for smoke testing.

The OpenWrt 22.03 test runtime uses Python 3.10, Trio 0.22,
`python-netlink` 0.0.15, PyCryptodome, and `kmod-tun`. Python packages installed
to the `ram` opkg destination disappear after reboot; the USB source tree does
not. Never place console keys on the FAT32 USB volume because it cannot enforce
Unix mode 0600.
