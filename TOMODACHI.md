# Tomodachi Life: Living the Dream LDN test

The first hardware milestone is deliberately small and observable: prove that
the GL-AR300M16 sees the retail game's LDN advertisement from an unmodified
Switch. `tomodachi-link` recognizes the researched local communication ID
`010051f0207b2000`, scene 1, and preserves the original PCAP for later work.

## Arrival-day test

First complete the read-only and package checks in [OPENWRT.md](OPENWRT.md).
Connect the Mac over Ethernet, leave the Switch near the router, and run:

```sh
uv run nxldn-router doctor
uv run nxldn-router prepare
uv run nxldn-router configure --channel 6
uv run tomodachi-link capture private/tomodachi-first.pcap --duration 120
```

While capture is running, open local sharing in Tomodachi Life: Living the
Dream and create the sending side. A successful first milestone prints
`"detected": true` and at least one entry under `tomodachi_networks`.
Exit status 2 means the capture succeeded but the expected game advertisement
was not found; the PCAP is retained. Existing captures can be checked again:

```sh
uv run tomodachi-link inspect private/tomodachi-first.pcap
```

Restore the router after testing:

```sh
uv run nxldn-router restore
```

## CLTP fixtures

The game transfer uses a small null-terminated `CLTP SUPPLY` envelope above
the LDN IPv4/TCP transport. These commands prepare and validate local fixtures
without transmitting them:

```sh
uv run tomodachi-link cltp-pack private/my-transfer.bin private/my-transfer.cltp
uv run tomodachi-link cltp-inspect private/my-transfer.cltp
```

Payload bytes are not printed. Files under `private/` and captures are ignored
by Git. Only use data from saves and consoles you own or are authorized to
test.

## Public host status

Hosting is provided by public GPL-3.0 code from `sbjessee/LDN-TL-LTD`, tested
at revision `06c92bdae510b995f8256049388c2109c9dfb5a8`. Apply the five patches
under `patches/` before copying the upstream `ldn`, `netlink`, and
`examples/host.py` files to the router USB storage. These patches do not
replace the protocol implementation: they adapt Python syntax, Trio typing,
the MIPS `TUNSETIFF` value, ath9k AP startup behavior, retransmitted
authentication requests, and router configuration.

On the tested GL-AR300M, the public host completed AP/TAP creation and clean
shutdown. A separate monitor capture observed 43 valid ActionFrames with local
communication ID `010051f0207b2000`; `tomodachi-link inspect` reports all 43
as Tomodachi frames. A retail Switch then associated and authenticated, but
retransmitted authentication requests exposed an upstream duplicate-participant
bug before the CLTP handshake. The compatibility patch keeps registration
idempotent for an already-connected MAC. CLTP transfer remains an end-to-end
acceptance gate.

The host must own the only ath9k PHY, so the normal `wlan0` AP is stopped while
it runs. Administer the router over Ethernet and always restore Wi-Fi in an
exit trap. Keep `prod.keys` in `/tmp` only, with mode 0600, and remove it when
the host exits. The tested runtime tree is `/mnt/sda1/nxldn/LDN-TL-LTD`; Python
packages installed with `opkg --dest ram` must be reinstalled after a reboot.

Run the staged public host with:

```sh
uv run tomodachi-link prepare-runtime
uv run tomodachi-link host --prod-keys /absolute/path/to/prod.keys
```

`prepare-runtime` is idempotent and is required again after each reboot because
the OpenWrt Python, Trio, and PyCryptodome packages intentionally live in RAM.

Keep the Switch on the local-sharing search screen while
`Network running. Press Enter to stop.` is visible. Press Enter after the
association/transfer test. For a startup-only check, add `--duration 60`.
The wrapper validates the local key file, uploads it to a mode-0600 RAM path,
runs the public host, removes both partial and committed key copies on every
handled exit, and restores the router AP. On GL.iNet firmware it stops the
repeater service before `wifi down` and restarts it afterward; calling
`wifi down` while that service is active was observed to reboot the router.

No custom Rust port is used. A future Rust binary must come from a separately
identified public implementation and pass the same RF, association, transfer,
cleanup, and MIPS/OpenWrt checks.
