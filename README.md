# nxldn-lab

Experimental Nintendo Switch LDN capture inspection and Pokémon Sword/Shield
Pia LAN interoperability tools.

The project can inspect LDN ActionFrames, derive supplied session keys, decode
Pia traffic, reassemble ReliableProtocol messages, discover local Sword/Shield
sessions, join a Pia mesh, and run the researched local trade flow.

## Safety and repository scope

This repository does **not** contain Nintendo firmware, console or title keys,
game dumps, save files, packet captures, serialized player profiles, replay
payloads, or PK8 files. Local secrets and captured data are excluded by
`.gitignore` and must be supplied by the user.

See [LEGAL.md](LEGAL.md) and [THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md).

## Requirements

- Python 3.13+
- [uv](https://docs.astral.sh/uv/)
- Wireshark's `tshark` on `PATH` for capture-oriented commands
- A local network and devices you own or are authorized to test

## Setup

```sh
uv sync
uv run pytest
uv run nxldn --help
uv run sword-link --help
```

## Capture inspection

```sh
uv run nxldn inspect ./capture.pcapng
uv run nxldn pia-inspect ./capture.pcapng
uv run nxldn pia-watch --duration 60
```

Key derivation commands accept user-supplied material only. Run
`uv run nxldn --help` for the complete command list.

## Standalone LAN client

Discovery does not need private replay or Pokémon data:

```sh
uv run sword-link \
  --bind-ip 192.168.1.100 \
  --broadcast 192.168.1.255 discover
```

For join or trade, copy the example and replace every placeholder with values
from your own authorized session:

```sh
cp trade-config.example.json trade-config.json
uv run sword-link --config trade-config.json trade --echo
```

`legacy_replay_file`, `history_key`, and the two identity fields are deliberately
not shipped with working captured values. `pokemon_file` is required for a fixed
offer; `--echo` instead mirrors the peer's most recent offer. Never commit the
local config or referenced data.

The standalone flow is experimental and version-specific. It was researched
against Pokémon Sword 1.3.2 and may fail with other versions or room state.

See [CLIENT_PROTOCOL.md](CLIENT_PROTOCOL.md) for runtime behavior and
[PROTOCOL.md](PROTOCOL.md) for protocol notes.

## OpenWrt radio endpoint

An OpenWrt/mac80211 router can be prepared as a wired remote capture endpoint:

```sh
uv run nxldn-router doctor
uv run nxldn-router capture private/sword-ldn.pcap --duration 90
```

See [OPENWRT.md](OPENWRT.md) before connecting or changing a router. The helper
backs up wireless settings before configuration and does not flash firmware.

The first raw-LDN hardware target is Tomodachi Life: Living the Dream:

```sh
uv run tomodachi-link capture private/tomodachi-first.pcap --duration 120
```

See [TOMODACHI.md](TOMODACHI.md) for the exact Switch and router test flow.

## Public LDN host

Raw LDN hosting uses the public GPL-3.0 implementation
[sbjessee/LDN-TL-LTD](https://github.com/sbjessee/LDN-TL-LTD) rather than a
locally rewritten protocol stack. Revision
`06c92bdae510b995f8256049388c2109c9dfb5a8` was exercised on the GL-AR300M.
The small patches under `patches/` only provide Python 3.10, OpenWrt/MIPS,
ath9k, retransmitted-authentication, and Tomodachi configuration compatibility.

The router successfully created the AP/TAP pair and transmitted 43 Tomodachi
LDN ActionFrames over the air. A retail Switch join and CLTP transfer remain
separate end-to-end acceptance gates. No custom Rust LDN implementation is
part of this repository; a Rust deliverable must integrate a verified public
implementation instead. See [RUST_PORT.md](RUST_PORT.md) for that integration
boundary and the public candidates already ruled out for raw-radio hosting.

After the patched upstream tree and RAM runtime are prepared on the router,
start it through the cleanup-safe wrapper:

```sh
uv run tomodachi-link prepare-runtime
uv run tomodachi-link host --prod-keys /absolute/path/to/prod.keys
```

Run `prepare-runtime` again after every router reboot; it installs OpenWrt
packages to `/tmp` and does not consume persistent overlay space for Python.

Press Enter to stop. `--duration 60` provides an unattended smoke test. The
wrapper keeps the key in router RAM only, stops the conflicting normal AP,
runs upstream `examples/host.py`, then removes the key and restores Wi-Fi.

## License

GPL-3.0-only. The PK8 cryptography implementation is adapted from GPL-licensed
PKHeX; attribution is recorded in [THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md).
