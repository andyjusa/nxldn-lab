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

## License

GPL-3.0-only. The PK8 cryptography implementation is adapted from GPL-licensed
PKHeX; attribution is recorded in [THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md).
