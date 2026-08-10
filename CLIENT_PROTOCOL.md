# sword-link client contract

`sword-link` is a standalone Pia 5.18 LAN client for Pokemon Sword/Shield.
It does not launch, inject into, or depend on Ryujinx.

## Commands

```text
sword-link --bind-ip IPV4 --broadcast IPV4 discover
sword-link --bind-ip IPV4 --broadcast IPV4 join [--name NAME]
sword-link --config trade-config.json trade
sword-link --bind-ip IPV4 --broadcast IPV4 trade --pokemon FILE.pk8 \
  --receive-file RECEIVED.pk8 --name NAME
```

- `discover` sends a Sword/Shield browse request, verifies the host's AES-GCM
  challenge response, parses `LanSessionInfo`, and derives the session key.
- `join` performs discovery, StationProtocol v9 bidirectional connection, and
  MeshProtocol join. It exits after reporting the assigned station index.
- `trade` runs the complete Sword/Shield 1.3.2 local link-trade state machine.
  It accepts a 344-byte PK8 and completes selection, confirmation, and the
  terminal 4 -> 4 exchange with a physical Switch.
- `trace` uses the same state machine but retains the analysis-oriented name.
- All network operations have a deadline and reject unauthenticated packets.
- `MemoryDatagramAdapter` provides a no-network replay boundary for tests.

## Editable trade configuration

Every user identity, Pokemon payload, network value, and recovered timing value
is editable through `trade-config.example.json`. Relative `pokemon_file` and
`legacy_replay_file` paths are resolved relative to the JSON file. Command-line
options override JSON.
Set `receive_file` (or `--receive-file`) to preserve the PK8 offered by the
Switch. Existing files are protected unless `overwrite_receive` or
`--overwrite-receive` is explicitly enabled.

Set `echo` to `true` (or pass `--echo`) to offer the peer's latest 344-byte
PK8 back unchanged. Echo mode learns the value from the authenticated peer's
trade-profile and selection messages. It stops with an error instead of using
the configured fallback Pokemon if no peer PK8 has arrived before our offer.
`pokemon_file` and `pokemon_hex` are therefore ignored while echo mode is on.

The example identity and history values are inert placeholders. The client
requires user-supplied values from an authorized session, and an arbitrary
combination may be rejected by Sword if it does not describe a mutually
consistent player record. The legacy replay payload is likewise loaded from a
local ignored file and is not distributed with this project.
Raw PK8 bytes are transmitted to the selected local room and are not printed as
a separate log field.
