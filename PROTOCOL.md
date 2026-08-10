# Pia inspection contract

`nxldn pia-inspect CAPTURE` reads UDP payloads from a PCAP/PCAPNG file and
emits one JSON document.

- A packet is a Pia packet only when it starts with `32 ab 98 64` and has a
  complete header for its header version.
- Sword/Shield packets with header version 4 use the 32-byte Pia 5.18-5.21
  header. The encryption bit is bit 7 of byte 4.
- Encrypted payloads are never guessed or decoded without a verified session
  key. Their header metadata and flow are still reported.
- Unencrypted version 3-5 payloads are decoded as compact Pia 5.18-5.26
  messages. A malformed message rejects only that message/packet, not the
  whole capture.
- `likely_sessions` contains bidirectional, non-broadcast Pia UDP flows. It is
  evidence of a direct Pia connection, not proof that a trade completed.

`nxldn pia-watch` is receive-only. It binds UDP ports 40000 and 49152-49155,
does not transmit packets, and prints one JSON line per newly observed peer.
It identifies a peer from a syntactically valid Pia packet only.

The first milestone intentionally does not join a mesh or send game data.
Those operations require session-key derivation, station handshake state, and
the Sword/Shield application protocol on top of Pia.
