"""Observed Pia 5.18 Reliable Broadcast compatibility state machine."""

from __future__ import annotations

import zlib

from .pia import PiaMessage


class LegacyReliableBroadcast:
    """Minimal 0x84 peer used by Sword's pre-trade synchronization.

    The replay payload is supplied by the user at runtime. Captured game or
    player data is intentionally not distributed with this project.
    """

    def __init__(self, source_constant_id: int, replay_blob: bytes) -> None:
        if len(replay_blob) < 2489:
            raise ValueError("legacy replay data must be at least 2489 bytes")
        self.source_constant_id = source_constant_id
        self._sequences = {0: 0, 1: 0}
        self._peer_sequences = {0: 0xFFFF, 1: 0xFFFF}
        self._next_chunk = 0
        self._sent_chunks = 0
        self._received_chunks: dict[int, set[int]] = {0: set(), 1: set()}
        self._sent_complete = False
        self._chunks = (
            replay_blob[:1244],
            replay_blob[1244:2488],
            replay_blob[2488:],
        )

    def _wrap(self, port: int, payload: bytes, *, compressed: bool = False) -> PiaMessage:
        flags = 0x11 if compressed else 0x01
        return PiaMessage(
            0x7F,
            flags,
            len(payload),
            0x84,
            port,
            0,
            self.source_constant_id,
            payload,
        )

    def _header(self, kind: int, port: int) -> bytes:
        sequence = self._sequences[port]
        self._sequences[port] = (sequence + 1) & 0xFFFF
        return (
            bytes([kind, 0, 0, 0])
            + sequence.to_bytes(2, "big")
            + self._peer_sequences[port].to_bytes(2, "big")
        )

    def _init(self, port: int) -> PiaMessage:
        payload = self._header(0x11, port) + bytes.fromhex(
            "00000d8004dc000500000000"
        )
        return self._wrap(port, payload)

    def _data(self, port: int, index: int) -> PiaMessage:
        body = self._chunks[index]
        compressor = zlib.compressobj(
            level=5,
            method=zlib.DEFLATED,
            wbits=12,
            memLevel=4,
            strategy=zlib.Z_DEFAULT_STRATEGY,
        )
        compressed = (
            compressor.compress(body)
            + compressor.flush(zlib.Z_SYNC_FLUSH)
            + compressor.flush(zlib.Z_FINISH)
        )
        use_compression = len(compressed) < len(body)
        encoded = compressed if use_compression else body
        payload = self._header(0x12, port) + index.to_bytes(4, "big") + encoded
        self._sent_chunks += 1
        return self._wrap(port, payload, compressed=use_compression)

    def start(self) -> list[PiaMessage]:
        messages: list[PiaMessage] = []
        for index in range(3):
            messages.extend((self._init(1), self._data(1, index)))
        return messages

    def next_data(self) -> PiaMessage | None:
        if self._sent_chunks >= 48:
            return None
        message = self._data(1, self._next_chunk)
        self._next_chunk = (self._next_chunk + 1) % 3
        return message

    def receive(self, port: int, payload: bytes) -> list[PiaMessage]:
        if len(payload) < 8:
            return []
        kind = payload[0]
        self._peer_sequences[port] = int.from_bytes(payload[4:6], "big")
        responses: list[PiaMessage] = []
        if kind == 0x21:
            acknowledged = (
                int.from_bytes(payload[8:12], "big") if len(payload) >= 12 else 0
            )
            if port == 1 and acknowledged >= 3 and not self._sent_complete:
                self._sent_complete = True
                responses.append(self._wrap(port, self._header(0x19, port)))
        elif kind == 0x12 and len(payload) >= 12:
            received = self._received_chunks[port]
            received.add(int.from_bytes(payload[8:12], "big"))
            base = 0
            while base in received:
                base += 1
            mask = 0
            for index in received:
                if index > base:
                    mask |= 1 << (index - base - 1)
            ack = (
                self._header(0x21, port)
                + base.to_bytes(4, "big")
                + mask.to_bytes(8, "big")
            )
            responses.append(self._wrap(port, ack))
        elif kind == 0x19:
            responses.append(self._wrap(port, self._header(0x28, port)))
        return responses
