"""Pia 5.x reliable-message parsing and application payload reassembly."""

from __future__ import annotations

from dataclasses import dataclass
import zlib

from .pia import PiaMessage


@dataclass(frozen=True)
class ReliableFragment:
    flags: int
    stream_id: int
    sequence_id: int
    lowest_pending_ack: int
    multicast_constant_ids: tuple[int, ...]
    payload: bytes

    @property
    def starts_message(self) -> bool:
        return bool(self.flags & 0x02)

    @property
    def ends_message(self) -> bool:
        return bool(self.flags & 0x04)

    @property
    def compressed(self) -> bool:
        return bool(self.flags & 0x10)


@dataclass(frozen=True)
class ReliableApplication:
    source_ip: str
    protocol_port: int
    stream_id: int
    sequence_id: int
    payload: bytes


def parse_reliable_fragment(payload: bytes) -> ReliableFragment:
    """Parse the ReliableProtocol header used by Pia 5.17-5.19."""
    if len(payload) < 9:
        raise ValueError("truncated Pia reliable header")
    payload_size = int.from_bytes(payload[2:4], "big")
    constant_id_count = payload[8]
    data_offset = 9 + constant_id_count * 8
    data_end = data_offset + payload_size
    if data_end > len(payload):
        raise ValueError("truncated Pia reliable payload")
    constant_ids = tuple(
        int.from_bytes(payload[offset : offset + 8], "big")
        for offset in range(9, data_offset, 8)
    )
    return ReliableFragment(
        flags=payload[0],
        stream_id=payload[1],
        sequence_id=int.from_bytes(payload[4:6], "big"),
        lowest_pending_ack=int.from_bytes(payload[6:8], "big"),
        multicast_constant_ids=constant_ids,
        payload=payload[data_offset:data_end],
    )


class ReliableReassembler:
    """Reassemble application messages while ignoring retransmitted fragments."""

    def __init__(self) -> None:
        self._seen: dict[tuple[str, int, int], set[int]] = {}
        self._buffers: dict[tuple[str, int, int], bytearray] = {}
        self._compressed: dict[tuple[str, int, int], bool] = {}

    def feed(self, source_ip: str, message: PiaMessage) -> ReliableApplication | None:
        if message.protocol_type != 0x7C:
            return None
        payload = message.payload
        if message.message_flags & 0x10:
            try:
                payload = zlib.decompress(payload)
            except zlib.error as exc:
                raise ValueError("invalid zlib-compressed Pia message payload") from exc
        fragment = parse_reliable_fragment(payload)
        key = (source_ip, message.protocol_port, fragment.stream_id)
        seen = self._seen.setdefault(key, set())
        if fragment.sequence_id in seen:
            return None
        seen.add(fragment.sequence_id)

        if fragment.starts_message:
            self._buffers[key] = bytearray()
            self._compressed[key] = False
        elif key not in self._buffers:
            # A single-fragment message may omit the explicit start flag.
            self._buffers[key] = bytearray()
            self._compressed[key] = False
        self._buffers[key].extend(fragment.payload)
        self._compressed[key] = self._compressed[key] or fragment.compressed
        if not fragment.ends_message:
            return None

        payload = bytes(self._buffers.pop(key))
        compressed = self._compressed.pop(key)
        if compressed:
            try:
                payload = zlib.decompress(payload)
            except zlib.error as exc:
                raise ValueError("invalid zlib-compressed Pia reliable payload") from exc
        return ReliableApplication(
            source_ip=source_ip,
            protocol_port=message.protocol_port,
            stream_id=fragment.stream_id,
            sequence_id=fragment.sequence_id,
            payload=payload,
        )


class ReliableSender:
    """Encode Pia 5.18 reliable application and bulk-ack messages."""

    def __init__(self, stream_id: int = 0) -> None:
        self.stream_id = stream_id
        self._next_sequence = 1
        self._lowest_pending_ack = 1
        self._initialized = False

    def application(
        self,
        payload: bytes,
        multicast_constant_ids: tuple[int, ...] = (),
    ) -> bytes:
        if len(multicast_constant_ids) > 0xFF:
            raise ValueError("too many reliable multicast constant ids")
        flags = 0x07 | (0x08 if not self._initialized else 0)
        self._initialized = True
        sequence = self._next_sequence
        self._next_sequence = 1 if sequence == 0xFFFF else sequence + 1
        return (
            bytes([flags, self.stream_id])
            + len(payload).to_bytes(2, "big")
            + sequence.to_bytes(2, "big")
            + self._lowest_pending_ack.to_bytes(2, "big")
            + bytes([len(multicast_constant_ids)])
            + b"".join(item.to_bytes(8, "big") for item in multicast_constant_ids)
            + payload
        )

    def acknowledge(
        self,
        sequence_id: int,
        multicast_constant_ids: tuple[int, ...] = (),
    ) -> bytes:
        if not 0 <= sequence_id <= 0xFFFF:
            raise ValueError("reliable sequence id must fit in 16 bits")
        if len(multicast_constant_ids) > 0xFF:
            raise ValueError("too many reliable multicast constant ids")
        entry = bytes([self.stream_id]) + sequence_id.to_bytes(2, "big") + bytes(16)
        ack_data = entry + bytes(19 * 31)
        return (
            b"\x00"
            + bytes([self.stream_id])
            + len(ack_data).to_bytes(2, "big")
            + b"\xff\xff"
            + self._lowest_pending_ack.to_bytes(2, "big")
            + bytes([len(multicast_constant_ids)])
            + b"".join(item.to_bytes(8, "big") for item in multicast_constant_ids)
            + ack_data
        )

    def acknowledge_received(
        self,
        sequence_id: int,
        multicast_constant_ids: tuple[int, ...] = (),
    ) -> bytes:
        """Acknowledge a received fragment using Pia's next-expected ID."""
        if not 1 <= sequence_id <= 0xFFFF:
            raise ValueError("received reliable sequence id must be between 1 and 65535")
        next_expected = 1 if sequence_id == 0xFFFF else sequence_id + 1
        return self.acknowledge(next_expected, multicast_constant_ids)

    def mark_acknowledged(self, sequence_id: int) -> None:
        if sequence_id >= self._lowest_pending_ack:
            self._lowest_pending_ack = 1 if sequence_id == 0xFFFF else sequence_id + 1
