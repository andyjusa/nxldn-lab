"""Minimal, strict parser for Nintendo Pia UDP packet headers and plaintext messages."""

from __future__ import annotations

from dataclasses import asdict, dataclass
import ipaddress

from cryptography.hazmat.primitives.ciphers.aead import AESGCM


PIA_MAGIC = bytes.fromhex("32ab9864")


@dataclass(frozen=True)
class PiaMessage:
    flags: int
    message_flags: int
    payload_size: int
    protocol_type: int
    protocol_port: int
    destination: int
    source_constant_id: int
    payload: bytes

    @property
    def lan_packet_type(self) -> int | None:
        if self.protocol_type == 0x44 and self.payload:
            return self.payload[0]
        return None


@dataclass(frozen=True)
class PiaPacket:
    header_version: int
    encrypted: bool
    header_size: int
    connection_id: int | None
    destination_variable_id: int | None
    source_variable_id: int | None
    packet_id: int
    footer_size: int
    nonce: str
    authentication_tag: str
    payload_size: int
    messages: tuple[PiaMessage, ...]


@dataclass
class _MessageState:
    message_flags: int = 0
    payload_size: int | None = None
    protocol_type: int | None = None
    protocol_port: int = 0
    destination: int = 0
    source_constant_id: int = 0


def _read_int(data: bytes, offset: int, size: int) -> tuple[int, int]:
    end = offset + size
    if end > len(data):
        raise ValueError("truncated Pia field")
    return int.from_bytes(data[offset:end], "big"), end


def _parse_compact_messages(data: bytes) -> tuple[PiaMessage, ...]:
    messages: list[PiaMessage] = []
    state = _MessageState()
    offset = 0
    while offset < len(data):
        if all(value == 0xFF for value in data[offset:]):
            break
        start = offset
        field_flags, offset = _read_int(data, offset, 1)
        if field_flags & 0x01:
            state.message_flags, offset = _read_int(data, offset, 1)
        if field_flags & 0x02:
            state.payload_size, offset = _read_int(data, offset, 2)
        if field_flags & 0x04:
            state.protocol_type, offset = _read_int(data, offset, 1)
            state.protocol_port, offset = _read_int(data, offset, 3)
        if field_flags & 0x08:
            state.destination, offset = _read_int(data, offset, 8)
        if field_flags & 0x10:
            state.source_constant_id, offset = _read_int(data, offset, 8)
        if state.payload_size is None or state.protocol_type is None:
            raise ValueError("compact Pia message omits fields without previous state")
        end = offset + state.payload_size
        if end > len(data):
            raise ValueError("truncated Pia message payload")
        payload = data[offset:end]
        offset = end
        padded_size = (offset - start + 3) & ~3
        offset = start + padded_size
        if offset > len(data):
            raise ValueError("truncated Pia message padding")
        messages.append(
            PiaMessage(
                flags=field_flags,
                message_flags=state.message_flags,
                payload_size=state.payload_size,
                protocol_type=state.protocol_type,
                protocol_port=state.protocol_port,
                destination=state.destination,
                source_constant_id=state.source_constant_id,
                payload=payload,
            )
        )
    return tuple(messages)


def parse_pia_packet(data: bytes) -> PiaPacket:
    if len(data) < 5 or data[:4] != PIA_MAGIC:
        raise ValueError("invalid Pia magic")
    encrypted = bool(data[4] & 0x80)
    version = data[4] & 0x7F

    connection_id: int | None = None
    destination_variable_id: int | None = None
    source_variable_id: int | None = None
    footer_size = 0

    if version in (3, 4):
        header_size = 0x20
        if len(data) < header_size:
            raise ValueError("truncated Pia v3/v4 header")
        connection_id = data[5]
        packet_id = int.from_bytes(data[6:8], "big")
        nonce = data[8:16]
        tag = data[16:32]
    elif version == 5:
        header_size = 0x18
        if len(data) < header_size:
            raise ValueError("truncated Pia v5 header")
        connection_id = data[5]
        packet_id = int.from_bytes(data[6:8], "big")
        nonce = data[8:16]
        tag = data[16:24]
    elif version == 9:
        header_size = 0x20
        if len(data) < header_size:
            raise ValueError("truncated Pia v9 header")
        destination_variable_id = int.from_bytes(data[5:9], "big")
        source_variable_id = int.from_bytes(data[9:13], "big")
        packet_id = int.from_bytes(data[13:15], "big")
        footer_size = data[15]
        nonce = data[16:24]
        tag = data[24:32]
    elif version in (11, 12, 13):
        header_size = 0x1C
        if len(data) < header_size:
            raise ValueError("truncated Pia v11-v13 header")
        destination_variable_id = int.from_bytes(data[5:7], "big")
        source_variable_id = int.from_bytes(data[7:9], "big")
        packet_id = int.from_bytes(data[9:11], "big")
        footer_size = data[11]
        nonce = data[12:20]
        tag = data[20:28]
    elif version in (15, 16):
        header_size = 0x1D
        if len(data) < header_size:
            raise ValueError("truncated Pia v15/v16 header")
        destination_variable_id = int.from_bytes(data[6:8], "big")
        source_variable_id = int.from_bytes(data[8:10], "big")
        packet_id = int.from_bytes(data[10:12], "big")
        footer_size = data[12]
        nonce = data[13:21]
        tag = data[21:29]
    else:
        raise ValueError(f"unsupported Pia header version: {version}")

    if footer_size > len(data) - header_size:
        raise ValueError("Pia footer is larger than packet payload")
    payload_end = len(data) - footer_size if footer_size else len(data)
    payload = data[header_size:payload_end]
    messages: tuple[PiaMessage, ...] = ()
    if not encrypted and payload:
        if version not in (3, 4, 5):
            raise ValueError("plaintext message decoding is only implemented for Pia v3-v5")
        messages = _parse_compact_messages(payload)

    return PiaPacket(
        header_version=version,
        encrypted=encrypted,
        header_size=header_size,
        connection_id=connection_id,
        destination_variable_id=destination_variable_id,
        source_variable_id=source_variable_id,
        packet_id=packet_id,
        footer_size=footer_size,
        nonce=nonce.hex(),
        authentication_tag=tag.hex(),
        payload_size=len(payload),
        messages=messages,
    )


def decrypt_pia_lan_packet(data: bytes, source_ip: str, session_key: bytes) -> tuple[PiaMessage, ...]:
    """Authenticate and decrypt a Pia 5.x LAN packet."""
    packet = parse_pia_packet(data)
    if not packet.encrypted:
        return packet.messages
    if packet.header_version not in (3, 4, 5) or packet.connection_id is None:
        raise ValueError("LAN decryption is only implemented for Pia v3-v5")
    if len(session_key) != 16:
        raise ValueError("Pia session key must be exactly 16 bytes")
    source = ipaddress.ip_address(source_ip)
    if source.version != 4:
        raise ValueError("Pia 5.x LAN nonce requires an IPv4 source address")
    header_nonce = bytes.fromhex(packet.nonce)
    nonce = source.packed + bytes([packet.connection_id]) + header_nonce[-7:]
    payload_end = len(data) - packet.footer_size if packet.footer_size else len(data)
    ciphertext = data[packet.header_size:payload_end]
    tag = bytes.fromhex(packet.authentication_tag)
    try:
        plaintext = AESGCM(session_key).decrypt(nonce, ciphertext + tag, None)
    except Exception as exc:
        raise ValueError("Pia AES-GCM authentication failed") from exc
    return _parse_compact_messages(plaintext)


def serialise_pia(packet: PiaPacket) -> dict[str, object]:
    result = asdict(packet)
    for message in result["messages"]:
        message["payload"] = message["payload"].hex()
        protocol_type = message["protocol_type"]
        payload = bytes.fromhex(message["payload"])
        message["lan_packet_type"] = payload[0] if protocol_type == 0x44 and payload else None
    return result
