"""Datagram adapters and Pia 5.18 encrypted packet serialization."""

from __future__ import annotations

from dataclasses import dataclass
import ipaddress
import socket
from typing import Protocol

from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from .pia import PIA_MAGIC, PiaMessage, decrypt_pia_lan_packet


class DatagramAdapter(Protocol):
    def send(self, data: bytes, address: tuple[str, int]) -> None: ...
    def receive(self, timeout: float) -> tuple[bytes, tuple[str, int]]: ...
    def close(self) -> None: ...


class UdpDatagramAdapter:
    def __init__(self, bind_ip: str, port: int, *, broadcast: bool = False) -> None:
        self.socket = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        self.socket.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        if broadcast:
            self.socket.setsockopt(socket.SOL_SOCKET, socket.SO_BROADCAST, 1)
        self.socket.bind((bind_ip, port))

    def send(self, data: bytes, address: tuple[str, int]) -> None:
        self.socket.sendto(data, address)

    def receive(self, timeout: float) -> tuple[bytes, tuple[str, int]]:
        self.socket.settimeout(timeout)
        return self.socket.recvfrom(65535)

    def close(self) -> None:
        self.socket.close()


class MemoryDatagramAdapter:
    """Deterministic adapter for capture-replay and state-machine tests."""

    def __init__(self, incoming: list[tuple[bytes, tuple[str, int]]] | None = None) -> None:
        self.incoming = list(incoming or [])
        self.sent: list[tuple[bytes, tuple[str, int]]] = []

    def send(self, data: bytes, address: tuple[str, int]) -> None:
        self.sent.append((data, address))

    def receive(self, timeout: float) -> tuple[bytes, tuple[str, int]]:
        del timeout
        if not self.incoming:
            raise TimeoutError("no replay datagram available")
        return self.incoming.pop(0)

    def close(self) -> None:
        return None


def encode_compact_message(message: PiaMessage) -> bytes:
    body = (
        b"\x7f"
        + bytes([message.message_flags])
        + len(message.payload).to_bytes(2, "big")
        + bytes([message.protocol_type])
        + message.protocol_port.to_bytes(3, "big")
        + message.destination.to_bytes(8, "big")
        + message.source_constant_id.to_bytes(8, "big")
        + message.payload
    )
    return body + bytes((-len(body)) % 4)


@dataclass
class PiaPacketEncoder:
    source_ip: str
    session_key: bytes
    connection_id: int = 0
    packet_id: int = 0
    nonce_counter: int = 1

    def encode(self, messages: list[PiaMessage]) -> bytes:
        plaintext = b"".join(encode_compact_message(message) for message in messages)
        plaintext += b"\xff" * (-len(plaintext) % 16)
        nonce_header = b"\x00" + self.nonce_counter.to_bytes(7, "big")
        self.nonce_counter = (self.nonce_counter + 1) & ((1 << 56) - 1)
        if self.connection_id:
            self.packet_id = 1 if self.packet_id == 0xFFFF else self.packet_id + 1
        else:
            self.packet_id = 0
        nonce = (
            ipaddress.ip_address(self.source_ip).packed
            + bytes([self.connection_id])
            + nonce_header[-7:]
        )
        encrypted = AESGCM(self.session_key).encrypt(nonce, plaintext, None)
        ciphertext, tag = encrypted[:-16], encrypted[-16:]
        return (
            PIA_MAGIC
            + b"\x84"
            + bytes([self.connection_id])
            + self.packet_id.to_bytes(2, "big")
            + nonce_header
            + tag
            + ciphertext
        )


def decode_packet(data: bytes, source_ip: str, session_key: bytes) -> tuple[PiaMessage, ...]:
    return decrypt_pia_lan_packet(data, source_ip, session_key)
