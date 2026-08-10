"""Pia 5.18 LAN discovery packets used by Pokemon Sword/Shield."""

from __future__ import annotations

from dataclasses import dataclass
import hashlib
import hmac
import ipaddress
import os

from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from .crypto import derive_pia_lan_session_key


GAME_KEY = b"p1frXqxmeCZWFv0X"
SEARCH_SIZE = 0x23A
SESSION_INFO_SIZE = 0x511


@dataclass(frozen=True)
class BrowseChallenge:
    plaintext: bytes
    challenge_key: bytes


@dataclass(frozen=True)
class LanSession:
    network_id: int
    host_ip: str
    host_port: int
    host_constant_id: int
    host_variable_id: int
    host_service_variable_id: int
    session_key_param: bytes
    session_key: bytes
    raw_session_info: bytes


def _aes_ecb_encrypt(key: bytes, data: bytes) -> bytes:
    encryptor = Cipher(algorithms.AES(key), modes.ECB()).encryptor()
    return encryptor.update(data) + encryptor.finalize()


def build_browse_request(
    broadcast_ip: str,
    *,
    game_mode: int = 0xEA61,
    counter: int = 1,
    game_key: bytes = GAME_KEY,
) -> tuple[bytes, BrowseChallenge]:
    """Build an authenticated Pia 5.18 browse request for Sword/Shield."""
    criteria = bytearray(SEARCH_SIZE)
    criteria[0:4] = b"\xff\xff\xff\xff"
    criteria[4:8] = b"\x00\x02\x00\x02"
    criteria[8] = 1  # opened only
    criteria[9] = 1  # vacant only
    criteria[0x0E:0x12] = (8).to_bytes(4, "big")
    criteria[0x12:0x16] = game_mode.to_bytes(4, "big")
    criteria[0x236:0x23A] = (0x12).to_bytes(4, "big")

    counter_bytes = counter.to_bytes(8, "big")
    challenge_key = os.urandom(16)
    plaintext = os.urandom(256)
    aes_key = _aes_ecb_encrypt(game_key, challenge_key)
    nonce = ipaddress.ip_address(broadcast_ip).packed + counter_bytes
    encrypted = AESGCM(aes_key).encrypt(nonce, plaintext, None)
    ciphertext, tag = encrypted[:-16], encrypted[-16:]
    challenge = b"\x02\x01" + counter_bytes + challenge_key + tag + ciphertext
    request = b"\x00" + len(criteria).to_bytes(4, "big") + criteria + challenge
    return request, BrowseChallenge(plaintext, challenge_key)


def parse_browse_reply(
    data: bytes,
    challenge: BrowseChallenge,
    broadcast_ip: str,
    *,
    game_key: bytes = GAME_KEY,
) -> LanSession:
    if len(data) < 5 or data[0] != 1:
        raise ValueError("not a Pia LAN browse reply")
    size = int.from_bytes(data[1:5], "big")
    if size < SESSION_INFO_SIZE or len(data) < 5 + size + 42 + 16:
        raise ValueError("truncated Pia LAN browse reply")
    info = data[5 : 5 + size]
    response = data[5 + size :]
    if response[0:2] != b"\x02\x01":
        raise ValueError("unsupported or disabled Pia browse crypto")

    param = info[0x4F1:0x511]
    counter = response[2:10]
    response_challenge_key = response[10:26]
    tag = response[26:42]
    ciphertext = response[42:58]
    response_key = hmac.new(game_key, param, hashlib.sha256).digest()[:16]
    nonce = ipaddress.ip_address(broadcast_ip).packed + counter
    try:
        plaintext = AESGCM(response_key).decrypt(nonce, ciphertext + tag, None)
    except Exception as exc:
        raise ValueError("browse reply challenge authentication failed") from exc
    expected = hmac.new(game_key, challenge.plaintext, hashlib.sha256).digest()[:16]
    if not hmac.compare_digest(plaintext, expected):
        raise ValueError("browse reply answered a different challenge")

    address = info[0x1AF:0x1C1]
    if address[4:16] != bytes(12):
        raise ValueError("only IPv4 Pia LAN hosts are supported")
    return LanSession(
        network_id=int.from_bytes(info[4:8], "big"),
        host_ip=str(ipaddress.ip_address(address[:4])),
        host_port=int.from_bytes(address[16:18], "big"),
        host_constant_id=int.from_bytes(info[0x1C1:0x1C9], "big"),
        host_variable_id=int.from_bytes(info[0x1C9:0x1CD], "big"),
        host_service_variable_id=int.from_bytes(info[0x1CD:0x1D1], "big"),
        session_key_param=param,
        session_key=derive_pia_lan_session_key(param, game_key),
        raw_session_info=info,
    )
