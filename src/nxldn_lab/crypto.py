"""Cryptographic primitives used by legacy NX LDN.

The KEKs accepted here are the final AES KEKs. Obtaining them from a console
keyset is intentionally kept separate because that step depends on firmware
generation and platform key material.
"""

from __future__ import annotations

import hashlib
import hmac
from pathlib import Path

from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes


AES_BLOCK_SIZE = 16
LDN_ADVERTISE_KEY_SOURCE = bytes.fromhex("191884743e24c77d87c69e4207d0c438")


def sha256(data: bytes) -> bytes:
    return hashlib.sha256(data).digest()


def derive_aes_key(kek: bytes, material: bytes) -> bytes:
    """Mirror SPL GenerateAesKey with an already-unwrapped 128-bit KEK."""
    if len(kek) != AES_BLOCK_SIZE:
        raise ValueError("KEK must be exactly 16 bytes")
    key_source = sha256(material)[:AES_BLOCK_SIZE]
    decryptor = Cipher(algorithms.AES(kek), modes.ECB()).decryptor()
    return decryptor.update(key_source) + decryptor.finalize()


def load_prod_keys(path: Path) -> dict[str, bytes]:
    keys: dict[str, bytes] = {}
    for line_number, raw_line in enumerate(path.read_text().splitlines(), 1):
        line = raw_line.strip()
        if not line or line.startswith("#"):
            continue
        if "=" not in line:
            raise ValueError(f"invalid prod.keys line {line_number}")
        name, raw_value = (part.strip() for part in line.split("=", 1))
        try:
            keys[name] = bytes.fromhex(raw_value)
        except ValueError as exc:
            raise ValueError(f"invalid hexadecimal key on line {line_number}") from exc
    return keys


def derive_ldn_advertise_key(keys: dict[str, bytes], network_id: bytes, *, protocol: int = 1) -> bytes:
    master_name = {1: "master_key_00", 3: "master_key_12"}.get(protocol)
    if master_name is None:
        raise ValueError(f"unsupported LDN protocol version: {protocol}")
    required = [master_name, "aes_kek_generation_source", "aes_key_generation_source"]
    missing = [name for name in required if name not in keys]
    if missing:
        raise ValueError(f"prod.keys is missing: {', '.join(missing)}")

    def decrypt(key: bytes, data: bytes) -> bytes:
        decryptor = Cipher(algorithms.AES(key), modes.ECB()).decryptor()
        return decryptor.update(data) + decryptor.finalize()

    kek = decrypt(keys[master_name], keys["aes_kek_generation_source"])
    kek = decrypt(kek, LDN_ADVERTISE_KEY_SOURCE)
    kek = decrypt(kek, keys["aes_key_generation_source"])
    return decrypt(kek, sha256(network_id)[:AES_BLOCK_SIZE])


def aes_ctr_crypt(key: bytes, counter: bytes, data: bytes) -> bytes:
    if len(key) != AES_BLOCK_SIZE:
        raise ValueError("AES key must be exactly 16 bytes")
    if len(counter) != 4:
        raise ValueError("LDN counter must be exactly 4 bytes")
    cryptor = Cipher(algorithms.AES(key), modes.CTR(counter + bytes(12))).decryptor()
    return cryptor.update(data) + cryptor.finalize()


def derive_data_key(data_kek: bytes, server_random: bytes, passphrase: bytes) -> bytes:
    if len(server_random) != 16:
        raise ValueError("ServerRandom must be exactly 16 bytes")
    if not 16 <= len(passphrase) <= 64:
        raise ValueError("LDN passphrase must be between 16 and 64 bytes")
    return derive_aes_key(data_kek, server_random + passphrase)


def derive_pia_ldn_session_key(
    session_param: int, game_key: bytes = b"p1frXqxmeCZWFv0X"
) -> bytes:
    """Derive a Pia 5.9-5.45 LDN session key using SEAD's RNG."""
    if not 0 <= session_param <= 0xFFFFFFFF:
        raise ValueError("session param must fit in an unsigned 32-bit integer")
    if len(game_key) != AES_BLOCK_SIZE:
        raise ValueError("Pia game key must be exactly 16 bytes")

    multiplier = 0x6C078965
    temp = session_param
    state: list[int] = []
    for index in range(1, 5):
        temp ^= temp >> 30
        temp = (temp * multiplier + index) & 0xFFFFFFFF
        state.append(temp)

    random_words: list[int] = []
    for _ in range(4):
        temp = state[0]
        temp = (temp ^ (temp << 11)) & 0xFFFFFFFF
        temp ^= temp >> 8
        temp ^= state[3]
        temp ^= state[3] >> 19
        temp &= 0xFFFFFFFF
        state = [state[1], state[2], state[3], temp]
        random_words.append(temp)

    material = b"".join(word.to_bytes(4, "little") for word in random_words)
    encryptor = Cipher(algorithms.AES(game_key), modes.ECB()).encryptor()
    return encryptor.update(material) + encryptor.finalize()


def derive_pia_lan_session_key(
    session_key_param: bytes, game_key: bytes = b"p1frXqxmeCZWFv0X"
) -> bytes:
    """Derive the Pia 5.x LAN key stored in a LanSessionInfo reply."""
    if len(session_key_param) != 32:
        raise ValueError("LAN session key param must be exactly 32 bytes")
    if len(game_key) != AES_BLOCK_SIZE:
        raise ValueError("Pia game key must be exactly 16 bytes")
    incremented = bytearray(session_key_param)
    incremented[-1] = (incremented[-1] + 1) & 0xFF
    return hmac.new(game_key, incremented, hashlib.sha256).digest()[:AES_BLOCK_SIZE]
