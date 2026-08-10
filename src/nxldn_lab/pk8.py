"""Minimal PK8 crypto needed for byte-preserving species clones."""

from __future__ import annotations


_STORED_SIZE = 0x148
_PARTY_SIZE = 0x158
_BLOCK_SIZE = 0x50
_BLOCK_POSITION = (
    0, 1, 2, 3, 0, 1, 3, 2, 0, 2, 1, 3, 0, 3, 1, 2,
    0, 2, 3, 1, 0, 3, 2, 1, 1, 0, 2, 3, 1, 0, 3, 2,
    2, 0, 1, 3, 3, 0, 1, 2, 2, 0, 3, 1, 3, 0, 2, 1,
    1, 2, 0, 3, 1, 3, 0, 2, 2, 1, 0, 3, 3, 1, 0, 2,
    2, 3, 0, 1, 3, 2, 0, 1, 1, 2, 3, 0, 1, 3, 2, 0,
    2, 1, 3, 0, 3, 1, 2, 0, 2, 3, 1, 0, 3, 2, 1, 0,
    0, 1, 2, 3, 0, 1, 3, 2, 0, 2, 1, 3, 0, 3, 1, 2,
    0, 2, 3, 1, 0, 3, 2, 1, 1, 0, 2, 3, 1, 0, 3, 2,
)
_BLOCK_POSITION_INVERT = (
    0, 1, 2, 4, 3, 5, 6, 7, 12, 18, 13, 19,
    8, 10, 14, 20, 16, 22, 9, 11, 15, 21, 17, 23,
    0, 1, 2, 4, 3, 5, 6, 7,
)


def _crypt(data: bytearray, start: int, end: int, seed: int) -> None:
    for offset in range(start, end, 2):
        seed = (0x41C64E6D * seed + 0x6073) & 0xFFFFFFFF
        value = int.from_bytes(data[offset : offset + 2], "little")
        data[offset : offset + 2] = (value ^ (seed >> 16)).to_bytes(2, "little")


def _shuffle(data: bytearray, shuffle_value: int) -> None:
    if shuffle_value == 0:
        return
    permutation = [0, 1, 2, 3]
    slot_of = [0, 1, 2, 3]
    desired_order = _BLOCK_POSITION[shuffle_value * 4 : shuffle_value * 4 + 4]
    for index in range(3):
        desired = desired_order[index]
        other = slot_of[desired]
        if other == index:
            continue
        left = 8 + index * _BLOCK_SIZE
        right = 8 + other * _BLOCK_SIZE
        left_block = data[left : left + _BLOCK_SIZE]
        data[left : left + _BLOCK_SIZE] = data[right : right + _BLOCK_SIZE]
        data[right : right + _BLOCK_SIZE] = left_block
        block_at_index = permutation[index]
        permutation[other] = block_at_index
        slot_of[block_at_index] = other


def _checksum(data: bytes | bytearray) -> int:
    return sum(
        int.from_bytes(data[offset : offset + 2], "little")
        for offset in range(8, _STORED_SIZE, 2)
    ) & 0xFFFF


def decrypt_pk8(data: bytes) -> bytearray:
    """Return validated, canonical-block-order PK8 party data."""
    if len(data) != _PARTY_SIZE:
        raise ValueError("Pokemon data must be exactly 344 bytes (PK8)")
    result = bytearray(data)
    expected = int.from_bytes(result[6:8], "little")
    if result[4:6] == bytes(2) and _checksum(result) == expected:
        return result
    seed = int.from_bytes(result[:4], "little")
    shuffle_value = (seed >> 13) & 31
    _crypt(result, 8, _STORED_SIZE, seed)
    _crypt(result, _STORED_SIZE, _PARTY_SIZE, seed)
    _shuffle(result, shuffle_value)
    if result[4:6] != bytes(2) or _checksum(result) != expected:
        raise ValueError("received PK8 has invalid sanity or checksum")
    return result


def encrypt_pk8(decrypted: bytes | bytearray) -> bytes:
    """Serialize canonical-block-order PK8 party data in encrypted form."""
    if len(decrypted) != _PARTY_SIZE:
        raise ValueError("Pokemon data must be exactly 344 bytes (PK8)")
    result = bytearray(decrypted)
    result[6:8] = _checksum(result).to_bytes(2, "little")
    seed = int.from_bytes(result[:4], "little")
    shuffle_value = _BLOCK_POSITION_INVERT[(seed >> 13) & 31]
    _shuffle(result, shuffle_value)
    _crypt(result, 8, _STORED_SIZE, seed)
    _crypt(result, _STORED_SIZE, _PARTY_SIZE, seed)
    return bytes(result)


def clone_species(data: bytes, species: int, *, expected_species: int | None = None) -> bytes:
    """Preserve every PK8 field except species, then checksum and encrypt it."""
    if not 1 <= species <= 898:
        raise ValueError("Sword/Shield species must be between 1 and 898")
    decrypted = decrypt_pk8(data)
    source_species = int.from_bytes(decrypted[8:10], "little")
    if expected_species is not None and source_species != expected_species:
        raise ValueError(
            f"peer offered species {source_species}, expected {expected_species}"
        )
    decrypted[8:10] = species.to_bytes(2, "little")
    return encrypt_pk8(decrypted)
