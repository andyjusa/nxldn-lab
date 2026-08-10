"""Pokemon Sword/Shield 1.3.2 trade protobuf wire helpers.

The schemas were recovered from FileDescriptorProto blobs embedded in main.
They deliberately use a tiny protobuf wire implementation so the analysis lab
does not need generated code or a protoc installation.
"""

from __future__ import annotations

from dataclasses import dataclass


def encode_varint(value: int) -> bytes:
    if value < 0:
        raise ValueError("only non-negative protobuf varints are supported")
    result = bytearray()
    while value > 0x7F:
        result.append((value & 0x7F) | 0x80)
        value >>= 7
    result.append(value)
    return bytes(result)


def decode_varint(data: bytes, offset: int = 0) -> tuple[int, int]:
    value = 0
    shift = 0
    while offset < len(data) and shift < 70:
        item = data[offset]
        offset += 1
        value |= (item & 0x7F) << shift
        if item < 0x80:
            return value, offset
        shift += 7
    raise ValueError("truncated or oversized protobuf varint")


def _length_delimited(field_number: int, payload: bytes) -> bytes:
    return encode_varint((field_number << 3) | 2) + encode_varint(len(payload)) + payload


def _single_field(data: bytes, expected_field: int, expected_wire: int) -> tuple[int | bytes, int]:
    tag, offset = decode_varint(data)
    field_number, wire_type = tag >> 3, tag & 7
    if field_number != expected_field or wire_type != expected_wire:
        raise ValueError(
            f"expected protobuf field {expected_field} wire {expected_wire}, "
            f"got field {field_number} wire {wire_type}"
        )
    if wire_type == 0:
        value, offset = decode_varint(data, offset)
    elif wire_type == 2:
        size, offset = decode_varint(data, offset)
        end = offset + size
        if end > len(data):
            raise ValueError("truncated length-delimited protobuf field")
        value, offset = data[offset:end], end
    else:
        raise ValueError("unsupported protobuf wire type")
    if offset != len(data):
        raise ValueError("unexpected trailing protobuf fields")
    return value, field_number


def encode_pokemon_trade(serialized_pokemon: bytes) -> bytes:
    """Encode PokemonTradeDataHolder{pokemon{serializePokemonParam}}."""
    pokemon = _length_delimited(1, serialized_pokemon)
    return _length_delimited(1, pokemon)


def decode_pokemon_trade(data: bytes) -> bytes:
    pokemon, _ = _single_field(data, 1, 2)
    assert isinstance(pokemon, bytes)
    payload, _ = _single_field(pokemon, 1, 2)
    assert isinstance(payload, bytes)
    return payload


def decode_rpc_pokemon_offer(data: bytes, expected_prefix: bytes = bytes.fromhex("729c")) -> bytes:
    """Extract the 344-byte PK8 from Sword's 0x729c selection RPC."""
    if len(expected_prefix) != 2:
        raise ValueError("RPC prefix must be exactly 2 bytes")
    if not data.startswith(expected_prefix + bytes(2)):
        raise ValueError("unexpected Pokemon offer RPC prefix")
    outer, _ = _single_field(data[4:], 1, 2)
    assert isinstance(outer, bytes)

    offset = 0
    while offset < len(outer):
        tag, offset = decode_varint(outer, offset)
        field_number, wire_type = tag >> 3, tag & 7
        if wire_type == 0:
            _value, offset = decode_varint(outer, offset)
            continue
        if wire_type != 2:
            raise ValueError(f"unsupported Pokemon offer wire type: {wire_type}")
        size, offset = decode_varint(outer, offset)
        end = offset + size
        if end > len(outer):
            raise ValueError("truncated Pokemon offer field")
        value = outer[offset:end]
        offset = end
        if field_number == 5:
            if len(value) != 344:
                raise ValueError("Pokemon offer field is not a 344-byte PK8")
            return value
    raise ValueError("Pokemon offer does not contain a PK8 field")


def encode_box_send_pokemon(serialized_pokemon: bytes) -> bytes:
    """Encode BoxSyncStateDataHolder{boxSendPokemon{serializePokemonParam}}."""
    box_send = _length_delimited(1, serialized_pokemon)
    return _length_delimited(1, box_send)


def encode_box_sync_state(command: int) -> bytes:
    command_message = encode_varint(1 << 3) + encode_varint(command)
    return _length_delimited(2, command_message)


def encode_sync_save(command: int) -> bytes:
    command_message = encode_varint(1 << 3) + encode_varint(command)
    return _length_delimited(1, command_message)


@dataclass(frozen=True)
class BoxMessage:
    kind: str
    value: int | bytes


def decode_box_message(data: bytes) -> BoxMessage:
    tag, offset = decode_varint(data)
    field_number, wire_type = tag >> 3, tag & 7
    if field_number not in (1, 2) or wire_type != 2:
        raise ValueError("not a BoxSyncStateDataHolder message")
    size, offset = decode_varint(data, offset)
    end = offset + size
    if end != len(data):
        raise ValueError("truncated or trailing box message data")
    nested = data[offset:end]
    if field_number == 1:
        payload, _ = _single_field(nested, 1, 2)
        assert isinstance(payload, bytes)
        return BoxMessage("box_send_pokemon", payload)
    command, _ = _single_field(nested, 1, 0)
    assert isinstance(command, int)
    return BoxMessage("box_sync_state", command)
