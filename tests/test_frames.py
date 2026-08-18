from __future__ import annotations

import argparse
import hashlib
import hmac
import ipaddress
import json
from pathlib import Path
import zlib

from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes

from nxldn_lab.crypto import (
    aes_ctr_crypt,
    derive_aes_key,
    derive_data_key,
    derive_pia_lan_session_key,
    derive_pia_ldn_session_key,
)
from nxldn_lab.frames import CONTENT_SIZE, parse_action_frame
from nxldn_lab.pia import decrypt_pia_lan_packet, parse_pia_packet
from nxldn_lab.pk8 import clone_species, decrypt_pk8, encrypt_pk8
from nxldn_lab.lan import BrowseChallenge, SESSION_INFO_SIZE, build_browse_request, parse_browse_reply
from nxldn_lab.legacy_broadcast import LegacyReliableBroadcast
from nxldn_lab.reliable import ReliableReassembler, ReliableSender, parse_reliable_fragment
from nxldn_lab.transport import PiaPacketEncoder
from nxldn_lab.sword_client import (
    SwordInitialSync,
    TradeSettings,
    _SELECTION_START,
    _connection_response,
    _confirmation_status,
    _is_stable_confirmation_status,
    _initial_trade_response,
    _trade_pair_response,
    _trade_settings_from_args,
    build_selection_start,
    build_trade_profile,
    load_trade_config,
    select_outgoing_pokemon,
)
from nxldn_lab.trade import (
    BoxMessage,
    decode_box_message,
    decode_pokemon_trade,
    decode_rpc_pokemon_offer,
    encode_box_send_pokemon,
    encode_box_sync_state,
    encode_pokemon_trade,
    encode_varint,
)


def _fixture() -> tuple[bytes, bytes, bytes, bytes, bytes]:
    action_kek = bytes.fromhex("00112233445566778899aabbccddeeff")
    data_kek = bytes.fromhex("102132435465768798a9bacbdcedfe0f")
    counter = bytes.fromhex("12345678")
    action = bytearray(0x48 + CONTENT_SIZE)
    action[0:8] = bytes.fromhex("0100abf008968000")
    action[0x0A:0x0C] = bytes.fromhex("ea61")
    action[0x10:0x20] = bytes.fromhex("246cf0f1180edd25f0435f70f683d6b3")
    action[0x20] = 4
    action[0x21] = 2
    action[0x22:0x24] = CONTENT_SIZE.to_bytes(2, "big")
    action[0x24:0x28] = counter
    action_key = derive_aes_key(action_kek, action[0:0x20])

    content = bytearray(CONTENT_SIZE)
    content[0:0x10] = bytes.fromhex("00112233445566778899aabbccddeeff")
    content[0x10:0x12] = (1).to_bytes(2, "big")
    content[0x16] = 8
    content[0x17] = 1
    content[0x18:0x1C] = bytes([10, 13, 0, 1])
    content[0x1C:0x22] = bytes.fromhex("38c6cea1dc6c")
    content[0x22] = 1
    content[0x24:0x2A] = b"Host\0\0"
    content[0x44:0x46] = (12).to_bytes(2, "big")
    content[0x1D8:0x1DA] = (4).to_bytes(2, "big")
    content[0x1DC:0x1E0] = b"test"

    action[0x48:] = content
    action[0x28:0x48] = bytes(0x20)
    integrity = hashlib.sha256(action).digest()
    action[0x28:] = aes_ctr_crypt(action_key, counter, integrity + content)
    payload = b"\x04\x00\x01\x01\0\0\0\0" + action
    return payload, action_key, action_kek, data_kek, bytes(content[0:0x10])


def _legacy_fixture() -> bytes:
    return bytes(index % 251 for index in range(3456))


def test_action_frame_round_trip_with_direct_key() -> None:
    payload, action_key, _, _, _ = _fixture()
    frame = parse_action_frame(payload)
    info = frame.decrypt(action_key=action_key)
    assert frame.ssid == "246cf0f1180edd25f0435f70f683d6b3"
    assert info.node_count == 1
    assert info.nodes[0].ipv4 == "10.13.0.1"
    assert info.nodes[0].mac == "38:c6:ce:a1:dc:6c"
    assert info.nodes[0].username == "Host"
    assert info.advertise_data == "74657374"


def test_action_kek_derivation_path() -> None:
    payload, _, action_kek, _, _ = _fixture()
    frame = parse_action_frame(payload)
    info = frame.decrypt(action_kek=action_kek)
    assert info.security_mode == 1


def test_data_key_derivation() -> None:
    _, _, _, data_kek, server_random = _fixture()
    passphrase = b"0123456789abcdef"
    expected_source = hashlib.sha256(server_random + passphrase).digest()[:16]
    expected_key = Cipher(algorithms.AES(data_kek), modes.ECB()).decryptor().update(expected_source)
    assert derive_data_key(data_kek, server_random, passphrase) == expected_key


def test_wrong_action_key_is_rejected() -> None:
    payload, _, _, _, _ = _fixture()
    frame = parse_action_frame(payload)
    try:
        frame.decrypt(action_key=bytes(16))
    except ValueError as exc:
        assert "SHA-256 mismatch" in str(exc)
    else:
        raise AssertionError("wrong key unexpectedly passed integrity verification")


def test_clone_pk8_species_preserves_all_other_decrypted_bytes() -> None:
    decrypted = bytearray(344)
    decrypted[:4] = bytes.fromhex("78563412")
    decrypted[8:10] = (891).to_bytes(2, "little")
    original = encrypt_pk8(decrypted)
    before = decrypt_pk8(original)
    cloned = clone_species(original, 183, expected_species=891)
    after = decrypt_pk8(cloned)
    assert int.from_bytes(after[8:10], "little") == 183
    assert before[:6] == after[:6]
    assert before[10:] == after[10:]
    assert before[6:8] != after[6:8]


def test_sword_encrypted_pia_v4_header() -> None:
    raw = bytes.fromhex(
        "32ab986484000000a29976c041bdeb27"
        "21ddf11cb19e3718ce8fa87a08a1da02"
        "b72ef5149dbdc1fed676c4b0be87f0de"
    )
    packet = parse_pia_packet(raw)
    assert packet.header_version == 4
    assert packet.encrypted is True
    assert packet.connection_id == 0
    assert packet.packet_id == 0
    assert packet.messages == ()


def test_sword_unencrypted_keep_alive() -> None:
    raw = bytes.fromhex(
        "32ab9864040000000000000000000000"
        "00000000000000000000000000000000"
        "7f09000c440000000000000000000000"
        "00000000000000000700000000000000"
        "00000000"
    )
    packet = parse_pia_packet(raw)
    assert packet.header_version == 4
    assert packet.encrypted is False
    assert len(packet.messages) == 1
    message = packet.messages[0]
    assert message.protocol_type == 0x44
    assert message.protocol_port == 0
    assert message.payload == bytes.fromhex("070000000000000000000000")
    assert message.lan_packet_type == 7


def test_non_pia_packet_is_rejected() -> None:
    try:
        parse_pia_packet(bytes.fromhex("001445110000000000000000"))
    except ValueError as exc:
        assert "magic" in str(exc)
    else:
        raise AssertionError("non-Pia packet unexpectedly accepted")


def test_trade_protobuf_round_trip() -> None:
    pokemon = bytes(range(256)) + b"Sword fixture"
    assert decode_pokemon_trade(encode_pokemon_trade(pokemon)) == pokemon
    assert decode_box_message(encode_box_send_pokemon(pokemon)) == BoxMessage("box_send_pokemon", pokemon)
    assert decode_box_message(encode_box_sync_state(3)) == BoxMessage("box_sync_state", 3)


def test_dynamic_sword_trade_profile_and_identity() -> None:
    pokemon = bytes(range(256)) + bytes(range(88))
    profile = build_trade_profile(pokemon)
    offer = build_trade_profile(pokemon, bytes.fromhex("4227"))
    assert profile[:4] == bytes.fromhex("3e4e0000")
    assert offer[:4] == bytes.fromhex("42270000")
    assert decode_pokemon_trade(profile[4:]) == pokemon
    assert decode_pokemon_trade(offer[4:]) == pokemon

    identity = bytes.fromhex("010203040506")
    selection = build_selection_start(identity)
    assert all(identity in item for item in selection)
    dynamic_constant_id = 0xC0A8DB6F0000C002
    dynamic_selection = build_selection_start(identity, dynamic_constant_id)
    assert all(encode_varint(dynamic_constant_id) in item for item in dynamic_selection)
    assert all(bytes.fromhex("81808380") + identity not in item for item in dynamic_selection)
    settings = TradeSettings(
        pokemon=pokemon,
        client_identity=identity,
        host_identity=bytes.fromhex("111213141516"),
        history_key=bytes(range(64)),
    )
    assert settings.pokemon == pokemon

    rpc_inner = (
        bytes.fromhex("0832100120012a")
        + encode_varint(len(pokemon))
        + pokemon
    )
    rpc = bytes.fromhex("729c00000a") + encode_varint(len(rpc_inner)) + rpc_inner
    assert decode_rpc_pokemon_offer(rpc) == pokemon


def test_echo_mode_selects_the_peers_latest_pokemon() -> None:
    configured = bytes(range(256)) + bytes(range(88))
    received = bytes(reversed(range(256))) + bytes(reversed(range(88)))

    assert select_outgoing_pokemon(TradeSettings(pokemon=configured), received) == configured
    echo_settings = TradeSettings(pokemon=configured, echo=True)
    assert select_outgoing_pokemon(echo_settings, received) == received
    echoed_profile = build_trade_profile(
        select_outgoing_pokemon(echo_settings, received),
        bytes.fromhex("4227"),
    )
    assert decode_pokemon_trade(echoed_profile[4:]) == received

    try:
        select_outgoing_pokemon(echo_settings, None)
    except RuntimeError as exc:
        assert "has not received" in str(exc)
    else:
        raise AssertionError("echo mode unexpectedly used the configured fallback PK8")


def test_trade_config_loader_validates_keys_and_relative_files(tmp_path: Path) -> None:
    pokemon = bytes(range(256)) + bytes(range(88))
    (tmp_path / "custom.pk8").write_bytes(pokemon)
    (tmp_path / "legacy-replay.bin").write_bytes(_legacy_fixture())
    config_path = tmp_path / "trade.json"
    config_path.write_text(
        json.dumps(
            {
                "bind_ip": "192.0.2.10",
                "broadcast": "192.0.2.255",
                "pokemon_file": "custom.pk8",
                "legacy_replay_file": "legacy-replay.bin",
                "history_key": bytes(range(64)).hex(),
                "receive_file": "received.pk8",
                "echo": False,
                "confirmation_clock_deltas": [3, 7, 1, 3],
            }
        ),
        encoding="utf-8",
    )
    config, config_dir = load_trade_config(config_path)
    assert config["pokemon_file"] == "custom.pk8"
    assert config_dir == tmp_path
    settings = _trade_settings_from_args(
        argparse.Namespace(pokemon=None),
        config,
        config_dir,
    )
    assert settings.pokemon == pokemon
    assert settings.receive_file == tmp_path / "received.pk8"
    assert settings.echo is False

    bad_path = tmp_path / "bad.json"
    bad_path.write_text('{"unknown_setting": 1}', encoding="utf-8")
    try:
        load_trade_config(bad_path)
    except ValueError as exc:
        assert "unknown trade config keys" in str(exc)
    else:
        raise AssertionError("unknown config key unexpectedly accepted")


def test_echo_config_does_not_require_a_configured_pokemon_file(tmp_path: Path) -> None:
    (tmp_path / "legacy-replay.bin").write_bytes(_legacy_fixture())
    settings = _trade_settings_from_args(
        argparse.Namespace(pokemon=None, echo=None),
        {
            "echo": True,
            "pokemon_file": "does-not-exist.pk8",
            "legacy_replay_file": "legacy-replay.bin",
            "history_key": bytes(range(64)).hex(),
        },
        tmp_path,
    )
    assert settings.echo is True


def test_pia_session_key_regression_vector() -> None:
    # The parameter bytes 7d 32 06 8f were captured from SetAdvertiseData and
    # are interpreted as little-endian by Pia 5.x.
    assert derive_pia_ldn_session_key(0x8F06327D).hex() == "6f07ca2c878482f47b40a3808879cc28"


def test_pia_lan_key_and_decryption_vector() -> None:
    param = bytes.fromhex("af9b32111f0c98a918ff7bdfe82e2b08e57ba47cf769c66a9ecd10479eb28478")
    key = derive_pia_lan_session_key(param)
    assert key.hex() == "1ecd98be1ab5d0f4dcab14d192ccfa31"
    raw = bytes.fromhex(
        "32ab9864840000005f9bc372e27a74491705d177b851934b7c4fce4075f787db"
        "ca6e2d65113150ae6c5e8093c7a78937a23a75073989cdc7c4f2f09b37180ada"
        "2744afe4351ce8ea369d343db067b2b478cbc57ad6f4e3f113fcb63ca8150e9e"
        "2f940d12d2a0947456262324fa47f0f6"
    )
    messages = decrypt_pia_lan_packet(raw, "192.168.219.116", key)
    assert len(messages) == 1
    assert messages[0].protocol_type == 0x44
    assert messages[0].payload[0] == 4


def test_reliable_fragment_reassembly_and_retransmission() -> None:
    from nxldn_lab.pia import PiaMessage

    def message(flags: int, sequence: int, payload: bytes) -> PiaMessage:
        reliable = (
            bytes([flags, 3])
            + len(payload).to_bytes(2, "big")
            + sequence.to_bytes(2, "big")
            + b"\x00\x00\x00"
            + payload
        )
        return PiaMessage(0, 0, len(reliable), 0x7C, 1, 0, 0, reliable)

    first = message(0x03, 10, b"Sword ")
    last = message(0x05, 11, b"trade")
    fragment = parse_reliable_fragment(first.payload)
    assert fragment.starts_message is True
    assert fragment.stream_id == 3
    assert fragment.sequence_id == 10

    reassembler = ReliableReassembler()
    assert reassembler.feed("192.0.2.1", first) is None
    assert reassembler.feed("192.0.2.1", first) is None
    complete = reassembler.feed("192.0.2.1", last)
    assert complete is not None
    assert complete.payload == b"Sword trade"

    compressed = message(0x07, 12, b"compressed")
    compressed = PiaMessage(
        compressed.flags,
        0x10,
        compressed.payload_size,
        compressed.protocol_type,
        compressed.protocol_port,
        compressed.destination,
        compressed.source_constant_id,
        zlib.compress(compressed.payload),
    )
    complete = reassembler.feed("192.0.2.1", compressed)
    assert complete is not None
    assert complete.payload == b"compressed"


def test_pia_packet_encoder_round_trip() -> None:
    from nxldn_lab.pia import PiaMessage

    key = bytes.fromhex("00112233445566778899aabbccddeeff")
    message = PiaMessage(0x7F, 1, 5, 0x14, 0, 0, 0, b"hello")
    raw = PiaPacketEncoder("192.0.2.1", key).encode([message])
    decoded = decrypt_pia_lan_packet(raw, "192.0.2.1", key)
    assert len(decoded) == 1
    assert decoded[0].protocol_type == 0x14
    assert decoded[0].payload == b"hello"


def test_joined_connection_targets_host_station_mask() -> None:
    from nxldn_lab.lan import LanSession
    from nxldn_lab.pia import PiaMessage
    from nxldn_lab.sword_client import JoinResult, SwordConnection
    from nxldn_lab.transport import MemoryDatagramAdapter

    key = bytes.fromhex("00112233445566778899aabbccddeeff")
    adapter = MemoryDatagramAdapter()
    session = LanSession(
        network_id=1,
        host_ip="192.0.2.2",
        host_port=49153,
        host_constant_id=0xC00002020000C001,
        host_variable_id=1,
        host_service_variable_id=1,
        session_key_param=bytes(32),
        session_key=key,
        raw_session_info=bytes(0x511),
    )
    result = JoinResult("192.0.2.2", 49153, 1, 2, 3, 1)
    connection = SwordConnection(
        result,
        session,
        adapter,  # type: ignore[arg-type]
        PiaPacketEncoder("192.0.2.1", key, connection_id=2),
        0xC00002010000C001,
    )
    connection.send(PiaMessage(0x7F, 1, 1, 0x84, 1, 0, connection.local_constant_id, b"x"))
    raw, target = adapter.sent[0]
    decoded = decrypt_pia_lan_packet(raw, "192.0.2.1", key)
    assert target == ("192.0.2.2", 49153)
    assert decoded[0].destination == 1


def test_browse_request_and_authenticated_reply() -> None:
    from cryptography.hazmat.primitives.ciphers.aead import AESGCM

    broadcast = "192.0.2.255"
    request, challenge = build_browse_request(broadcast, counter=7)
    assert len(request) == 1 + 4 + 0x23A + 0x12A
    assert request[0] == 0
    assert request[5 + 0x12 : 5 + 0x16] == (0xEA61).to_bytes(4, "big")

    info = bytearray(SESSION_INFO_SIZE)
    info[4:8] = bytes.fromhex("c000c001")
    info[0x1AF:0x1C1] = ipaddress.ip_address("192.0.2.2").packed + bytes(12) + (49153).to_bytes(2, "big")
    info[0x1C1:0x1C9] = bytes.fromhex("c00002020000c001")
    info[0x1C9:0x1CD] = bytes.fromhex("12345678")
    info[0x1CD:0x1D1] = bytes.fromhex("0002c001")
    param = bytes(range(32))
    info[0x4F1:0x511] = param
    response_key = hmac.new(b"p1frXqxmeCZWFv0X", param, hashlib.sha256).digest()[:16]
    counter = (9).to_bytes(8, "big")
    expected = hmac.new(b"p1frXqxmeCZWFv0X", challenge.plaintext, hashlib.sha256).digest()[:16]
    encrypted = AESGCM(response_key).encrypt(ipaddress.ip_address(broadcast).packed + counter, expected, None)
    response_challenge_key = bytes(range(16))
    reply_crypto = b"\x02\x01" + counter + response_challenge_key + encrypted[-16:] + encrypted[:-16]
    reply = b"\x01" + len(info).to_bytes(4, "big") + info + reply_crypto
    session = parse_browse_reply(reply, BrowseChallenge(challenge.plaintext, challenge.challenge_key), broadcast)
    assert session.host_ip == "192.0.2.2"
    assert session.host_port == 49153
    assert session.host_variable_id == 0x12345678


def test_reliable_sender_matches_captured_initial_shape() -> None:
    sender = ReliableSender()
    encoded = sender.application(bytes.fromhex("610000001200"))
    assert encoded.hex() == "0f0000060001000100610000001200"
    second = parse_reliable_fragment(sender.application(b"next"))
    assert second.flags == 0x07
    assert second.sequence_id == 2
    ack = parse_reliable_fragment(sender.acknowledge(7))
    assert ack.flags == 0
    assert len(ack.payload) == 608
    assert ack.payload[:3] == b"\x00\x00\x07"
    received_ack = parse_reliable_fragment(sender.acknowledge_received(1))
    assert received_ack.payload[:3] == b"\x00\x00\x02"
    wrapped_ack = parse_reliable_fragment(sender.acknowledge_received(0xFFFF))
    assert wrapped_ack.payload[:3] == b"\x00\x00\x01"
    broadcast_ack = sender.acknowledge(1, (0xC0A8DB740000C001,))
    assert broadcast_ack[:17].hex() == "00000260ffff000101c0a8db740000c001"
    broadcast_application = ReliableSender().application(
        bytes.fromhex("60ea000012020801"),
        (0xC0A8DB740000C001,),
    )
    assert broadcast_application.hex() == (
        "0f0000080001000101c0a8db740000c00160ea000012020801"
    )


def test_sword_initial_sync_matches_successful_trade_trace() -> None:
    sync = SwordInitialSync()
    assert [item.hex() for item in sync.responses(bytes.fromhex("610000000a00"))] == [
        "610000001200",
        "610000000a00",
    ]
    assert [item.hex() for item in sync.responses(bytes.fromhex("610000001a00"))] == [
        "610000001a00",
        "60ea00000a00",
    ]
    assert sync.responses(bytes.fromhex("6e0000000a00")) == [bytes.fromhex("6e0000000a00")]
    assert sync.responses(bytes.fromhex("3e4e000012020804")) == [
        bytes.fromhex("3e4e000012020804")
    ]
    assert sync.responses(bytes.fromhex("820000000a00")) == [
        bytes.fromhex("820000000a00"),
        bytes.fromhex("820000001200"),
    ]
    assert sync.responses(bytes.fromhex("820000001a00")) == [bytes.fromhex("820000001a00")]
    assert sync.responses(bytes.fromhex("780000000a00")) == [bytes.fromhex("780000000a00")]
    assert sync.responses(bytes.fromhex("780000001200")) == [
        bytes.fromhex("780000001200"),
        bytes.fromhex("780000001a00"),
    ]


def test_initial_trade_response_matches_successful_capture() -> None:
    host = bytes.fromhex(
        "5e9c00000a19081e10904e1881808380c0eeb6d4c00120a4042a0400000000"
    )
    assert _initial_trade_response(host) == bytes.fromhex(
        "5e9c00000a19081e10904e1881808380f0edb6d4c00120a9042a0400000000"
    )
    assert _initial_trade_response(bytes.fromhex("5e9c00000a0d081e10a09c0120a4042a020000")) is None
    selection_host = bytes.fromhex(
        "729c00000a19083210904e1881808380c0eeb6d4c00120e60b2a0400000000"
    )
    assert _trade_pair_response(
        selection_host,
        bytes.fromhex("729c"),
        clock_delta=3,
    ) == bytes.fromhex(
        "729c00000a19083210904e1881808380f0edb6d4c00120e90b2a0400000000"
    )
    assert _confirmation_status(bytes.fromhex("689c00000a0b082820e00c2a0401000000")) == (
        1,
        bytes.fromhex(
            "689c00000a1a082810a09c011881808380f0edb6d4c00120e70c2a0401000200"
        ),
    )
    dynamic_constant_id = 0xC0A8DB6F0000C002
    dynamic_status = _confirmation_status(
        bytes.fromhex("689c00000a0b082820e00c2a0401000000"),
        client_constant_id=dynamic_constant_id,
    )
    assert dynamic_status is not None
    assert encode_varint(dynamic_constant_id) in dynamic_status[1]
    assert bytes.fromhex("81808380f0edb6d4c001") not in dynamic_status[1]
    assert _confirmation_status(bytes.fromhex("689c00000a0b082820f90b2a0401000000")) == (
        1,
        bytes.fromhex(
            "689c00000a1a082810a09c011881808380f0edb6d4c00120800c2a0401000200"
        ),
    )
    assert _confirmation_status(bytes.fromhex("689c00000a0b082820e10b2a0400000000")) == (
        0,
        bytes.fromhex(
            "689c00000a1a082810a09c011881808380f0edb6d4c00120e40b2a0400000100"
        ),
    )
    assert _confirmation_status(bytes.fromhex("689c00000a0b082820b8152a0402000000")) == (
        2,
        bytes.fromhex(
            "689c00000a1a082810a09c011881808380f0edb6d4c00120b9152a0402000300"
        ),
    )
    assert _confirmation_status(bytes.fromhex("689c00000a0b082820c8152a0403000000")) == (
        3,
        bytes.fromhex(
            "689c00000a1a082810a09c011881808380f0edb6d4c00120cb152a0403000400"
        ),
    )
    carry_host = bytes.fromhex(
        "689c00000a19082810904e1881808380c0eeb6d4c00120fd0b2a043a6e2b2a"
    )
    assert _trade_pair_response(
        carry_host,
        bytes.fromhex("689c"),
        clock_delta=5,
    ) == bytes.fromhex(
        "689c00000a19082810904e1881808380f0edb6d4c00120820c2a043a6e2b2a"
    )
    final_stage_hash = bytes.fromhex(
        "689c00000a19082810904e1881808380c0eeb6d4c00120960e2a04df8f3508"
    )
    assert _trade_pair_response(
        final_stage_hash,
        bytes.fromhex("689c"),
        clock_delta=9,
    ) == bytes.fromhex(
        "689c00000a19082810904e1881808380f0edb6d4c001209f0e2a04df8f3508"
    )
    stable_stage_hash = bytes.fromhex(
        "689c00000a19082810904e1881808380c0eeb6d4c00120a8112a04128925f3"
    )
    assert _trade_pair_response(
        stable_stage_hash,
        bytes.fromhex("689c"),
        clock_delta=7,
    ) == bytes.fromhex(
        "689c00000a19082810904e1881808380f0edb6d4c00120af112a04128925f3"
    )
    assert _is_stable_confirmation_status(
        bytes.fromhex(
            "689c00000a1a082810a09c011881808380c0eeb6d4c00120d60c2a0401000100"
        )
    )
    assert not _is_stable_confirmation_status(
        bytes.fromhex(
            "689c00000a1a082810a09c011881808380c0eeb6d4c00120e20c2a0401000200"
        )
    )
    assert [len(item) for item in _SELECTION_START] == [31, 32]
    assert all(item.startswith(bytes.fromhex("729c00000a")) for item in _SELECTION_START)


def test_legacy_reliable_broadcast_initial_sequence_matches_capture() -> None:
    protocol = LegacyReliableBroadcast(0xC0A8DB740000C001, _legacy_fixture())
    messages = protocol.start()
    assert len(messages) == 6
    assert [message.payload[0] for message in messages] == [0x11, 0x12] * 3
    assert [int.from_bytes(message.payload[4:6], "big") for message in messages] == list(range(6))
    assert [int.from_bytes(messages[index].payload[8:12], "big") for index in (1, 3, 5)] == [0, 1, 2]
    assert all(message.message_flags in (1, 0x11) for message in messages)
    assert all(len(messages[index].payload) > 12 for index in (1, 3, 5))


def test_legacy_reliable_broadcast_acks_peer_and_advances_data() -> None:
    protocol = LegacyReliableBroadcast(1, _legacy_fixture())
    protocol.start()
    responses = protocol.receive(1, bytes.fromhex("2100000000000001000000000000000000000000"))
    assert responses == []
    next_message = protocol.next_data()
    assert next_message is not None
    assert next_message.payload[0] == 0x12
    assert next_message.payload[6:8] == b"\x00\x00"


def test_legacy_reliable_broadcast_tracks_ports_and_chunk_completion() -> None:
    protocol = LegacyReliableBroadcast(1, _legacy_fixture())
    protocol.start()
    assert protocol.receive(0, bytes.fromhex("110000000000ffff00000d8004dc000500000000")) == []
    for index, expected_base in ((0, 1), (2, 1), (1, 3)):
        incoming = (
            bytes.fromhex("12000000")
            + (index + 1).to_bytes(2, "big")
            + b"\xff\xff"
            + index.to_bytes(4, "big")
        )
        responses = protocol.receive(0, incoming)
        assert len(responses) == 1
        assert responses[0].payload[0] == 0x21
        assert int.from_bytes(responses[0].payload[8:12], "big") == expected_base
    assert [int.from_bytes(item.payload[4:6], "big") for item in responses] == [2]

    sender_complete = protocol.receive(
        1,
        bytes.fromhex("2100000000100020000000030000000000000000"),
    )
    assert len(sender_complete) == 1
    assert sender_complete[0].payload[0] == 0x19
    assert int.from_bytes(sender_complete[0].payload[4:6], "big") == 6


def test_sword_connection_response_has_valid_player_identity_shape() -> None:
    from nxldn_lab.lan import LanSession

    session = LanSession(1, "192.0.2.1", 49153, 2, 3, 4, bytes(32), bytes(16), b"")
    history_key = bytes(range(64))
    response = _connection_response(
        session,
        "TestPlayer",
        5,
        history_key=history_key,
    )
    assert len(response) == 840
    assert response[17:49] == b"\x01" + bytes(31)
    player = response[56:251]
    assert player[:80] == b" " + bytes(79)
    assert player[80] == 1
    assert player[81:92] == b"TestPlayer\x00"
    assert player[123:187] == history_key
    assert player[121:123] == b"\x01\x00"
