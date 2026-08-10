"""Standalone Pokemon Sword/Shield Pia LAN discovery and mesh join client."""

from __future__ import annotations

import argparse
from dataclasses import asdict, dataclass
import ipaddress
import json
import os
from pathlib import Path
import select
import time
import zlib

from .lan import LanSession, build_browse_request, parse_browse_reply
from .legacy_broadcast import LegacyReliableBroadcast
from .pk8 import clone_species
from .pia import PiaMessage
from .reliable import ReliableReassembler, ReliableSender, parse_reliable_fragment
from .trade import decode_rpc_pokemon_offer, encode_pokemon_trade, encode_varint
from .transport import PiaPacketEncoder, UdpDatagramAdapter, decode_packet


_DEFAULT_POKEMON = bytes(344)
_DEFAULT_CLIENT_IDENTITY = bytes.fromhex("f0edb6d4c001")
_DEFAULT_HOST_IDENTITY = bytes.fromhex("c0eeb6d4c001")
_DEFAULT_HISTORY_KEY = bytes(64)

_SELECTION_START = (
    bytes.fromhex("729c00000a19083210904e1881808380f0edb6d4c00120e70b2a0400000000"),
    bytes.fromhex("729c00000a1a083210a09c011881808380f0edb6d4c00120e70b2a04000018fc"),
)


@dataclass(frozen=True)
class TradeSettings:
    """User-editable Sword trade identity, Pokemon, and protocol timing."""

    pokemon: bytes = _DEFAULT_POKEMON
    client_identity: bytes = _DEFAULT_CLIENT_IDENTITY
    host_identity: bytes = _DEFAULT_HOST_IDENTITY
    history_key: bytes = _DEFAULT_HISTORY_KEY
    legacy_replay: bytes = bytes(3732)
    receive_file: Path | None = None
    overwrite_receive: bool = False
    echo: bool = False
    clone_species: int | None = None
    marker_delay: float = 0.16
    retransmit_interval: float = 0.1
    confirmation_clock_deltas: tuple[int, int, int, int] = (3, 7, 1, 3)
    initial_trade_delta: int = 5
    selection_rpc_delta: int = 3
    selection_duplicate_delta: int = 2
    selection_offer_delta: int = 5
    selection_hash_delta: int = 5
    selection_final_delta: int = 9
    confirmation_initial_delta: int = 5
    hash_delta_normal: int = 5
    hash_delta_stable: int = 7
    hash_delta_final_stage: int = 9

    def __post_init__(self) -> None:
        if len(self.pokemon) != 344:
            raise ValueError("Pokemon data must be exactly 344 bytes (PK8)")
        if len(self.client_identity) != 6:
            raise ValueError("client identity must be exactly 6 bytes")
        if len(self.host_identity) != 6:
            raise ValueError("host identity must be exactly 6 bytes")
        if len(self.history_key) != 64:
            raise ValueError("history key must be exactly 64 bytes")
        if len(self.legacy_replay) < 2489:
            raise ValueError("legacy replay data must be at least 2489 bytes")
        if self.marker_delay < 0:
            raise ValueError("marker delay cannot be negative")
        if self.retransmit_interval <= 0:
            raise ValueError("retransmit interval must be positive")
        if any(not 0 <= value <= 0xFFFF for value in self.confirmation_clock_deltas):
            raise ValueError("confirmation clock deltas must fit in 16 bits")
        if any(
            not 0 <= value <= 0xFFFF
            for value in (
                self.hash_delta_normal,
                self.hash_delta_stable,
                self.hash_delta_final_stage,
                self.initial_trade_delta,
                self.selection_rpc_delta,
                self.selection_duplicate_delta,
                self.selection_offer_delta,
                self.selection_hash_delta,
                self.selection_final_delta,
                self.confirmation_initial_delta,
            )
        ):
            raise ValueError("hash clock deltas must fit in 16 bits")


def build_trade_profile(pokemon: bytes, prefix: bytes = bytes.fromhex("3e4e")) -> bytes:
    """Build Sword's RPC prefix plus PokemonTradeDataHolder from a PK8 blob."""
    if len(prefix) != 2:
        raise ValueError("trade profile prefix must be exactly 2 bytes")
    if len(pokemon) != 344:
        raise ValueError("Pokemon data must be exactly 344 bytes (PK8)")
    return prefix + bytes(2) + encode_pokemon_trade(pokemon)


def select_outgoing_pokemon(
    settings: TradeSettings,
    received_pokemon: bytes | None,
) -> bytes:
    """Select the configured PK8, or the peer's latest PK8 in echo mode."""
    if settings.clone_species is not None:
        if received_pokemon is None:
            raise RuntimeError("clone-species mode has not received the peer Pokemon yet")
        return clone_species(received_pokemon, settings.clone_species)
    if not settings.echo:
        return settings.pokemon
    if received_pokemon is None:
        raise RuntimeError("echo mode has not received the peer Pokemon yet")
    if len(received_pokemon) != 344:
        raise ValueError("received Pokemon data must be exactly 344 bytes (PK8)")
    return received_pokemon


def build_selection_start(
    client_identity: bytes,
    client_constant_id: int | None = None,
) -> tuple[bytes, bytes]:
    if len(client_identity) != 6:
        raise ValueError("client identity must be exactly 6 bytes")
    result = tuple(
        item.replace(_DEFAULT_CLIENT_IDENTITY, client_identity)
        for item in _SELECTION_START
    )
    if client_constant_id is not None:
        captured = bytes.fromhex("81808380") + client_identity
        dynamic = encode_varint(client_constant_id)
        result = tuple(item.replace(captured, dynamic) for item in result)
    return result  # type: ignore[return-value]


@dataclass(frozen=True)
class JoinResult:
    host_ip: str
    host_port: int
    network_id: int
    local_connection_id: int
    local_variable_id: int
    assigned_station_index: int


@dataclass
class SwordConnection:
    result: JoinResult
    session: LanSession
    adapter: UdpDatagramAdapter
    encoder: PiaPacketEncoder
    local_constant_id: int

    @property
    def target(self) -> tuple[str, int]:
        return (self.session.host_ip, self.session.host_port)

    def send(self, message: PiaMessage) -> None:
        # Once station 1 has joined the mesh, direct traffic to station 0 uses
        # bit 0 of Pia's destination mask.  A zero mask is only valid during
        # the pre-mesh station handshake; ReliableBroadcast rejects it.
        if message.destination == 0:
            message = PiaMessage(
                message.flags,
                message.message_flags,
                message.payload_size,
                message.protocol_type,
                message.protocol_port,
                1,
                message.source_constant_id,
                message.payload,
            )
        self.adapter.send(self.encoder.encode([message]), self.target)

    def close(self) -> None:
        try:
            leave = ReliableSender().application(
                b"\x04" + bytes([self.result.assigned_station_index])
            )
            self.send(
                PiaMessage(
                    0x7F,
                    1,
                    len(leave),
                    0x18,
                    1,
                    0,
                    self.local_constant_id,
                    leave,
                )
            )
            self.send(_message(0x14, b"\x03", source=self.local_constant_id))
        finally:
            self.adapter.close()


def discover(bind_ip: str, broadcast_ip: str, timeout: float) -> LanSession:
    request, challenge = build_browse_request(broadcast_ip)
    adapter = UdpDatagramAdapter(bind_ip, 30000, broadcast=True)
    try:
        adapter.send(request, (broadcast_ip, 30000))
        deadline = time.monotonic() + timeout
        while True:
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                raise TimeoutError("Sword/Shield LAN room was not found")
            data, _address = adapter.receive(remaining)
            try:
                return parse_browse_reply(data, challenge, broadcast_ip)
            except ValueError:
                continue
    finally:
        adapter.close()


def _message(protocol: int, payload: bytes, *, destination: int = 0, source: int = 0) -> PiaMessage:
    return PiaMessage(0x7F, 1, len(payload), protocol, 0, destination, source, payload)


def _constant_id(ip: str, port: int) -> int:
    return (int(ipaddress.ip_address(ip)) << 32) | port


def _service_variable_id(ip: str, port: int) -> int:
    return ((int(ipaddress.ip_address(ip)) & 0xFFFF) << 16) | port


def _station_location(ip: str, port: int, constant_id: int, variable_id: int) -> bytes:
    return (
        b"\x02\x06"
        + b"\x00\x00"
        + ipaddress.ip_address(ip).packed
        + port.to_bytes(2, "big")
        + bytes(6)
        + constant_id.to_bytes(8, "big")
        + variable_id.to_bytes(4, "big")
        + _service_variable_id(ip, port).to_bytes(4, "big")
        + b"\x00\x00\x00\x01"
    )


def _player_info(name: str, history_key: bytes = _DEFAULT_HISTORY_KEY) -> bytes:
    encoded = name.encode("utf-8")[:79]
    # Sword's working Switch player record uses a single-space player name;
    # the visible nickname is carried in the account-name field.
    player = b" " + bytes(79)
    account = encoded + bytes(40 - len(encoded))
    if len(history_key) != 64:
        raise ValueError("history key must be exactly 64 bytes")
    return player + b"\x01" + account + b"\x01\x00" + history_key + bytes(8)


def _connection_response(
    session: LanSession,
    name: str,
    ack_id: int,
    history_key: bytes = _DEFAULT_HISTORY_KEY,
) -> bytes:
    header = (
        b"\x02\x00\x09\x04\x00"
        + session.host_constant_id.to_bytes(8, "big")
        + session.host_variable_id.to_bytes(4, "big")
        + b"\x01"
        + bytes(31)
        + session.network_id.to_bytes(4, "big")
        + b"\x01\x01\x01"
    )
    return (
        header
        + _player_info(name, history_key)
        + bytes(195 * 3)
        + ack_id.to_bytes(4, "big")
    )


def join(
    session: LanSession,
    bind_ip: str,
    broadcast_ip: str,
    name: str,
    timeout: float,
    *,
    keep_open: bool = False,
    history_key: bytes = _DEFAULT_HISTORY_KEY,
) -> JoinResult | SwordConnection:
    port = session.host_port
    adapter = UdpDatagramAdapter(bind_ip, port, broadcast=True)
    local_constant = _constant_id(bind_ip, port)
    local_variable = int.from_bytes(os.urandom(4), "big")
    local_connection = int.from_bytes(os.urandom(1), "big") or 2
    local_connection = max(2, local_connection)
    ack_id = int.from_bytes(os.urandom(4), "big")
    encoder = PiaPacketEncoder(bind_ip, session.session_key)

    def send(message: PiaMessage, address: tuple[str, int]) -> None:
        adapter.send(encoder.encode([message]), address)

    def receive_until(protocol: int, types: set[int], deadline: float) -> PiaMessage:
        while True:
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                raise TimeoutError(f"timed out waiting for Pia protocol 0x{protocol:02x}")
            data, address = adapter.receive(remaining)
            try:
                messages = decode_packet(data, address[0], session.session_key)
            except ValueError:
                continue
            for item in messages:
                if item.protocol_type == protocol and item.payload and item.payload[0] in types:
                    return item

    completed = False
    try:
        # Match the game's discovery refresh before opening a direct station.
        host_request = b"\x03" + bytes(11) + session.network_id.to_bytes(4, "big")
        for destination_port in range(49152, 49156):
            send(_message(0x44, host_request), (broadcast_ip, destination_port))
        deadline = time.monotonic() + timeout
        receive_until(0x44, {4}, deadline)

        # Direct connection request (StationProtocol v9 for Pia 5.18).
        location = _station_location(bind_ip, port, local_constant, local_variable)
        request = (
            b"\x01"
            + bytes([local_connection, 9, 0])
            + session.host_constant_id.to_bytes(8, "big")
            + session.host_variable_id.to_bytes(4, "big")
            + b"\x00"
            + location
            + ack_id.to_bytes(4, "big")
        )
        target = (session.host_ip, session.host_port)
        send(_message(0x14, request), target)
        inverse = receive_until(0x14, {1}, deadline)
        host_connection = inverse.payload[1]
        host_ack = int.from_bytes(inverse.payload[-4:], "big")
        send(_message(0x14, b"\x05\x00\x00\x00" + host_ack.to_bytes(4, "big")), target)

        ack_id = (ack_id + 1) & 0xFFFFFFFF
        send(
            _message(
                0x14,
                _connection_response(session, name, ack_id, history_key),
            ),
            target,
        )
        response = receive_until(0x14, {2}, deadline)
        if len(response.payload) < 8 or response.payload[1] != 0:
            raise RuntimeError("host refused the Pia station connection")
        host_ack = int.from_bytes(response.payload[-4:], "big")
        send(_message(0x14, b"\x05\x00\x00\x00" + host_ack.to_bytes(4, "big")), target)

        ack_id = (ack_id + 1) & 0xFFFFFFFF
        send(_message(0x18, b"\x01\xfd" + ack_id.to_bytes(4, "big")), target)
        mesh = receive_until(0x18, {2}, deadline)
        if len(mesh.payload) < 8 or mesh.payload[1] == 0:
            raise RuntimeError("host refused the Pia mesh join")
        assigned_index = mesh.payload[3]
        host_ack = int.from_bytes(mesh.payload[-4:], "big")
        send(_message(0x14, b"\x05\x00\x00\x00" + host_ack.to_bytes(4, "big")), target)
        session_request = b"\x05" + bytes(11) + session.network_id.to_bytes(4, "big")
        for destination_port in range(49152, 49156):
            send(_message(0x44, session_request), (broadcast_ip, destination_port))
        encoder.connection_id = local_connection
        del host_connection
        result = JoinResult(
            host_ip=session.host_ip,
            host_port=session.host_port,
            network_id=session.network_id,
            local_connection_id=local_connection,
            local_variable_id=local_variable,
            assigned_station_index=assigned_index,
        )
        completed = True
        if keep_open:
            return SwordConnection(result, session, adapter, encoder, local_constant)
        return result
    finally:
        if not completed or not keep_open:
            adapter.close()


class SwordInitialSync:
    """Observed Sword 1.3.2 pre-trade coordination on reliable port 0."""

    def responses(self, payload: bytes) -> list[bytes]:
        if payload == bytes.fromhex("610000000a00"):
            return [bytes.fromhex("610000001200"), bytes.fromhex("610000000a00")]
        if payload == bytes.fromhex("610000001a00"):
            return [bytes.fromhex("610000001a00"), bytes.fromhex("60ea00000a00")]
        if payload == bytes.fromhex("6e0000000a00"):
            return [payload]
        if payload == bytes.fromhex("6e0000001200"):
            return [payload, bytes.fromhex("6e0000001a00")]
        if payload == bytes.fromhex("3e4e000012020804"):
            return [payload]
        if payload == bytes.fromhex("820000000a00"):
            return [payload, bytes.fromhex("820000001200")]
        if payload == bytes.fromhex("820000001a00"):
            return [payload]
        if payload == bytes.fromhex("780000000a00"):
            return [payload]
        if payload == bytes.fromhex("780000001200"):
            return [payload, bytes.fromhex("780000001a00")]
        return []


def _trade_pair_response(
    payload: bytes,
    prefix: bytes,
    *,
    clock_delta: int,
    client_identity: bytes = _DEFAULT_CLIENT_IDENTITY,
    host_identity: bytes = _DEFAULT_HOST_IDENTITY,
) -> bytes | None:
    """Turn a host RPC pair member into the corresponding client member."""
    if not payload.startswith(prefix + bytes.fromhex("00000a")) or len(payload) < 24:
        return None
    if payload[5] not in (0x19, 0x1A):
        return None
    if len(client_identity) != 6:
        raise ValueError("client identity must be exactly 6 bytes")
    if len(host_identity) != 6:
        raise ValueError("host identity must be exactly 6 bytes")
    identity_offset = payload.find(host_identity)
    if identity_offset < 0:
        return None
    response = bytearray(payload)
    response[identity_offset : identity_offset + 6] = client_identity
    clock_marker = identity_offset + 6
    if clock_marker + 1 < len(response) and response[clock_marker] == 0x20:
        _add_protobuf_varint(response, clock_marker + 1, clock_delta)
    return bytes(response)


def _add_protobuf_varint(payload: bytearray, offset: int, delta: int) -> None:
    """Add to a protobuf varint in-place, including carry across bytes."""
    value = 0
    shift = 0
    end = offset
    while end < len(payload):
        byte = payload[end]
        value |= (byte & 0x7F) << shift
        end += 1
        if not byte & 0x80:
            break
        shift += 7
        if shift >= 64:
            raise ValueError("protobuf varint is too large")
    else:
        raise ValueError("truncated protobuf varint")

    value += delta
    encoded = bytearray()
    while value >= 0x80:
        encoded.append((value & 0x7F) | 0x80)
        value >>= 7
    encoded.append(value)
    payload[offset:end] = encoded


def _initial_trade_response(
    payload: bytes,
    client_identity: bytes = _DEFAULT_CLIENT_IDENTITY,
    clock_delta: int = 5,
    host_identity: bytes = _DEFAULT_HOST_IDENTITY,
) -> bytes | None:
    """Build the captured Sword client-side reply to the first trade RPC."""
    return _trade_pair_response(
        payload,
        bytes.fromhex("5e9c"),
        clock_delta=clock_delta,
        client_identity=client_identity,
        host_identity=host_identity,
    )


def _confirmation_status(
    payload: bytes,
    client_identity: bytes = _DEFAULT_CLIENT_IDENTITY,
    clock_deltas: tuple[int, int, int, int] = (3, 7, 1, 3),
    client_constant_id: int | None = None,
) -> tuple[int, bytes] | None:
    """Advance a Sword 0x689c confirmation marker to its next stage."""
    if len(client_identity) != 6:
        raise ValueError("client identity must be exactly 6 bytes")
    if not payload.startswith(bytes.fromhex("689c00000a0b082820")) or len(payload) != 17:
        return None
    stage = payload[13]
    if stage >= 4:
        return None
    marker = bytearray(payload)
    # Sword advances its local confirmation clock by a stage-specific amount.
    # These deltas are stable in the successful Switch-to-Switch trace.
    _add_protobuf_varint(marker, 9, clock_deltas[stage])
    clock_end = 9
    while marker[clock_end] & 0x80:
        clock_end += 1
    clock_end += 1
    if clock_end >= len(marker) or marker[clock_end] != 0x2A:
        return None
    encoded_identity = (
        bytes.fromhex("81808380") + client_identity
        if client_constant_id is None
        else encode_varint(client_constant_id)
    )
    status = (
        bytes.fromhex("689c00000a1a082810a09c0118")
        + encoded_identity
        + bytes.fromhex("20")
        + bytes(marker[9 : clock_end + 1])
        + bytes([4, stage, 0, stage + 1, 0])
    )
    return stage, status


def _is_stable_confirmation_status(payload: bytes) -> bool:
    """Return whether a 0x689c status announces a settled stage (N -> N)."""
    return (
        payload.startswith(bytes.fromhex("689c00000a1a"))
        and len(payload) >= 5
        and payload[-5] == 4
        and payload[-3] == 0
        and payload[-1] == 0
        and payload[-4] == payload[-2]
    )


def trace_initial_sync(
    connection: SwordConnection,
    duration: float,
    settings: TradeSettings | None = None,
) -> dict[str, object]:
    settings = settings or TradeSettings()
    selection_start = build_selection_start(
        settings.client_identity,
        connection.local_constant_id,
    )
    reassembler = ReliableReassembler()
    senders: dict[int, ReliableSender] = {}
    broadcast_senders: dict[int, ReliableSender] = {}
    sync = SwordInitialSync()
    legacy_broadcast = LegacyReliableBroadcast(
        connection.local_constant_id,
        settings.legacy_replay,
    )
    legacy_started = False
    legacy_pending = False
    next_legacy_send = float("inf")
    broadcast_sync_payload = bytes.fromhex("60ea000012020801")
    broadcast_sync_message: bytes | None = None
    applications: list[dict[str, object]] = []
    pending_trade_responses: dict[int, bytes] = {}
    initial_trade_sent = False
    trade_profile_seen = False
    trade_profile_sent = False
    selection_started = False
    selection_rpc_replied = False
    pending_selection_responses: dict[int, bytes] = {}
    selection_offer_sent = False
    received_pokemon: bytes | None = None
    received_pokemon_saved = False
    selection_hash_replied = False
    selection_final_replied = False
    pending_final_selection_responses: dict[int, bytes] = {}
    confirmation_started = False
    confirmation_rpc_replied = False
    pending_confirmation_responses: dict[int, bytes] = {}
    confirmation_stages_sent: set[int] = set()
    confirmation_hashes_sent: set[bytes] = set()
    confirmation_statuses_sent: set[bytes] = set()
    confirmation_stage_hash_delta: int | None = None
    pending_confirmation_markers: dict[int, float] = {}
    confirmation_markers_sent: set[int] = set()
    outbound_pending: dict[tuple[int, int], tuple[PiaMessage, float]] = {}
    deadline = time.monotonic() + duration
    # Broadcast datagrams target the subnet broadcast address, so a socket
    # bound to the host's unicast address does not receive them on macOS.
    broadcast_adapter = UdpDatagramAdapter("0.0.0.0", 40000, broadcast=True)

    def sender(port: int) -> ReliableSender:
        return senders.setdefault(port, ReliableSender())

    def send_reliable(port: int, payload: bytes) -> None:
        reliable = sender(port).application(payload)
        sequence_id = int.from_bytes(reliable[4:6], "big")
        message = PiaMessage(
            0x7F,
            1,
            len(reliable),
            0x7C,
            port,
            0,
            connection.local_constant_id,
            reliable,
        )
        connection.send(message)
        outbound_pending[(port, sequence_id)] = (message, time.monotonic())

    def send_protocol(protocol: int, payload: bytes, port: int = 0) -> None:
        connection.send(
            PiaMessage(
                0x7F,
                1,
                len(payload),
                protocol,
                port,
                0,
                connection.local_constant_id,
                payload,
            )
        )

    def observe_received_pokemon(pokemon: bytes) -> None:
        nonlocal received_pokemon, received_pokemon_saved
        if len(pokemon) != 344:
            raise ValueError("received Pokemon data must be exactly 344 bytes (PK8)")
        received_pokemon = pokemon
        if settings.receive_file is None or received_pokemon_saved:
            return
        if settings.receive_file.exists() and not settings.overwrite_receive:
            raise RuntimeError(f"receive file already exists: {settings.receive_file}")
        settings.receive_file.parent.mkdir(parents=True, exist_ok=True)
        settings.receive_file.write_bytes(pokemon)
        received_pokemon_saved = True
        print(
            json.dumps(
                {
                    "event": "saved-received-pokemon",
                    "path": str(settings.receive_file),
                }
            ),
            flush=True,
        )

    def send_broadcast_sync() -> None:
        nonlocal broadcast_sync_message
        broadcast_sender = broadcast_senders.setdefault(0, ReliableSender())
        if broadcast_sync_message is None:
            broadcast_sync_message = broadcast_sender.application(
                broadcast_sync_payload,
                (connection.session.host_constant_id,),
            )
        connection.send(
            PiaMessage(
                0x7F,
                1,
                len(broadcast_sync_message),
                0x80,
                0,
                0,
                connection.local_constant_id,
                broadcast_sync_message,
            )
        )

    # Pia 5.18 requires both BroadcastReliable windows to be announced before
    # the host releases the first game-specific ReliableProtocol message.
    for port in (0, 1):
        broadcast_sender = ReliableSender()
        broadcast_senders[port] = broadcast_sender
        initial_ack = broadcast_sender.acknowledge(
            1,
            (connection.session.host_constant_id,),
        )
        compressed = zlib.compress(initial_ack)
        connection.send(
            PiaMessage(
                0x7F,
                0x11,
                len(compressed),
                0x80,
                port,
                0,
                connection.local_constant_id,
                compressed,
            )
        )

    # Match the clock/latency initialization emitted by Sword immediately
    # after a mesh join. RTT responses echo the request timestamp below.
    for _ in range(2):
        tick = (time.monotonic_ns() // 1000) & 0xFFFFFFFFFFFFFFFF
        send_protocol(0x58, bytes(8) + tick.to_bytes(8, "big"))
    clock_tick = (time.monotonic_ns() // 1000) & 0xFFFFFFFF
    send_protocol(0x1C, bytes(4) + clock_tick.to_bytes(4, "big") + bytes(8))
    send_protocol(0x77, bytes(17) + os.urandom(1))

    while time.monotonic() < deadline:
        now = time.monotonic()
        for key, (pending_message, last_sent) in list(outbound_pending.items()):
            if now - last_sent >= settings.retransmit_interval:
                connection.send(pending_message)
                outbound_pending[key] = (pending_message, now)
        for stage, due_at in list(pending_confirmation_markers.items()):
            if now >= due_at:
                send_reliable(
                    0,
                    bytes.fromhex("382700000a0208") + bytes([stage]),
                )
                confirmation_markers_sent.add(stage)
                pending_confirmation_markers.pop(stage, None)
        if legacy_started and now >= next_legacy_send:
            legacy_message = legacy_broadcast.next_data()
            if legacy_message is not None:
                connection.send(legacy_message)
                next_legacy_send = now + 0.03
            else:
                next_legacy_send = float("inf")
        timeout = min(0.5, deadline - now, max(0.0, next_legacy_send - now))
        readable, _, _ = select.select(
            [connection.adapter.socket, broadcast_adapter.socket],
            [],
            [],
            timeout,
        )
        if not readable:
            continue
        data, address = readable[0].recvfrom(65535)
        try:
            messages = decode_packet(data, address[0], connection.session.session_key)
        except ValueError:
            continue
        for message in messages:
            if message.protocol_type == 0x58 and len(message.payload) == 16:
                if message.payload[:4] == bytes(4):
                    send_protocol(0x58, b"\x00\x00\x00\x01" + message.payload[4:])
                continue
            if message.protocol_type == 0x84:
                for response in legacy_broadcast.receive(message.protocol_port, message.payload):
                    connection.send(response)
                continue
            if message.protocol_type not in (0x7C, 0x80):
                continue
            reliable_payload = message.payload
            if message.message_flags & 0x10:
                reliable_payload = zlib.decompress(reliable_payload)
            fragment = parse_reliable_fragment(reliable_payload)
            if not fragment.flags & 1:
                # ReliableProtocol ACK entries carry the receiver's next
                # expected sequence ID.  Remove cumulatively acknowledged
                # client fragments; everything else is retransmitted above
                # with its original sequence number until acknowledged.
                if message.protocol_type == 0x7C and len(fragment.payload) >= 3:
                    ack_stream = fragment.payload[0]
                    next_expected = int.from_bytes(fragment.payload[1:3], "big")
                    if ack_stream == sender(message.protocol_port).stream_id:
                        acknowledged = [
                            key
                            for key in outbound_pending
                            if key[0] == message.protocol_port
                            and key[1] < next_expected
                        ]
                        for key in acknowledged:
                            outbound_pending.pop(key, None)
                        if next_expected > 1:
                            sender(message.protocol_port).mark_acknowledged(
                                next_expected - 1
                            )
                continue

            if message.protocol_type == 0x80:
                reliable_sender = broadcast_senders.setdefault(
                    message.protocol_port,
                    ReliableSender(),
                )
                ack_data = reliable_sender.acknowledge_received(
                    fragment.sequence_id,
                    (connection.session.host_constant_id,),
                )
            else:
                ack_data = sender(message.protocol_port).acknowledge_received(
                    fragment.sequence_id,
                )
            ack_payload = zlib.compress(ack_data)
            ack = PiaMessage(
                0x7F,
                0x11,
                len(ack_payload),
                message.protocol_type,
                message.protocol_port,
                0,
                connection.local_constant_id,
                ack_payload,
            )
            connection.send(ack)
            if message.protocol_type == 0x80:
                if fragment.starts_message and fragment.ends_message:
                    if fragment.payload == broadcast_sync_payload:
                        send_broadcast_sync()
                        if legacy_pending and not legacy_started:
                            legacy_started = True
                            for response in legacy_broadcast.start():
                                connection.send(response)
                            next_legacy_send = time.monotonic() + 0.03
                            print(
                                json.dumps({"event": "started-legacy-broadcast"}),
                                flush=True,
                            )
                continue
            application = reassembler.feed(address[0], message)
            if application is None:
                continue
            record = {
                "source_ip": application.source_ip,
                "port": application.protocol_port,
                "sequence_id": application.sequence_id,
                "size": len(application.payload),
                "payload": application.payload.hex(),
            }
            applications.append(record)
            print(json.dumps({"event": "reliable-application", **record}), flush=True)
            if application.protocol_port == 0:
                for response in sync.responses(application.payload):
                    send_reliable(0, response)
                    print(json.dumps({"event": "sent-initial-sync", "payload": response.hex()}), flush=True)
                if application.payload == bytes.fromhex("60ea00000a00") and not legacy_started:
                    legacy_pending = True
                    send_broadcast_sync()
                    print(json.dumps({"event": "sent-broadcast-sync"}), flush=True)
                if application.payload == bytes.fromhex("820000001a00") and not selection_started:
                    for selection_message in selection_start:
                        send_reliable(1, selection_message)
                    selection_started = True
                    print(json.dumps({"event": "started-trade-selection"}), flush=True)
                if application.payload == bytes.fromhex("780000001a00") and not confirmation_started:
                    send_reliable(0, bytes.fromhex("382700000a00"))
                    confirmation_started = True
                    print(json.dumps({"event": "started-trade-confirmation"}), flush=True)
            elif application.protocol_port == 1:
                if (
                    application.payload.startswith(bytes.fromhex("729c00000a"))
                ):
                    try:
                        received_pokemon = decode_rpc_pokemon_offer(application.payload)
                    except ValueError:
                        pass
                    else:
                        observe_received_pokemon(received_pokemon)
                trade_response = _initial_trade_response(
                    application.payload,
                    settings.client_identity,
                    settings.initial_trade_delta,
                    settings.host_identity,
                )
                if trade_response is not None and not initial_trade_sent:
                    pending_trade_responses[application.payload[5]] = trade_response
                    if 0x19 in pending_trade_responses and 0x1A in pending_trade_responses:
                        for kind in (0x19, 0x1A):
                            send_reliable(1, pending_trade_responses[kind])
                        pending_trade_responses.clear()
                        initial_trade_sent = True
                        print(json.dumps({"event": "sent-initial-trade-response"}), flush=True)
                if selection_started and not selection_rpc_replied:
                    selection_response = _trade_pair_response(
                        application.payload,
                        bytes.fromhex("729c"),
                        clock_delta=settings.selection_rpc_delta,
                        client_identity=settings.client_identity,
                        host_identity=settings.host_identity,
                    )
                    if selection_response is not None:
                        pending_selection_responses[application.payload[5]] = selection_response
                        if 0x19 in pending_selection_responses and 0x1A in pending_selection_responses:
                            for kind in (0x19, 0x1A):
                                send_reliable(1, pending_selection_responses[kind])
                            for kind in (0x19, 0x1A):
                                response = bytearray(pending_selection_responses[kind])
                                identity_offset = bytes(response).find(settings.client_identity)
                                if identity_offset < 0:
                                    raise RuntimeError(
                                        "selection response is missing the configured client identity"
                                    )
                                _add_protobuf_varint(
                                    response,
                                    identity_offset + 7,
                                    settings.selection_duplicate_delta,
                                )
                                send_reliable(1, bytes(response))
                            pending_selection_responses.clear()
                            selection_rpc_replied = True
                            print(json.dumps({"event": "sent-selection-rpc-response"}), flush=True)
                if (
                    selection_rpc_replied
                    and not selection_offer_sent
                    and application.payload.startswith(bytes.fromhex("729c00000a1a"))
                    and application.payload.endswith(bytes.fromhex("0100"))
                ):
                    offer_status = _trade_pair_response(
                        application.payload,
                        bytes.fromhex("729c"),
                        clock_delta=settings.selection_offer_delta,
                        client_identity=settings.client_identity,
                        host_identity=settings.host_identity,
                    )
                    if offer_status is not None:
                        outgoing_pokemon = select_outgoing_pokemon(
                            settings,
                            received_pokemon,
                        )
                        send_reliable(
                            0,
                            build_trade_profile(
                                outgoing_pokemon,
                                bytes.fromhex("4227"),
                            ),
                        )
                        send_reliable(1, offer_status)
                        selection_offer_sent = True
                        print(
                            json.dumps(
                                {
                                    "event": "sent-pokemon-offer",
                                    "echo": settings.echo,
                                }
                            ),
                            flush=True,
                        )
                is_selection_hash = (
                    application.payload.startswith(bytes.fromhex("729c00000a19"))
                    and not application.payload.endswith(bytes(4))
                )
                if selection_offer_sent and is_selection_hash and not selection_hash_replied:
                    hash_response = _trade_pair_response(
                        application.payload,
                        bytes.fromhex("729c"),
                        clock_delta=settings.selection_hash_delta,
                        client_identity=settings.client_identity,
                        host_identity=settings.host_identity,
                    )
                    if hash_response is not None:
                        send_reliable(1, hash_response)
                        selection_hash_replied = True
                        print(json.dumps({"event": "sent-offer-hash-response"}), flush=True)
                elif selection_hash_replied and not selection_final_replied:
                    final_response = _trade_pair_response(
                        application.payload,
                        bytes.fromhex("729c"),
                        clock_delta=settings.selection_final_delta,
                        client_identity=settings.client_identity,
                        host_identity=settings.host_identity,
                    )
                    if final_response is not None:
                        pending_final_selection_responses[application.payload[5]] = final_response
                        if (
                            0x19 in pending_final_selection_responses
                            and 0x1A in pending_final_selection_responses
                        ):
                            for kind in (0x19, 0x1A):
                                send_reliable(1, pending_final_selection_responses[kind])
                            pending_final_selection_responses.clear()
                            selection_final_replied = True
                            print(
                                json.dumps({"event": "sent-final-selection-response"}),
                                flush=True,
                            )
                if confirmation_started and not confirmation_rpc_replied:
                    confirmation_response = _trade_pair_response(
                        application.payload,
                        bytes.fromhex("689c"),
                        clock_delta=settings.confirmation_initial_delta,
                        client_identity=settings.client_identity,
                        host_identity=settings.host_identity,
                    )
                    if confirmation_response is not None:
                        pending_confirmation_responses[application.payload[5]] = (
                            confirmation_response
                        )
                        if (
                            0x19 in pending_confirmation_responses
                            and 0x1A in pending_confirmation_responses
                        ):
                            for kind in (0x19, 0x1A):
                                send_reliable(1, pending_confirmation_responses[kind])
                            pending_confirmation_responses.clear()
                            confirmation_rpc_replied = True
                            print(
                                json.dumps({"event": "sent-confirmation-rpc-response"}),
                                flush=True,
                            )
                if confirmation_rpc_replied:
                    is_stable_announcement = application.payload.startswith(
                        bytes.fromhex("689c00000a0d082810a09c01")
                    )
                    if is_stable_announcement:
                        # A full settled-stage announcement is followed by a
                        # hash/status pair whose client clock is seven ahead.
                        confirmation_stage_hash_delta = settings.hash_delta_stable
                        settled_stage = application.payload[-2]
                        if (
                            1 <= settled_stage <= 3
                            and settled_stage not in confirmation_markers_sent
                            and settled_stage not in pending_confirmation_markers
                        ):
                            pending_confirmation_markers[settled_stage] = (
                                time.monotonic() + settings.marker_delay
                            )
                    stage_status = _confirmation_status(
                        application.payload,
                        settings.client_identity,
                        settings.confirmation_clock_deltas,
                        connection.local_constant_id,
                    )
                    if stage_status is not None and stage_status[0] not in confirmation_stages_sent:
                        stage, status = stage_status
                        send_reliable(1, status)
                        if stage == 3:
                            # The first hash following Sword's final 3 -> 4
                            # marker advances the client clock by nine.  Later
                            # hashes, including the terminal exchange, use five.
                            confirmation_stage_hash_delta = settings.hash_delta_final_stage
                        confirmation_stages_sent.add(stage)
                        print(
                            json.dumps({"event": "advanced-confirmation-stage", "stage": stage + 1}),
                            flush=True,
                        )
                    is_confirmation_hash = (
                        application.payload.startswith(bytes.fromhex("689c00000a19"))
                        and not application.payload.endswith(bytes(4))
                    )
                    if (
                        is_confirmation_hash
                        and application.payload not in confirmation_hashes_sent
                    ):
                        hash_response = _trade_pair_response(
                            application.payload,
                            bytes.fromhex("689c"),
                            clock_delta=(
                                confirmation_stage_hash_delta
                                if confirmation_stage_hash_delta is not None
                                else settings.hash_delta_normal
                            ),
                            client_identity=settings.client_identity,
                            host_identity=settings.host_identity,
                        )
                        if hash_response is not None:
                            send_reliable(1, hash_response)
                            confirmation_hashes_sent.add(application.payload)
                            confirmation_stage_hash_delta = None
                    # Forward-moving N -> N+1 statuses acknowledge the status
                    # already sent by _confirmation_status() and are not
                    # echoed.  Settled N -> N announcements are echoed; this
                    # includes the final 4 -> 4 completion status.
                    is_confirmation_status = _is_stable_confirmation_status(
                        application.payload
                    )
                    if (
                        is_confirmation_status
                        and application.payload not in confirmation_statuses_sent
                    ):
                        status_response = _trade_pair_response(
                            application.payload,
                            bytes.fromhex("689c"),
                            clock_delta=settings.hash_delta_stable,
                            client_identity=settings.client_identity,
                            host_identity=settings.host_identity,
                        )
                        if status_response is not None:
                            send_reliable(1, status_response)
                            confirmation_statuses_sent.add(application.payload)
            if application.protocol_port == 0:
                if application.payload.startswith(bytes.fromhex("3e4e00000adb")):
                    trade_profile_seen = True
                    observe_received_pokemon(
                        decode_pokemon_trade(application.payload[4:])
                    )
                elif application.payload == bytes.fromhex("3e4e000012020801"):
                    if trade_profile_seen and not trade_profile_sent:
                        send_reliable(
                            0,
                            build_trade_profile(
                                select_outgoing_pokemon(
                                    settings,
                                    received_pokemon,
                                )
                            ),
                        )
                        send_reliable(0, application.payload)
                        trade_profile_sent = True
                        print(
                            json.dumps(
                                {
                                    "event": "sent-trade-profile",
                                    "echo": settings.echo,
                                }
                            ),
                            flush=True,
                        )
    broadcast_adapter.close()
    return {"join": asdict(connection.result), "applications": applications}


_CONFIG_KEYS = {
    "bind_ip",
    "broadcast",
    "timeout",
    "name",
    "duration",
    "pokemon_file",
    "pokemon_hex",
    "receive_file",
    "overwrite_receive",
    "echo",
    "clone_species",
    "client_identity",
    "host_identity",
    "history_key",
    "legacy_replay_file",
    "marker_delay",
    "retransmit_interval",
    "confirmation_clock_deltas",
    "initial_trade_delta",
    "selection_rpc_delta",
    "selection_duplicate_delta",
    "selection_offer_delta",
    "selection_hash_delta",
    "selection_final_delta",
    "confirmation_initial_delta",
    "hash_delta_normal",
    "hash_delta_stable",
    "hash_delta_final_stage",
}


def load_trade_config(path: Path | None) -> tuple[dict[str, object], Path]:
    if path is None:
        return {}, Path.cwd()
    try:
        raw = json.loads(path.read_text(encoding="utf-8"))
    except json.JSONDecodeError as exc:
        raise ValueError(f"invalid JSON config: {exc}") from exc
    if not isinstance(raw, dict):
        raise ValueError("trade config must be a JSON object")
    unknown = sorted(set(raw) - _CONFIG_KEYS)
    if unknown:
        raise ValueError(f"unknown trade config keys: {', '.join(unknown)}")
    return raw, path.resolve().parent


def _hex_setting(value: object, name: str, size: int) -> bytes:
    if not isinstance(value, str):
        raise ValueError(f"{name} must be a hexadecimal string")
    try:
        decoded = bytes.fromhex(value)
    except ValueError as exc:
        raise ValueError(f"{name} must be valid hexadecimal") from exc
    if len(decoded) != size:
        raise ValueError(f"{name} must decode to exactly {size} bytes")
    return decoded


def _bool_setting(value: object, name: str) -> bool:
    if not isinstance(value, bool):
        raise ValueError(f"{name} must be a JSON boolean")
    return value


def _trade_settings_from_args(
    args: argparse.Namespace,
    config: dict[str, object],
    config_dir: Path,
) -> TradeSettings:
    def choose(name: str, default: object) -> object:
        argument = getattr(args, name, None)
        return argument if argument is not None else config.get(name, default)

    echo = (
        getattr(args, "echo")
        if getattr(args, "echo", None) is not None
        else _bool_setting(config.get("echo", False), "echo")
    )
    pokemon_argument = getattr(args, "pokemon", None)
    pokemon_file = pokemon_argument or config.get("pokemon_file")
    pokemon_hex = config.get("pokemon_hex")
    if pokemon_argument is not None and pokemon_hex is not None:
        pokemon_hex = None
    clone_species_value = choose("clone_species", None)
    clone_species_id = (
        None if clone_species_value is None else int(clone_species_value)
    )
    if echo or clone_species_id is not None:
        # Echo mode deliberately has no configured-PK8 fallback. Avoid making
        # an unused pokemon_file a prerequisite for generic config files.
        pokemon = _DEFAULT_POKEMON
    elif pokemon_file is not None:
        if pokemon_hex is not None:
            raise ValueError("configure only one of pokemon_file and pokemon_hex")
        pokemon_path = Path(str(pokemon_file))
        if not pokemon_path.is_absolute():
            pokemon_path = (
                Path.cwd() / pokemon_path
                if pokemon_argument is not None
                else config_dir / pokemon_path
            )
        pokemon = pokemon_path.read_bytes()
    elif pokemon_hex is not None:
        pokemon = _hex_setting(pokemon_hex, "pokemon_hex", 344)
    else:
        raise ValueError("pokemon_file or pokemon_hex is required unless echo mode is enabled")

    replay_value = config.get("legacy_replay_file")
    if replay_value is None:
        raise ValueError("legacy_replay_file is required for trace and trade")
    replay_path = Path(str(replay_value))
    if not replay_path.is_absolute():
        replay_path = config_dir / replay_path
    legacy_replay = replay_path.read_bytes()

    receive_argument = getattr(args, "receive_file", None)
    receive_value = receive_argument or config.get("receive_file")
    receive_file: Path | None = None
    if receive_value is not None:
        receive_file = Path(str(receive_value))
        if not receive_file.is_absolute():
            receive_file = (
                Path.cwd() / receive_file
                if receive_argument is not None
                else config_dir / receive_file
            )

    clock_deltas_raw = choose("confirmation_clock_deltas", (3, 7, 1, 3))
    if not isinstance(clock_deltas_raw, (list, tuple)) or len(clock_deltas_raw) != 4:
        raise ValueError("confirmation_clock_deltas must contain exactly four integers")
    clock_deltas = tuple(int(value) for value in clock_deltas_raw)

    return TradeSettings(
        pokemon=pokemon,
        client_identity=_hex_setting(
            choose("client_identity", _DEFAULT_CLIENT_IDENTITY.hex()),
            "client_identity",
            6,
        ),
        host_identity=_hex_setting(
            choose("host_identity", _DEFAULT_HOST_IDENTITY.hex()),
            "host_identity",
            6,
        ),
        history_key=_hex_setting(
            choose("history_key", None),
            "history_key",
            64,
        ),
        legacy_replay=legacy_replay,
        receive_file=receive_file,
        overwrite_receive=(
            True
            if getattr(args, "overwrite_receive", False)
            else _bool_setting(
                config.get("overwrite_receive", False),
                "overwrite_receive",
            )
        ),
        echo=echo,
        clone_species=clone_species_id,
        marker_delay=float(choose("marker_delay", 0.16)),
        retransmit_interval=float(choose("retransmit_interval", 0.1)),
        confirmation_clock_deltas=clock_deltas,  # type: ignore[arg-type]
        initial_trade_delta=int(choose("initial_trade_delta", 5)),
        selection_rpc_delta=int(choose("selection_rpc_delta", 3)),
        selection_duplicate_delta=int(choose("selection_duplicate_delta", 2)),
        selection_offer_delta=int(choose("selection_offer_delta", 5)),
        selection_hash_delta=int(choose("selection_hash_delta", 5)),
        selection_final_delta=int(choose("selection_final_delta", 9)),
        confirmation_initial_delta=int(choose("confirmation_initial_delta", 5)),
        hash_delta_normal=int(choose("hash_delta_normal", 5)),
        hash_delta_stable=int(choose("hash_delta_stable", 7)),
        hash_delta_final_stage=int(choose("hash_delta_final_stage", 9)),
    )


def _add_trade_arguments(parser: argparse.ArgumentParser) -> None:
    parser.add_argument("--name")
    parser.add_argument("--duration", type=float)
    parser.add_argument("--pokemon", type=Path, help="344-byte PK8 file")
    parser.add_argument("--receive-file", type=Path, help="save the received 344-byte PK8")
    parser.add_argument("--overwrite-receive", action="store_true")
    parser.add_argument(
        "--echo",
        action=argparse.BooleanOptionalAction,
        default=None,
        help="offer the peer's latest PK8 back unchanged",
    )
    parser.add_argument(
        "--clone-species",
        type=int,
        help="copy the peer PK8 but replace its species before checksumming/encrypting",
    )
    parser.add_argument("--client-identity")
    parser.add_argument("--host-identity")
    parser.add_argument("--history-key")
    parser.add_argument("--marker-delay", type=float)
    parser.add_argument("--retransmit-interval", type=float)
    parser.add_argument("--confirmation-clock-deltas", type=int, nargs=4)
    for option in (
        "initial-trade-delta",
        "selection-rpc-delta",
        "selection-duplicate-delta",
        "selection-offer-delta",
        "selection-hash-delta",
        "selection-final-delta",
        "confirmation-initial-delta",
        "hash-delta-normal",
        "hash-delta-stable",
        "hash-delta-final-stage",
    ):
        parser.add_argument(f"--{option}", type=int)


def _parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="sword-link", description="Standalone Sword/Shield Pia LAN client")
    parser.add_argument("--config", type=Path)
    parser.add_argument("--bind-ip")
    parser.add_argument("--broadcast")
    parser.add_argument("--timeout", type=float)
    sub = parser.add_subparsers(dest="command", required=True)
    sub.add_parser("discover")
    join_parser = sub.add_parser("join")
    join_parser.add_argument("--name")
    join_parser.add_argument("--history-key")
    trace_parser = sub.add_parser("trace")
    _add_trade_arguments(trace_parser)
    trade_parser = sub.add_parser("trade")
    _add_trade_arguments(trade_parser)
    return parser


def main() -> None:
    args = _parser().parse_args()
    try:
        config, config_dir = load_trade_config(args.config)
        bind_ip = args.bind_ip or config.get("bind_ip")
        broadcast = args.broadcast or config.get("broadcast")
        if not isinstance(bind_ip, str) or not bind_ip:
            raise ValueError("bind_ip is required in the command or config")
        if not isinstance(broadcast, str) or not broadcast:
            raise ValueError("broadcast is required in the command or config")
        timeout = float(
            args.timeout if args.timeout is not None else config.get("timeout", 8.0)
        )
        name = getattr(args, "name", None) or config.get("name", "SwordLink")
        if not isinstance(name, str) or not name:
            raise ValueError("name must be a non-empty string")

        settings: TradeSettings | None = None
        duration = 0.0
        if args.command in ("trace", "trade"):
            settings = _trade_settings_from_args(args, config, config_dir)
            duration = float(
                args.duration
                if args.duration is not None
                else config.get("duration", 80.0)
            )
            if duration <= 0:
                raise ValueError("duration must be positive")

        session = discover(bind_ip, broadcast, timeout)
        if args.command == "discover":
            result = {
                "network_id": f"{session.network_id:08x}",
                "host": f"{session.host_ip}:{session.host_port}",
                "host_constant_id": f"{session.host_constant_id:016x}",
                "host_variable_id": f"{session.host_variable_id:08x}",
                "session_key": session.session_key.hex(),
            }
        elif args.command == "join":
            history_value = args.history_key or config.get("history_key")
            history_key = _hex_setting(history_value, "history_key", 64)
            result = asdict(
                join(
                    session,
                    bind_ip,
                    broadcast,
                    name,
                    timeout,
                    history_key=history_key,
                )
            )
        else:
            assert settings is not None
            connection = join(
                session,
                bind_ip,
                broadcast,
                name,
                timeout,
                keep_open=True,
                history_key=settings.history_key,
            )
            assert isinstance(connection, SwordConnection)
            try:
                result = trace_initial_sync(connection, duration, settings)
            finally:
                connection.close()
        print(json.dumps(result, indent=2))
    except (OSError, TimeoutError, RuntimeError, ValueError) as exc:
        raise SystemExit(f"error: {exc}") from exc


if __name__ == "__main__":
    main()
