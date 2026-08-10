from __future__ import annotations

import argparse
from collections import Counter
import hashlib
import json
from pathlib import Path
import select
import shutil
import socket
import subprocess
import sys
import time

from .crypto import derive_data_key, derive_pia_lan_session_key, derive_pia_ldn_session_key
from .frames import parse_action_frame, serialise
from .pia import decrypt_pia_lan_packet, parse_pia_packet, serialise_pia
from .reliable import ReliableReassembler
from .trade import decode_pokemon_trade


def _hex_bytes(value: str, expected_size: int | None = None) -> bytes:
    try:
        result = bytes.fromhex(value)
    except ValueError as exc:
        raise argparse.ArgumentTypeError("expected hexadecimal bytes") from exc
    if expected_size is not None and len(result) != expected_size:
        raise argparse.ArgumentTypeError(f"expected exactly {expected_size} bytes")
    return result


def _payloads_from_pcap(path: Path) -> list[tuple[int, str, bytes]]:
    tshark = shutil.which("tshark")
    if tshark is None:
        raise RuntimeError("tshark is required to read PCAP files")
    command = [
        tshark,
        "-r",
        str(path),
        "-Y",
        "wlan.fcs.status == 2 && wlan.fixed.category_code == 127 && data.data",
        "-T",
        "fields",
        "-e",
        "frame.number",
        "-e",
        "wlan.sa",
        "-e",
        "data.data",
    ]
    completed = subprocess.run(command, check=True, capture_output=True, text=True)
    found: list[tuple[int, str, bytes]] = []
    for line in completed.stdout.splitlines():
        columns = line.split("\t")
        if len(columns) != 3:
            continue
        try:
            payload = bytes.fromhex(columns[2])
            parse_action_frame(payload)
        except ValueError:
            continue
        found.append((int(columns[0]), columns[1], payload))
    return found


def inspect_pcap(args: argparse.Namespace) -> int:
    payloads = _payloads_from_pcap(args.capture)
    unique: dict[tuple[str, str, str], dict[str, object]] = {}
    for frame_number, transmitter, payload in payloads:
        frame = parse_action_frame(payload)
        key = (transmitter, frame.scene_id, frame.session_id)
        if key not in unique:
            entry = serialise(frame)
            entry["transmitter"] = transmitter
            entry["first_frame"] = frame_number
            entry["packet_count"] = 0
            unique[key] = entry
        unique[key]["packet_count"] = int(unique[key]["packet_count"]) + 1
    print(json.dumps({"valid_packets": len(payloads), "networks": list(unique.values())}, indent=2))
    return 0


def decrypt_pcap(args: argparse.Namespace) -> int:
    payloads = _payloads_from_pcap(args.capture)
    if not payloads:
        raise RuntimeError("no valid legacy NX LDN ActionFrames found")
    selected = None
    for frame_number, transmitter, payload in payloads:
        frame = parse_action_frame(payload)
        if args.session_id is None or frame.session_id == args.session_id.lower():
            selected = (frame_number, transmitter, frame)
            break
    if selected is None:
        raise RuntimeError("requested session ID was not found")
    frame_number, transmitter, frame = selected
    network = frame.decrypt(action_kek=args.action_kek, action_key=args.action_key)
    result: dict[str, object] = {
        "frame_number": frame_number,
        "transmitter": transmitter,
        "action": serialise(frame),
        "network_info": serialise(network),
    }
    if args.data_kek is not None and args.passphrase is not None:
        data_key = derive_data_key(args.data_kek, bytes.fromhex(network.server_random), args.passphrase)
        result["static_ccmp_key"] = data_key.hex()
    print(json.dumps(result, indent=2))
    return 0


def _udp_payloads_from_pcap(path: Path) -> list[dict[str, object]]:
    tshark = shutil.which("tshark")
    if tshark is None:
        raise RuntimeError("tshark is required to read PCAP files")
    command = [
        tshark,
        "-r",
        str(path),
        "-Y",
        "udp && data.data",
        "-T",
        "fields",
        "-e",
        "frame.number",
        "-e",
        "frame.time_relative",
        "-e",
        "ip.src",
        "-e",
        "ip.dst",
        "-e",
        "udp.srcport",
        "-e",
        "udp.dstport",
        "-e",
        "data.data",
    ]
    completed = subprocess.run(command, check=True, capture_output=True, text=True)
    packets: list[dict[str, object]] = []
    for line in completed.stdout.splitlines():
        columns = line.split("\t")
        if len(columns) != 7 or not columns[2] or not columns[3]:
            continue
        try:
            raw = bytes.fromhex(columns[6])
            pia = parse_pia_packet(raw)
        except ValueError:
            continue
        packets.append(
            {
                "frame": int(columns[0]),
                "time": float(columns[1]),
                "source_ip": columns[2],
                "destination_ip": columns[3],
                "source_port": int(columns[4]),
                "destination_port": int(columns[5]),
                "size": len(raw),
                "pia": pia,
            }
        )
    return packets


def _is_broadcast(address: str) -> bool:
    return address == "255.255.255.255" or address.endswith(".255")


def inspect_pia_pcap(args: argparse.Namespace) -> int:
    packets = _udp_payloads_from_pcap(args.capture)
    peers: dict[str, dict[str, object]] = {}
    flows: dict[tuple[tuple[str, int], tuple[str, int]], dict[str, object]] = {}
    plaintext_messages: list[dict[str, object]] = []
    for item in packets:
        source = (str(item["source_ip"]), int(item["source_port"]))
        destination = (str(item["destination_ip"]), int(item["destination_port"]))
        pia = item["pia"]
        peer = peers.setdefault(
            source[0],
            {"ip": source[0], "packet_count": 0, "encrypted_packets": 0, "header_versions": set(), "ports": set()},
        )
        peer["packet_count"] = int(peer["packet_count"]) + 1
        peer["encrypted_packets"] = int(peer["encrypted_packets"]) + int(pia.encrypted)
        peer["header_versions"].add(pia.header_version)
        peer["ports"].add(source[1])

        key = tuple(sorted((source, destination)))
        flow = flows.setdefault(
            key,
            {
                "endpoints": [f"{key[0][0]}:{key[0][1]}", f"{key[1][0]}:{key[1][1]}"],
                "packet_count": 0,
                "byte_count": 0,
                "directions": set(),
                "broadcast": _is_broadcast(source[0]) or _is_broadcast(destination[0]),
                "first_frame": item["frame"],
                "last_frame": item["frame"],
            },
        )
        flow["packet_count"] = int(flow["packet_count"]) + 1
        flow["byte_count"] = int(flow["byte_count"]) + int(item["size"])
        flow["directions"].add(source)
        flow["last_frame"] = item["frame"]
        serialised_messages = serialise_pia(pia)["messages"]
        for message_index, _message in enumerate(pia.messages):
            plaintext_messages.append(
                {
                    "frame": item["frame"],
                    "source": f"{source[0]}:{source[1]}",
                    "destination": f"{destination[0]}:{destination[1]}",
                    **serialised_messages[message_index],
                }
            )

    serialised_peers = []
    for peer in peers.values():
        peer["header_versions"] = sorted(peer["header_versions"])
        peer["ports"] = sorted(peer["ports"])
        serialised_peers.append(peer)
    serialised_flows = []
    likely_sessions = []
    for flow in flows.values():
        flow["direction_count"] = len(flow.pop("directions"))
        serialised_flows.append(flow)
        if not flow["broadcast"] and flow["direction_count"] == 2:
            likely_sessions.append(flow.copy())
    result = {
        "capture": str(args.capture),
        "pia_packet_count": len(packets),
        "peers": sorted(serialised_peers, key=lambda entry: str(entry["ip"])),
        "likely_sessions": sorted(likely_sessions, key=lambda entry: int(entry["packet_count"]), reverse=True),
        "plaintext_messages": plaintext_messages,
        "flow_count": len(serialised_flows),
    }
    if args.include_flows:
        result["flows"] = sorted(serialised_flows, key=lambda entry: int(entry["packet_count"]), reverse=True)
    print(json.dumps(result, indent=2))
    return 0


def watch_pia(args: argparse.Namespace) -> int:
    sockets: list[socket.socket] = []
    try:
        for port in args.ports:
            listener = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
            listener.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            if hasattr(socket, "SO_REUSEPORT"):
                listener.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEPORT, 1)
            listener.bind((args.bind, port))
            sockets.append(listener)
        deadline = time.monotonic() + args.duration
        seen: set[tuple[str, int, int]] = set()
        while time.monotonic() < deadline:
            timeout = min(0.5, max(0.0, deadline - time.monotonic()))
            readable, _, _ = select.select(sockets, [], [], timeout)
            for listener in readable:
                data, address = listener.recvfrom(65535)
                try:
                    packet = parse_pia_packet(data)
                except ValueError:
                    continue
                key = (address[0], address[1], listener.getsockname()[1])
                if key in seen:
                    continue
                seen.add(key)
                print(
                    json.dumps(
                        {
                            "event": "pia-peer",
                            "peer_ip": address[0],
                            "peer_port": address[1],
                            "local_port": listener.getsockname()[1],
                            "pia": serialise_pia(packet),
                        }
                    ),
                    flush=True,
                )
        print(json.dumps({"event": "finished", "unique_peers": len(seen), "duration": args.duration}), flush=True)
        return 0
    finally:
        for listener in sockets:
            listener.close()


def print_pia_session_key(args: argparse.Namespace) -> int:
    key = derive_pia_ldn_session_key(args.session_param, args.game_key)
    print(
        json.dumps(
            {
                "session_param": f"{args.session_param:08x}",
                "game_key": args.game_key.decode("ascii", errors="replace"),
                "session_key": key.hex(),
            },
            indent=2,
        )
    )
    return 0


def decrypt_pia_lan_capture(args: argparse.Namespace) -> int:
    tshark = shutil.which("tshark")
    if tshark is None:
        raise RuntimeError("tshark is required to read PCAP files")
    command = [
        tshark,
        "-r",
        str(args.capture),
        "-Y",
        "udp && udp.payload",
        "-T",
        "fields",
        "-e",
        "frame.number",
        "-e",
        "frame.time_relative",
        "-e",
        "ip.src",
        "-e",
        "ip.dst",
        "-e",
        "udp.srcport",
        "-e",
        "udp.dstport",
        "-e",
        "udp.payload",
    ]
    completed = subprocess.run(command, check=True, capture_output=True, text=True)
    packets: list[dict[str, object]] = []
    candidates: dict[bytes, dict[str, object]] = {}
    for line in completed.stdout.splitlines():
        columns = line.split("\t")
        if len(columns) != 7 or not columns[2] or not columns[6]:
            continue
        raw = bytes.fromhex(columns[6])
        item = {
            "frame": int(columns[0]),
            "time": float(columns[1]),
            "source_ip": columns[2],
            "destination_ip": columns[3],
            "source_port": int(columns[4]),
            "destination_port": int(columns[5]),
            "raw": raw,
        }
        packets.append(item)
        if 30000 not in (item["source_port"], item["destination_port"]) or not raw or raw[0] != 1:
            continue
        if len(raw) < 5:
            continue
        size = int.from_bytes(raw[1:5], "big")
        session_info = raw[5 : 5 + size]
        if len(session_info) < 0x511:
            continue
        param = session_info[0x4F1:0x511]
        candidates[param] = {
            "browse_reply_frame": item["frame"],
            "browse_reply_source": item["source_ip"],
            "session_key_param": param.hex(),
            "session_key": derive_pia_lan_session_key(param, args.game_key),
        }

    selected: dict[str, object] | None = None
    best_score = 0
    for candidate in candidates.values():
        key = candidate["session_key"]
        score = 0
        for item in packets:
            raw = item["raw"]
            if len(raw) < 5 or raw[:4] != bytes.fromhex("32ab9864") or not raw[4] & 0x80:
                continue
            try:
                decrypt_pia_lan_packet(raw, str(item["source_ip"]), key)
            except ValueError:
                continue
            score += 1
        if score > best_score:
            best_score = score
            selected = candidate
    if selected is None:
        raise RuntimeError(f"none of {len(candidates)} LAN browse replies authenticated a Pia packet")

    key = selected["session_key"]
    authenticated = 0
    failed = 0
    protocol_counts: Counter[tuple[int, int, int]] = Counter()
    messages: list[dict[str, object]] = []
    reliable = ReliableReassembler()
    reliable_application_count = 0
    pokemon_payloads: list[dict[str, object]] = []
    for item in packets:
        raw = item["raw"]
        if len(raw) < 5 or raw[:4] != bytes.fromhex("32ab9864") or not raw[4] & 0x80:
            continue
        try:
            decrypted = decrypt_pia_lan_packet(raw, str(item["source_ip"]), key)
        except ValueError:
            failed += 1
            continue
        authenticated += 1
        for message in decrypted:
            protocol_counts[(message.protocol_type, message.protocol_port, message.message_flags)] += 1
            record: dict[str, object] = {
                "frame": item["frame"],
                "time": item["time"],
                "source_ip": item["source_ip"],
                "protocol_type": message.protocol_type,
                "protocol_port": message.protocol_port,
                "message_flags": message.message_flags,
                "payload_size": len(message.payload),
                "payload_head": message.payload[:32].hex(),
                "payload_sha256": hashlib.sha256(message.payload).hexdigest(),
            }
            if args.include_payloads:
                record["payload"] = message.payload.hex()
            messages.append(record)
            application = reliable.feed(str(item["source_ip"]), message)
            if application is None:
                continue
            reliable_application_count += 1
            # Sword/Shield prefixes its protobuf holder with a four-byte
            # gflnet message identifier. Do not emit the private PK8 bytes.
            try:
                pokemon = decode_pokemon_trade(application.payload[4:])
            except ValueError:
                continue
            pokemon_payloads.append(
                {
                    "frame": item["frame"],
                    "time": item["time"],
                    "source_ip": application.source_ip,
                    "protocol_port": application.protocol_port,
                    "gflnet_message_id": application.payload[:4].hex(),
                    "serialized_size": len(pokemon),
                    "sha256": hashlib.sha256(pokemon).hexdigest(),
                }
            )
    result = {
        "capture": str(args.capture),
        "browse_reply_candidates": len(candidates),
        "selected": {
            **selected,
            "session_key": key.hex(),
        },
        "authenticated_packets": authenticated,
        "failed_encrypted_packets": failed,
        "message_count": len(messages),
        "reliable_application_count": reliable_application_count,
        "pokemon_payloads": pokemon_payloads,
        "protocols": [
            {
                "protocol_type": protocol_type,
                "protocol_port": protocol_port,
                "message_flags": flags,
                "count": count,
            }
            for (protocol_type, protocol_port, flags), count in protocol_counts.most_common()
        ],
        "messages": messages,
    }
    print(json.dumps(result, indent=2))
    return 0


def _parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="nxldn", description="Inspect and decrypt legacy Nintendo Switch LDN captures")
    subparsers = parser.add_subparsers(dest="command", required=True)

    inspect = subparsers.add_parser("inspect", help="list legacy NX LDN networks in a capture")
    inspect.add_argument("capture", type=Path)
    inspect.set_defaults(handler=inspect_pcap)

    decrypt = subparsers.add_parser("decrypt", help="decrypt one ActionFrame and optionally derive its static CCMP key")
    decrypt.add_argument("capture", type=Path)
    decrypt.add_argument("--session-id")
    key_group = decrypt.add_mutually_exclusive_group(required=True)
    key_group.add_argument("--action-kek", type=lambda value: _hex_bytes(value, 16))
    key_group.add_argument("--action-key", type=lambda value: _hex_bytes(value, 16))
    decrypt.add_argument("--data-kek", type=lambda value: _hex_bytes(value, 16))
    passphrase_group = decrypt.add_mutually_exclusive_group()
    passphrase_group.add_argument("--passphrase", type=lambda value: value.encode())
    passphrase_group.add_argument("--passphrase-hex", dest="passphrase", type=_hex_bytes)
    decrypt.set_defaults(handler=decrypt_pcap)

    pia_inspect = subparsers.add_parser("pia-inspect", help="inspect Pia UDP flows in a PCAP/PCAPNG capture")
    pia_inspect.add_argument("capture", type=Path)
    pia_inspect.add_argument("--include-flows", action="store_true")
    pia_inspect.set_defaults(handler=inspect_pia_pcap)

    pia_watch = subparsers.add_parser("pia-watch", help="receive-only watcher for Sword/Shield Pia LAN traffic")
    pia_watch.add_argument("--bind", default="0.0.0.0")
    pia_watch.add_argument("--duration", type=float, default=30.0)
    pia_watch.add_argument("--ports", type=int, nargs="+", default=[40000, 49152, 49153, 49154, 49155])
    pia_watch.set_defaults(handler=watch_pia)

    pia_key = subparsers.add_parser("pia-session-key", help="derive a Pia 5.x LDN AES session key")
    pia_key.add_argument("session_param", type=lambda value: int(value, 0))
    pia_key.add_argument("--game-key", type=lambda value: value.encode(), default=b"p1frXqxmeCZWFv0X")
    pia_key.set_defaults(handler=print_pia_session_key)

    pia_lan = subparsers.add_parser("pia-lan-decrypt", help="find a Pia 5.x LAN key and decrypt a capture")
    pia_lan.add_argument("capture", type=Path)
    pia_lan.add_argument("--game-key", type=lambda value: value.encode(), default=b"p1frXqxmeCZWFv0X")
    pia_lan.add_argument("--include-payloads", action="store_true")
    pia_lan.set_defaults(handler=decrypt_pia_lan_capture)
    return parser


def main() -> None:
    parser = _parser()
    args = parser.parse_args()
    if (getattr(args, "data_kek", None) is None) != (getattr(args, "passphrase", None) is None):
        parser.error("--data-kek and a passphrase option must be supplied together")
    try:
        raise SystemExit(args.handler(args))
    except (RuntimeError, ValueError, subprocess.CalledProcessError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        raise SystemExit(1) from exc


if __name__ == "__main__":
    main()
