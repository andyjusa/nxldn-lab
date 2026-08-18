from __future__ import annotations

import argparse
from dataclasses import asdict, dataclass
import hashlib
import json
from pathlib import Path
import secrets
import socket
import struct
import subprocess
import sys

from .cli import _payloads_from_pcap
from .crypto import aes_ctr_crypt, derive_ldn_advertise_key, load_prod_keys
from .frames import parse_action_frame
from . import openwrt


LOCAL_COMMUNICATION_ID = 0x010051F0207B2000
SCENE_ID = 1
APPLICATION_VERSION = 2
DEFAULT_CHANNEL = 6
MAX_PARTICIPANTS = 2
LDN_PASSWORD = b"ABCDEFGHIJKLMNOPQRSTUVWXYZ"
CLTP_CHUNK_SIZE = 536
MAX_CLTP_PAYLOAD = 64 * 1024 * 1024
PUBLIC_HOST_ROOT = "/mnt/sda1/nxldn/LDN-TL-LTD"
REMOTE_KEY_DIR = "/tmp/nxldn-secrets"
REMOTE_KEY_UPLOAD = f"{REMOTE_KEY_DIR}/prod.keys.upload"
REMOTE_KEY_PATH = f"{REMOTE_KEY_DIR}/prod.keys"


_PREPARE_HOST_KEY = rf"""
set -eu
mkdir -p {REMOTE_KEY_DIR}
chmod 0700 {REMOTE_KEY_DIR}
rm -f {REMOTE_KEY_UPLOAD} {REMOTE_KEY_PATH}
""".lstrip()


_COMMIT_HOST_KEY = rf"""
set -eu
test -f {REMOTE_KEY_UPLOAD}
chmod 0600 {REMOTE_KEY_UPLOAD}
mv {REMOTE_KEY_UPLOAD} {REMOTE_KEY_PATH}
""".lstrip()


_PREPARE_PUBLIC_HOST_RUNTIME = rf"""
set -eu
host_root={PUBLIC_HOST_ROOT!r}
test -d "$host_root/ldn" || {{ echo 'public LDN package is missing from USB storage' >&2; exit 1; }}
test -d "$host_root/netlink" || {{ echo 'public python-netlink package is missing from USB storage' >&2; exit 1; }}
command -v opkg >/dev/null 2>&1 || {{ echo 'this tested runtime installer requires opkg' >&2; exit 1; }}

updated=0
update_packages() {{
    if [ "$updated" -eq 0 ]; then
        waited=0
        until ip route | grep -q '^default ' && ping -c 1 -W 1 1.1.1.1 >/dev/null 2>&1; do
            waited=$((waited + 1))
            if [ "$waited" -ge 12 ]; then
                echo 'router uplink did not become ready within 60 seconds' >&2
                exit 1
            fi
            sleep 5
        done
        opkg update
        updated=1
    fi
}}
if [ ! -c /dev/net/tun ]; then
    update_packages
    opkg install kmod-tun
fi
if [ ! -x /tmp/usr/bin/python3 ]; then
    update_packages
    opkg install --dest ram python3 python3-trio python3-cryptodome
fi

export PATH="/tmp/usr/bin:$PATH"
export LD_LIBRARY_PATH="/tmp/usr/lib:/usr/lib:/lib"
export PYTHONPATH="/tmp/usr/lib/python3.10/site-packages:/tmp/usr/lib/python3.10:$host_root"
/tmp/usr/bin/python3 -c 'import Crypto, netlink, trio, ldn'
echo 'Public LDN RAM runtime is ready.'
""".lstrip()


_RUN_PUBLIC_HOST = rf"""
set -eu
channel="$1"
phy="$2"
duration="$3"
host_root={PUBLIC_HOST_ROOT!r}
key_path={REMOTE_KEY_PATH!r}
repeater_stopped=0

cleanup() {{
    wifi up >/dev/null 2>&1 || true
    if [ "$repeater_stopped" -eq 1 ]; then
        /etc/init.d/repeater restart >/dev/null 2>&1 || true
    fi
    rm -f {REMOTE_KEY_UPLOAD} "$key_path"
    rmdir {REMOTE_KEY_DIR} 2>/dev/null || true
}}
trap cleanup EXIT
trap 'exit 129' HUP
trap 'exit 130' INT
trap 'exit 143' TERM

test -r "$key_path" || {{ echo 'temporary prod.keys is missing' >&2; exit 1; }}
test -f "$host_root/examples/host.py" || {{ echo 'public LDN host is missing from USB storage' >&2; exit 1; }}
test -d "$host_root/ldn" || {{ echo 'public LDN package is missing from USB storage' >&2; exit 1; }}
test -d "$host_root/netlink" || {{ echo 'public python-netlink package is missing from USB storage' >&2; exit 1; }}
test -x /tmp/usr/bin/python3 || {{ echo 'RAM Python runtime is missing; reinstall it after the router reboot' >&2; exit 1; }}
test -c /dev/net/tun || {{ echo '/dev/net/tun is unavailable' >&2; exit 1; }}

if [ -x /etc/init.d/repeater ]; then
    /etc/init.d/repeater stop
    repeater_stopped=1
    sleep 3
fi
wifi down >/dev/null 2>&1 || true
waited=0
while iw dev wlan0 info >/dev/null 2>&1; do
    waited=$((waited + 1))
    if [ "$waited" -ge 15 ]; then
        echo 'wlan0 did not stop; refusing to start a competing AP' >&2
        exit 1
    fi
    sleep 1
done

export PATH="/tmp/usr/bin:$PATH"
export LD_LIBRARY_PATH="/tmp/usr/lib:/usr/lib:/lib"
export PYTHONPATH="/tmp/usr/lib/python3.10/site-packages:/tmp/usr/lib/python3.10:$host_root"
export NXLDN_PROD_KEYS="$key_path"
export NXLDN_CHANNEL="$channel"
export NXLDN_PHY="$phy"
export NXLDN_MONITOR_PHY="$phy"
cd "$host_root"

if [ "$duration" -eq 0 ]; then
    /tmp/usr/bin/python3 examples/host.py
else
    {{ sleep "$duration"; printf '\n'; }} | /tmp/usr/bin/python3 examples/host.py
fi
""".lstrip()


def _host_duration(value: str) -> int:
    duration = int(value)
    if not 0 <= duration <= 3600:
        raise argparse.ArgumentTypeError("duration must be between 0 and 3600 seconds")
    return duration


@dataclass(frozen=True)
class TomodachiProfile:
    local_communication_id: str = f"{LOCAL_COMMUNICATION_ID:016x}"
    scene_id: int = SCENE_ID
    application_version: int = APPLICATION_VERSION
    default_channel: int = DEFAULT_CHANNEL
    maximum_participants: int = MAX_PARTICIPANTS
    ldn_password_ascii: str = LDN_PASSWORD.decode("ascii")
    transport: str = "CLTP over the LDN IPv4/TCP transport"


@dataclass(frozen=True)
class CltpSupply:
    payload: bytes


class CltpDecoder:
    """Incremental decoder for the null-terminated CLTP control framing."""

    def __init__(self, *, max_payload: int = MAX_CLTP_PAYLOAD) -> None:
        self._buffer = bytearray()
        self._expected_payload: int | None = None
        self._max_payload = max_payload

    def feed(self, data: bytes) -> list[CltpSupply | str]:
        self._buffer.extend(data)
        messages: list[CltpSupply | str] = []
        while True:
            if self._expected_payload is not None:
                needed = self._expected_payload + 1
                if len(self._buffer) < needed:
                    break
                payload = bytes(self._buffer[: self._expected_payload])
                terminator = self._buffer[self._expected_payload]
                del self._buffer[:needed]
                self._expected_payload = None
                if terminator != 0:
                    raise ValueError("CLTP payload is not null terminated")
                messages.append(CltpSupply(payload))
                continue

            terminator = self._buffer.find(0)
            if terminator < 0:
                break
            raw_control = bytes(self._buffer[:terminator])
            del self._buffer[: terminator + 1]
            try:
                control = raw_control.decode("ascii")
            except UnicodeDecodeError as exc:
                raise ValueError("CLTP control message is not ASCII") from exc
            if control in {"CLTP ACCEPT", "CLTP REJECT"}:
                messages.append(control)
                continue
            prefix = "CLTP SUPPLY 0x"
            if not control.startswith(prefix):
                raise ValueError(f"unknown CLTP control message: {control!r}")
            try:
                encoded_size = int(control[len(prefix) :], 16)
            except ValueError as exc:
                raise ValueError("CLTP SUPPLY contains an invalid hexadecimal size") from exc
            if encoded_size < 1:
                raise ValueError("CLTP SUPPLY size must include its terminator")
            payload_size = encoded_size - 1
            if payload_size > self._max_payload:
                raise ValueError(f"CLTP payload exceeds the {self._max_payload}-byte limit")
            self._expected_payload = payload_size
        return messages

    def finish(self) -> None:
        if self._expected_payload is not None or self._buffer:
            raise ValueError("truncated CLTP stream")


def encode_cltp_supply(payload: bytes) -> bytes:
    if len(payload) > MAX_CLTP_PAYLOAD:
        raise ValueError(f"CLTP payload exceeds the {MAX_CLTP_PAYLOAD}-byte limit")
    return f"CLTP SUPPLY 0x{len(payload) + 1:x}\0".encode("ascii") + payload + b"\0"


def build_host_action(
    *,
    keys: dict[str, bytes],
    source_mac: bytes,
    name: bytes,
    ssid: bytes,
    server_random: bytes,
    nonce: bytes,
    challenge: int,
    network_number: int = 42,
) -> bytes:
    if len(source_mac) != 6 or len(ssid) != 16 or len(server_random) != 16 or len(nonce) != 4:
        raise ValueError("invalid fixed-size host parameter")
    if not 1 <= network_number <= 127:
        raise ValueError("network number must be between 1 and 127")
    if not 0 <= challenge <= 0xFFFFFFFFFFFFFFFF:
        raise ValueError("challenge must fit in an unsigned 64-bit integer")
    if len(name) > 32:
        raise ValueError("participant name is longer than 32 bytes")

    network_id = struct.pack(">Q2xH4x16s", LOCAL_COMMUNICATION_ID, SCENE_ID, ssid)
    plaintext = bytearray(0x500)
    plaintext[0:16] = server_random
    plaintext[0x10:0x12] = (1).to_bytes(2, "big")
    plaintext[0x14:0x16] = ((2 << 10) | DEFAULT_CHANNEL).to_bytes(2, "big")
    plaintext[0x16] = MAX_PARTICIPANTS
    plaintext[0x17] = 1
    node = 0x18
    plaintext[node : node + 4] = socket.inet_aton(f"169.254.{network_number}.1")
    plaintext[node + 4 : node + 10] = source_mac
    plaintext[node + 0x0A] = 1
    plaintext[node + 0x0B] = 1
    plaintext[node + 0x0C : node + 0x0C + len(name)] = name
    plaintext[node + 0x2C : node + 0x2E] = APPLICATION_VERSION.to_bytes(2, "big")
    plaintext[-8:] = challenge.to_bytes(8, "big")

    header = network_id + bytes([4, 2]) + len(plaintext).to_bytes(2, "big") + nonce
    integrity = hashlib.sha256(header + bytes(32) + plaintext).digest()
    key = derive_ldn_advertise_key(keys, network_id)
    ciphertext = aes_ctr_crypt(key, nonce, integrity + plaintext)
    action_payload = b"\x7f\x00\x22\xaa\x04\x00\x01\x01" + bytes(4) + header + ciphertext
    wlan_header = b"\xd0\x00\x00\x00" + b"\xff" * 6 + source_mac + b"\xff" * 6 + bytes(2)
    return wlan_header + action_payload


def write_raw_80211_pcap(path: Path, packet: bytes) -> None:
    global_header = struct.pack("<IHHIIII", 0xA1B2C3D4, 2, 4, 0, 0, 65535, 105)
    packet_header = struct.pack("<IIII", 0, 0, len(packet), len(packet))
    path.write_bytes(global_header + packet_header + packet)


def inspect_capture(path: Path) -> dict[str, object]:
    matches: dict[tuple[str, str], dict[str, object]] = {}
    all_ldn = 0
    for frame_number, transmitter, payload in _payloads_from_pcap(path):
        all_ldn += 1
        frame = parse_action_frame(payload)
        if frame.local_communication_id != f"{LOCAL_COMMUNICATION_ID:016x}":
            continue
        key = (transmitter, frame.session_id)
        entry = matches.setdefault(
            key,
            {
                "transmitter": transmitter,
                "session_id": frame.session_id,
                "scene_id": int(frame.scene_id, 16),
                "first_frame": frame_number,
                "packet_count": 0,
            },
        )
        entry["packet_count"] = int(entry["packet_count"]) + 1
    networks = list(matches.values())
    return {
        "capture": str(path),
        "profile": asdict(TomodachiProfile()),
        "valid_ldn_action_frames": all_ldn,
        "tomodachi_action_frames": sum(int(item["packet_count"]) for item in networks),
        "tomodachi_networks": networks,
        "detected": bool(networks),
    }


def print_profile(_args: argparse.Namespace) -> int:
    print(json.dumps(asdict(TomodachiProfile()), indent=2))
    return 0


def inspect(args: argparse.Namespace) -> int:
    result = inspect_capture(args.capture.expanduser().resolve())
    print(json.dumps(result, indent=2))
    return 0 if result["detected"] else 2


def capture(args: argparse.Namespace) -> int:
    router_args = argparse.Namespace(
        target=args.target,
        port=args.port,
        connect_timeout=args.connect_timeout,
        identity=args.identity,
        phy=args.phy,
        output=args.output,
        channel=args.channel,
        duration=args.duration,
        interface=args.interface,
        hop=args.hop,
    )
    openwrt.capture(router_args)
    result = inspect_capture(args.output.expanduser().resolve())
    print(json.dumps(result, indent=2))
    if not result["detected"]:
        print("No Tomodachi LDN ActionFrame was detected; the capture was retained.", file=sys.stderr)
        return 2
    return 0


def prepare_runtime(args: argparse.Namespace) -> int:
    router_args = argparse.Namespace(
        target=args.target,
        port=args.port,
        connect_timeout=args.connect_timeout,
        identity=args.identity,
    )
    openwrt._ssh(router_args, _PREPARE_PUBLIC_HOST_RUNTIME)
    return 0


def host(args: argparse.Namespace) -> int:
    prod_keys = args.prod_keys.expanduser().resolve()
    load_prod_keys(prod_keys)
    router_args = argparse.Namespace(
        target=args.target,
        port=args.port,
        connect_timeout=args.connect_timeout,
        identity=args.identity,
    )
    openwrt._ssh(router_args, _PREPARE_HOST_KEY)
    try:
        openwrt._scp(router_args, prod_keys, REMOTE_KEY_UPLOAD)
        openwrt._ssh(router_args, _COMMIT_HOST_KEY)
        openwrt._ssh_interactive(router_args, _RUN_PUBLIC_HOST, args.channel, args.phy, args.duration)
    except BaseException:
        try:
            openwrt._ssh(router_args, f"rm -f {REMOTE_KEY_UPLOAD} {REMOTE_KEY_PATH}")
        except (OSError, subprocess.CalledProcessError):
            pass
        raise
    return 0


def cltp_pack(args: argparse.Namespace) -> int:
    source = args.input.expanduser().resolve()
    output = args.output.expanduser().resolve()
    if output.exists():
        raise RuntimeError(f"refusing to overwrite {output}")
    payload = source.read_bytes()
    output.parent.mkdir(parents=True, exist_ok=True)
    output.write_bytes(encode_cltp_supply(payload))
    print(json.dumps({"input": str(source), "output": str(output), "payload_size": len(payload)}, indent=2))
    return 0


def cltp_inspect(args: argparse.Namespace) -> int:
    source = args.input.expanduser().resolve()
    decoder = CltpDecoder()
    messages = decoder.feed(source.read_bytes())
    decoder.finish()
    result = []
    for message in messages:
        if isinstance(message, str):
            result.append({"control": message})
        else:
            result.append({"type": "CLTP SUPPLY", "payload_size": len(message.payload)})
    print(json.dumps({"input": str(source), "messages": result}, indent=2))
    return 0


def host_fixture(args: argparse.Namespace) -> int:
    output = args.output.expanduser().resolve()
    if output.exists():
        raise RuntimeError(f"refusing to overwrite {output}")
    keys = load_prod_keys(args.prod_keys.expanduser().resolve())
    packet = build_host_action(
        keys=keys,
        source_mac=bytes.fromhex(args.source_mac.replace(":", "")),
        name=args.name.encode("utf-8"),
        ssid=secrets.token_bytes(16),
        server_random=secrets.token_bytes(16),
        nonce=secrets.token_bytes(4),
        challenge=secrets.randbits(64),
    )
    output.parent.mkdir(parents=True, exist_ok=True)
    write_raw_80211_pcap(output, packet)
    print(json.dumps({"output": str(output), "source_mac": args.source_mac, "name": args.name}))
    return 0


def _parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="tomodachi-link",
        description="Tomodachi Life: Living the Dream LDN capture and CLTP test tools",
    )
    subparsers = parser.add_subparsers(dest="command", required=True)

    profile_parser = subparsers.add_parser("profile", help="print the researched LDN profile")
    profile_parser.set_defaults(handler=print_profile)

    inspect_parser = subparsers.add_parser("inspect", help="detect Tomodachi LDN ActionFrames in a capture")
    inspect_parser.add_argument("capture", type=Path)
    inspect_parser.set_defaults(handler=inspect)

    capture_parser = subparsers.add_parser("capture", help="capture from OpenWrt and immediately detect the game")
    capture_parser.add_argument("output", type=Path)
    capture_parser.add_argument("--target", type=openwrt._target, default="root@192.168.8.1")
    capture_parser.add_argument("--port", type=openwrt._positive_int, default=22)
    capture_parser.add_argument("--connect-timeout", type=openwrt._positive_int, default=5)
    capture_parser.add_argument("--identity", type=Path, default=Path("private/router_id_ed25519"))
    capture_parser.add_argument("--phy", type=openwrt._checked_name, default="phy0")
    capture_parser.add_argument("--interface", type=openwrt._checked_name, default="mon0")
    capture_parser.add_argument("--channel", type=openwrt._channel, default=DEFAULT_CHANNEL)
    capture_parser.add_argument("--hop", action="store_true", help="scan all 2.4 GHz channels during discovery")
    capture_parser.add_argument("--duration", type=openwrt._duration, default=90)
    capture_parser.set_defaults(handler=capture)

    runtime_parser = subparsers.add_parser(
        "prepare-runtime",
        help="install the public host's volatile Python dependencies to router RAM",
    )
    runtime_parser.add_argument("--target", type=openwrt._target, default="root@192.168.8.1")
    runtime_parser.add_argument("--port", type=openwrt._positive_int, default=22)
    runtime_parser.add_argument("--connect-timeout", type=openwrt._positive_int, default=5)
    runtime_parser.add_argument("--identity", type=Path, default=Path("private/router_id_ed25519"))
    runtime_parser.set_defaults(handler=prepare_runtime)

    host_parser = subparsers.add_parser("host", help="run the patched public LDN host on OpenWrt")
    host_parser.add_argument("--prod-keys", type=Path, required=True)
    host_parser.add_argument("--target", type=openwrt._target, default="root@192.168.8.1")
    host_parser.add_argument("--port", type=openwrt._positive_int, default=22)
    host_parser.add_argument("--connect-timeout", type=openwrt._positive_int, default=5)
    host_parser.add_argument("--identity", type=Path, default=Path("private/router_id_ed25519"))
    host_parser.add_argument("--phy", type=openwrt._checked_name, default="phy0")
    host_parser.add_argument("--channel", type=openwrt._channel, default=DEFAULT_CHANNEL)
    host_parser.add_argument(
        "--duration",
        type=_host_duration,
        default=0,
        help="stop automatically after N seconds; omit to stop with Enter",
    )
    host_parser.set_defaults(handler=host)

    pack_parser = subparsers.add_parser("cltp-pack", help="wrap an authorized payload in a CLTP SUPPLY stream")
    pack_parser.add_argument("input", type=Path)
    pack_parser.add_argument("output", type=Path)
    pack_parser.set_defaults(handler=cltp_pack)

    cltp_parser = subparsers.add_parser("cltp-inspect", help="validate CLTP control and payload framing")
    cltp_parser.add_argument("input", type=Path)
    cltp_parser.set_defaults(handler=cltp_inspect)

    fixture_parser = subparsers.add_parser("host-fixture", help="build an encrypted Tomodachi host advertisement PCAP")
    fixture_parser.add_argument("output", type=Path)
    fixture_parser.add_argument("--prod-keys", type=Path, required=True)
    fixture_parser.add_argument("--source-mac", default="94:83:c4:87:66:02")
    fixture_parser.add_argument("--name", default="Codex")
    fixture_parser.set_defaults(handler=host_fixture)
    return parser


def main() -> None:
    parser = _parser()
    args = parser.parse_args()
    try:
        raise SystemExit(args.handler(args))
    except (OSError, RuntimeError, ValueError, subprocess.CalledProcessError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        raise SystemExit(1) from exc


if __name__ == "__main__":
    main()
