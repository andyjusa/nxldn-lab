from __future__ import annotations

import argparse
from pathlib import Path
import subprocess
import struct

import pytest

from nxldn_lab.tomodachi import (
    APPLICATION_VERSION,
    CLTP_CHUNK_SIZE,
    LOCAL_COMMUNICATION_ID,
    REMOTE_KEY_PATH,
    REMOTE_KEY_UPLOAD,
    _COMMIT_HOST_KEY,
    _PREPARE_HOST_KEY,
    _PREPARE_PUBLIC_HOST_RUNTIME,
    _RUN_PUBLIC_HOST,
    _host_duration,
    CltpDecoder,
    CltpSupply,
    TomodachiProfile,
    _parser,
    encode_cltp_supply,
    build_host_action,
    write_raw_80211_pcap,
    inspect_capture,
    host,
    prepare_runtime,
)
from nxldn_lab.crypto import derive_ldn_advertise_key
from nxldn_lab.cli import _payloads_from_pcap
from nxldn_lab.frames import parse_action_frame


def test_tomodachi_profile_is_stable() -> None:
    profile = TomodachiProfile()
    assert profile.local_communication_id == f"{LOCAL_COMMUNICATION_ID:016x}"
    assert profile.scene_id == 1
    assert profile.application_version == APPLICATION_VERSION == 2
    assert profile.default_channel == 6


@pytest.mark.parametrize("split", [1, 5, 17, CLTP_CHUNK_SIZE])
def test_cltp_supply_incremental_round_trip(split: int) -> None:
    payload = bytes(index % 251 for index in range(1200))
    encoded = encode_cltp_supply(payload)
    decoder = CltpDecoder()
    messages: list[CltpSupply | str] = []
    for offset in range(0, len(encoded), split):
        messages.extend(decoder.feed(encoded[offset : offset + split]))
    decoder.finish()
    assert messages == [CltpSupply(payload)]


def test_cltp_accept_and_reject() -> None:
    decoder = CltpDecoder()
    assert decoder.feed(b"CLTP ACCEPT\0CLTP REJECT\0") == ["CLTP ACCEPT", "CLTP REJECT"]
    decoder.finish()


@pytest.mark.parametrize(
    "data",
    [
        b"CLTP UNKNOWN\0",
        b"CLTP SUPPLY 0x0\0",
        b"CLTP SUPPLY nope\0",
        b"CLTP SUPPLY 0x2\0x!",
    ],
)
def test_cltp_rejects_malformed_stream(data: bytes) -> None:
    decoder = CltpDecoder()
    with pytest.raises(ValueError):
        decoder.feed(data)


def test_cltp_finish_rejects_truncation() -> None:
    decoder = CltpDecoder()
    assert decoder.feed(b"CLTP SUPPLY 0x5\0abc") == []
    with pytest.raises(ValueError, match="truncated"):
        decoder.finish()


def test_tomodachi_capture_parser_defaults() -> None:
    args = _parser().parse_args(["capture", "private/tomodachi.pcap"])
    assert args.target == "root@192.168.8.1"
    assert args.identity.name == "router_id_ed25519"
    assert args.channel == 6
    assert args.duration == 90
    assert args.hop is False


def test_tomodachi_capture_parser_rejects_ssh_option() -> None:
    with pytest.raises(SystemExit):
        _parser().parse_args(["capture", "x.pcap", "--target=-oProxyCommand=id"])


def test_public_host_parser_defaults() -> None:
    args = _parser().parse_args(["host", "--prod-keys", "private/prod.keys"])
    assert args.target == "root@192.168.8.1"
    assert args.identity == Path("private/router_id_ed25519")
    assert args.phy == "phy0"
    assert args.channel == 6
    assert args.duration == 0


def test_public_host_duration_bounds() -> None:
    assert _host_duration("0") == 0
    assert _host_duration("3600") == 3600
    with pytest.raises(argparse.ArgumentTypeError):
        _host_duration("3601")


@pytest.mark.parametrize(
    "script",
    [_PREPARE_HOST_KEY, _COMMIT_HOST_KEY, _PREPARE_PUBLIC_HOST_RUNTIME, _RUN_PUBLIC_HOST],
)
def test_public_host_remote_scripts_have_valid_posix_shell_syntax(script: str) -> None:
    subprocess.run(["sh", "-n"], input=script.encode(), check=True)


def test_public_host_uses_upstream_and_cleans_sensitive_state() -> None:
    assert "install " not in _PREPARE_HOST_KEY
    assert "mkdir -p" in _PREPARE_HOST_KEY
    assert "chmod 0700" in _PREPARE_HOST_KEY
    assert "examples/host.py" in _RUN_PUBLIC_HOST
    assert "wifi down" in _RUN_PUBLIC_HOST
    assert "wifi up" in _RUN_PUBLIC_HOST
    assert _RUN_PUBLIC_HOST.index("/etc/init.d/repeater stop") < _RUN_PUBLIC_HOST.index("wifi down")
    assert _RUN_PUBLIC_HOST.index("wifi up") < _RUN_PUBLIC_HOST.index("/etc/init.d/repeater restart")
    assert f'rm -f {REMOTE_KEY_UPLOAD} "$key_path"' in _RUN_PUBLIC_HOST
    assert "NXLDN_PROD_KEYS" in _RUN_PUBLIC_HOST


def test_upstream_retransmitted_auth_patch_reuses_connected_mac() -> None:
    patch_path = Path(__file__).parents[1] / "patches" / "ldn-retransmitted-auth.patch"
    patch = patch_path.read_text()
    assert "if participant.connected and participant.mac_address == address:" in patch
    assert "return participant" in patch


def test_prepare_runtime_parser_defaults() -> None:
    args = _parser().parse_args(["prepare-runtime"])
    assert args.target == "root@192.168.8.1"
    assert args.identity == Path("private/router_id_ed25519")


def test_prepare_runtime_uses_ram_destination_and_public_imports() -> None:
    assert "opkg install --dest ram" in _PREPARE_PUBLIC_HOST_RUNTIME
    assert "python3-trio" in _PREPARE_PUBLIC_HOST_RUNTIME
    assert "python3-cryptodome" in _PREPARE_PUBLIC_HOST_RUNTIME
    assert "import Crypto, netlink, trio, ldn" in _PREPARE_PUBLIC_HOST_RUNTIME
    assert "router uplink did not become ready within 60 seconds" in _PREPARE_PUBLIC_HOST_RUNTIME
    assert _PREPARE_PUBLIC_HOST_RUNTIME.count("opkg update") == 1


def test_prepare_runtime_runs_remote_installer(monkeypatch: pytest.MonkeyPatch) -> None:
    calls: list[str] = []
    args = _parser().parse_args(["prepare-runtime"])
    monkeypatch.setattr(
        "nxldn_lab.tomodachi.openwrt._ssh",
        lambda _args, script: calls.append(script),
    )
    assert prepare_runtime(args) == 0
    assert calls == [_PREPARE_PUBLIC_HOST_RUNTIME]


def test_public_host_upload_and_run_sequence(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    prod_keys = tmp_path / "prod.keys"
    calls: list[tuple[object, ...]] = []
    args = _parser().parse_args(["host", "--prod-keys", str(prod_keys), "--duration", "5"])

    monkeypatch.setattr("nxldn_lab.tomodachi.load_prod_keys", lambda path: calls.append(("validate", path)))
    monkeypatch.setattr(
        "nxldn_lab.tomodachi.openwrt._ssh",
        lambda _args, script, *script_args: calls.append(("ssh", script, *script_args)),
    )
    monkeypatch.setattr(
        "nxldn_lab.tomodachi.openwrt._scp",
        lambda _args, source, destination: calls.append(("scp", source, destination)),
    )
    monkeypatch.setattr(
        "nxldn_lab.tomodachi.openwrt._ssh_interactive",
        lambda _args, script, *script_args: calls.append(("interactive", script, *script_args)),
    )

    assert host(args) == 0
    assert calls == [
        ("validate", prod_keys.resolve()),
        ("ssh", _PREPARE_HOST_KEY),
        ("scp", prod_keys.resolve(), REMOTE_KEY_UPLOAD),
        ("ssh", _COMMIT_HOST_KEY),
        ("interactive", _RUN_PUBLIC_HOST, 6, "phy0", 5),
    ]


def test_public_host_removes_uploaded_key_after_launch_failure(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    prod_keys = tmp_path / "prod.keys"
    cleanup_scripts: list[str] = []
    args = _parser().parse_args(["host", "--prod-keys", str(prod_keys)])

    monkeypatch.setattr("nxldn_lab.tomodachi.load_prod_keys", lambda _path: {})
    monkeypatch.setattr("nxldn_lab.tomodachi.openwrt._scp", lambda *_args: None)

    def fake_ssh(_args, script, *_script_args):
        cleanup_scripts.append(script)

    monkeypatch.setattr("nxldn_lab.tomodachi.openwrt._ssh", fake_ssh)
    monkeypatch.setattr(
        "nxldn_lab.tomodachi.openwrt._ssh_interactive",
        lambda *_args: (_ for _ in ()).throw(subprocess.CalledProcessError(1, "ssh")),
    )

    with pytest.raises(subprocess.CalledProcessError):
        host(args)
    assert cleanup_scripts[-1] == f"rm -f {REMOTE_KEY_UPLOAD} {REMOTE_KEY_PATH}"


def test_host_action_round_trip_with_derived_key(tmp_path: Path) -> None:
    keys = {
        "master_key_00": bytes.fromhex("00" * 16),
        "aes_kek_generation_source": bytes.fromhex("11" * 16),
        "aes_key_generation_source": bytes.fromhex("22" * 16),
    }
    source = bytes.fromhex("9483c4876602")
    packet = build_host_action(
        keys=keys,
        source_mac=source,
        name=b"Codex",
        ssid=bytes.fromhex("33" * 16),
        server_random=bytes.fromhex("44" * 16),
        nonce=bytes.fromhex("55667788"),
        challenge=0x0102030405060708,
    )
    assert packet[10:16] == source
    frame = parse_action_frame(packet[28:])
    network_id = frame.raw_network_id
    key = derive_ldn_advertise_key(keys, network_id)
    info = frame.decrypt(action_key=key)
    assert info.nodes[0].username == "Codex"
    assert info.nodes[0].mac == "94:83:c4:87:66:02"
    assert info.nodes[0].flags == 1
    assert info.advertise_data == ""

    capture = tmp_path / "host.pcap"
    write_raw_80211_pcap(capture, packet)
    header = capture.read_bytes()[:24]
    assert struct.unpack_from("<I", header, 20)[0] == 105


def _action_frame(local_communication_id: int, scene_id: int, session: bytes) -> bytes:
    content_size = 0x500
    action = bytearray(0x48 + content_size)
    action[0:8] = local_communication_id.to_bytes(8, "big")
    action[0x0A:0x0C] = scene_id.to_bytes(2, "big")
    action[0x10:0x20] = session
    action[0x20] = 4
    action[0x21] = 2
    action[0x22:0x24] = content_size.to_bytes(2, "big")
    return b"\x04\x00\x01\x01\0\0\0\0" + action


def test_capture_inspection_filters_and_counts_tomodachi(monkeypatch: pytest.MonkeyPatch, tmp_path) -> None:
    capture = tmp_path / "capture.pcap"
    expected = _action_frame(LOCAL_COMMUNICATION_ID, 1, bytes.fromhex("11" * 16))
    other = _action_frame(0x0100000000000000, 9, bytes.fromhex("22" * 16))
    monkeypatch.setattr(
        "nxldn_lab.tomodachi._payloads_from_pcap",
        lambda _path: [(10, "00:11:22:33:44:55", expected), (11, "aa:bb:cc:dd:ee:ff", other)],
    )
    result = inspect_capture(capture)
    assert result["valid_ldn_action_frames"] == 2
    assert result["tomodachi_action_frames"] == 1
    assert result["detected"] is True
    assert result["tomodachi_networks"] == [
        {
            "transmitter": "00:11:22:33:44:55",
            "session_id": "11" * 16,
            "scene_id": 1,
            "first_frame": 10,
            "packet_count": 1,
        }
    ]


def test_pcap_reader_accepts_locally_transmitted_frames_without_fcs_status(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    capture = tmp_path / "capture.pcap"
    payload = _action_frame(LOCAL_COMMUNICATION_ID, 1, bytes.fromhex("33" * 16))
    observed_command: list[str] = []

    monkeypatch.setattr("nxldn_lab.cli.shutil.which", lambda _name: "/usr/bin/tshark")

    def fake_run(command, **_kwargs):
        observed_command.extend(command)
        return subprocess.CompletedProcess(
            command,
            0,
            stdout=f"7\t94:83:c4:87:66:02\t{payload.hex()}\n",
            stderr="",
        )

    monkeypatch.setattr("nxldn_lab.cli.subprocess.run", fake_run)

    assert _payloads_from_pcap(capture) == [(7, "94:83:c4:87:66:02", payload)]
    display_filter = observed_command[observed_command.index("-Y") + 1]
    assert display_filter == "wlan.fixed.category_code == 127 && data.data"
