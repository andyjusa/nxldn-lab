from __future__ import annotations

import argparse
from pathlib import Path

import pytest

from nxldn_lab.openwrt import (
    _CAPTURE,
    _CONFIGURE,
    _DOCTOR,
    _PREPARE,
    _RESTORE,
    _channel,
    _checked_name,
    _duration,
    _parser,
    _target,
)


@pytest.mark.parametrize("value", ["phy0", "radio0", "mon0", "wl.test-1"])
def test_router_interface_names(value: str) -> None:
    assert _checked_name(value) == value


@pytest.mark.parametrize("value", ["phy 0", "mon0;reboot", "../radio", ""])
def test_router_interface_names_reject_shell_syntax(value: str) -> None:
    with pytest.raises(argparse.ArgumentTypeError):
        _checked_name(value)


def test_router_numeric_bounds() -> None:
    assert _channel("1") == 1
    assert _channel("13") == 13
    assert _duration("1") == 1
    assert _duration("3600") == 3600
    with pytest.raises(argparse.ArgumentTypeError):
        _channel("14")
    with pytest.raises(argparse.ArgumentTypeError):
        _duration("0")


@pytest.mark.parametrize("value", ["root@192.168.8.1", "openwrt.local", "root@[fe80::1]"])
def test_router_ssh_targets(value: str) -> None:
    assert _target(value) == value


@pytest.mark.parametrize("value", ["-oProxyCommand=x", "root@host name", "root@host;id"])
def test_router_ssh_targets_reject_options_and_shell_syntax(value: str) -> None:
    with pytest.raises(argparse.ArgumentTypeError):
        _target(value)


@pytest.mark.parametrize("script", [_DOCTOR, _PREPARE, _CONFIGURE, _RESTORE, _CAPTURE])
def test_remote_scripts_have_valid_posix_shell_syntax(script: str) -> None:
    import subprocess

    subprocess.run(["sh", "-n"], input=script.encode(), check=True)


def test_capture_parser_defaults() -> None:
    args = _parser().parse_args(["capture", "private/test.pcap"])
    assert args.target == "root@192.168.8.1"
    assert args.identity == Path("private/router_id_ed25519")
    assert args.channel == 1
    assert args.duration == 60
    assert args.interface == "mon0"
    assert args.hop is False
    assert args.output == Path("private/test.pcap")


def test_prepare_prefers_small_openwrt_tcpdump_package() -> None:
    assert "opkg install tcpdump-mini" in _PREPARE
    assert "opkg install tcpdump" in _PREPARE


def test_capture_accepts_an_already_configured_shared_phy_channel() -> None:
    assert 'grep -q "channel $channel ("' in _CAPTURE


def test_capture_hop_stops_and_restores_wifi() -> None:
    assert "wifi down" in _CAPTURE
    assert "for hop_channel in 1 2 3 4 5 6 7 8 9 10 11 12 13" in _CAPTURE
    assert "wifi up" in _CAPTURE


def test_configure_removes_same_radio_station_interfaces_after_backup() -> None:
    assert _CONFIGURE.index('cp /etc/config/wireless "$backup"') < _CONFIGURE.index("mode=\"")
    assert '[ "$mode" = sta ] && [ "$device" = "$radio" ]' in _CONFIGURE


def test_glinet_repeater_state_is_backed_up_disabled_and_restored() -> None:
    assert "nxldn-repeater.backup" in _CONFIGURE
    assert "repeater.@main[0].disabled=1" in _CONFIGURE
    assert "/etc/init.d/repeater stop" in _CONFIGURE
    assert "nxldn-repeater.backup" in _RESTORE
    assert "/etc/init.d/repeater restart" in _RESTORE
