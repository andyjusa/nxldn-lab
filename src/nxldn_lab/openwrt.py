from __future__ import annotations

import argparse
from pathlib import Path
import re
import shlex
import subprocess
import sys


_NAME = re.compile(r"^[A-Za-z0-9_.-]+$")
_TARGET = re.compile(r"^(?:[A-Za-z0-9_.-]+@)?(?:[A-Za-z0-9_.-]+|\[[0-9A-Fa-f:]+\])$")
_BACKUP = "/root/nxldn-wireless.backup"
_REPEATER_BACKUP = "/root/nxldn-repeater.backup"


_DOCTOR = r"""
set -eu
echo '== board =='
if command -v ubus >/dev/null 2>&1; then ubus call system board; else uname -a; fi
echo '== release =='
cat /etc/openwrt_release 2>/dev/null || true
echo '== resources =='
df -h / /tmp 2>/dev/null || true
free -h 2>/dev/null || free 2>/dev/null || true
echo '== radios =='
if command -v iw >/dev/null 2>&1; then
    iw dev
    echo '== phy capabilities =='
    iw phy "$1" info
    echo '== kernel driver =='
    driver="$(readlink -f "/sys/class/ieee80211/$1/device/driver" 2>/dev/null || true)"
    if [ -n "$driver" ]; then basename "$driver"; else echo unknown; fi
else
    echo 'iw is not installed; run prepare after reviewing the board identity.'
fi
echo '== tools =='
for tool in iw tcpdump timeout uci wifi python3; do
    if command -v "$tool" >/dev/null 2>&1; then
        echo "$tool: yes"
    else
        echo "$tool: no"
    fi
done
if command -v python3 >/dev/null 2>&1; then python3 --version; fi
""".lstrip()


_PREPARE = r"""
set -eu
install_packages() {
    if command -v apk >/dev/null 2>&1; then
        apk update
        apk add "$@"
    elif command -v opkg >/dev/null 2>&1; then
        opkg update
        opkg install "$@"
    else
        echo 'Neither apk nor opkg is available' >&2
        exit 1
    fi
}
install_tcpdump() {
    if command -v apk >/dev/null 2>&1; then
        apk update
        apk add tcpdump
    elif command -v opkg >/dev/null 2>&1; then
        opkg update
        if opkg list tcpdump-mini 2>/dev/null | grep -q '^tcpdump-mini '; then
            opkg install tcpdump-mini
        else
            opkg install tcpdump
        fi
    else
        echo 'Neither apk nor opkg is available' >&2
        exit 1
    fi
}
if ! command -v iw >/dev/null 2>&1; then install_packages iw-full; fi
if ! command -v tcpdump >/dev/null 2>&1; then install_tcpdump; fi
iw phy "$1" info | grep -q '[*] monitor' || {
    echo "Radio $1 does not advertise monitor mode" >&2
    exit 1
}
echo 'Router capture prerequisites are ready.'
""".lstrip()


_CONFIGURE = rf"""
set -eu
channel="$1"
radio="$2"
backup={_BACKUP!r}
repeater_backup={_REPEATER_BACKUP!r}
[ -f /etc/config/wireless ] || {{ echo '/etc/config/wireless is missing' >&2; exit 1; }}
if [ ! -e "$backup" ]; then
    cp /etc/config/wireless "$backup"
    echo "Saved original wireless config to $backup"
fi
if [ -f /etc/config/repeater ]; then
    if [ ! -e "$repeater_backup" ]; then
        cp /etc/config/repeater "$repeater_backup"
        echo "Saved original repeater config to $repeater_backup"
    fi
    uci -q set 'repeater.@main[0].disabled=1' || true
    uci commit repeater
    if [ -x /etc/init.d/repeater ]; then /etc/init.d/repeater stop || true; fi
fi
for section in $(uci show wireless | sed -n 's/^wireless\.\([^.=]*\)=wifi-iface$/\1/p'); do
    mode="$(uci -q get "wireless.$section.mode" || true)"
    device="$(uci -q get "wireless.$section.device" || true)"
    if [ "$mode" = sta ] && [ "$device" = "$radio" ]; then
        uci -q delete "wireless.$section"
        echo "Removed station interface $section from the capture configuration."
    fi
done
uci -q set "wireless.$radio.channel=$channel"
uci -q set "wireless.$radio.htmode=HT20"
uci -q set "wireless.$radio.disabled=0"
uci commit wireless
wifi reload
echo "Configured $radio for channel $channel / HT20."
""".lstrip()


_RESTORE = rf"""
set -eu
backup={_BACKUP!r}
repeater_backup={_REPEATER_BACKUP!r}
[ -f "$backup" ] || {{ echo "No backup exists at $backup" >&2; exit 1; }}
cp "$backup" /etc/config/wireless
uci commit wireless
if [ -f "$repeater_backup" ]; then
    cp "$repeater_backup" /etc/config/repeater
    uci commit repeater
fi
wifi reload
if [ -f "$repeater_backup" ] && [ -x /etc/init.d/repeater ]; then
    /etc/init.d/repeater restart || true
fi
echo 'Restored the pre-nxldn wireless configuration.'
""".lstrip()


_CAPTURE = r"""
set -eu
channel="$1"
phy="$2"
interface="$3"
duration="$4"
hop="$5"
created=0
wifi_stopped=0
hopper=""
cleanup() {
    if [ -n "$hopper" ]; then kill "$hopper" 2>/dev/null || true; wait "$hopper" 2>/dev/null || true; fi
    if [ "$created" = 1 ]; then iw dev "$interface" del 2>/dev/null || true; fi
    if [ "$wifi_stopped" = 1 ]; then wifi up >/dev/null 2>&1 || true; fi
}
trap cleanup EXIT INT TERM
if [ "$hop" = 1 ]; then
    wifi down >/dev/null 2>&1 || true
    wifi_stopped=1
    sleep 2
fi
if ! iw dev "$interface" info >/dev/null 2>&1; then
    iw phy "$phy" interface add "$interface" type monitor
    created=1
fi
ip link set "$interface" up
if [ "$hop" = 1 ]; then
    iw dev "$interface" set channel 1 HT20
    (
        while :; do
            for hop_channel in 1 2 3 4 5 6 7 8 9 10 11 12 13; do
                iw dev "$interface" set channel "$hop_channel" HT20 2>/dev/null || exit 1
                sleep 1
            done
        done
    ) &
    hopper=$!
    echo 'Scanning channels 1-13 at one second per channel.' >&2
elif ! iw dev "$interface" set channel "$channel" HT20; then
    if iw dev | grep -q "channel $channel ("; then
        echo "Radio is already on channel $channel; using the shared PHY channel." >&2
    else
        echo 'Could not set the channel. Run configure first or stop the AP on this radio.' >&2
        exit 1
    fi
fi
status=0
timeout "$duration" tcpdump -U -s 0 -i "$interface" -y IEEE802_11_RADIO -w - || status=$?
case "$status" in
    0|124|130|137|143) exit 0 ;;
    *) exit "$status" ;;
esac
""".lstrip()


def _checked_name(value: str) -> str:
    if not _NAME.fullmatch(value):
        raise argparse.ArgumentTypeError("use only letters, digits, dot, underscore, or hyphen")
    return value


def _target(value: str) -> str:
    if value.startswith("-") or not _TARGET.fullmatch(value):
        raise argparse.ArgumentTypeError("expected [user@]hostname, IPv4, or bracketed IPv6")
    return value


def _positive_int(value: str) -> int:
    number = int(value)
    if not 1 <= number <= 65535:
        raise argparse.ArgumentTypeError("value must be between 1 and 65535")
    return number


def _channel(value: str) -> int:
    channel = int(value)
    if not 1 <= channel <= 13:
        raise argparse.ArgumentTypeError("2.4 GHz channel must be between 1 and 13")
    return channel


def _duration(value: str) -> int:
    duration = int(value)
    if not 1 <= duration <= 3600:
        raise argparse.ArgumentTypeError("duration must be between 1 and 3600 seconds")
    return duration


def _connection_options(args: argparse.Namespace, *, scp: bool = False) -> list[str]:
    options = [
        "-o",
        "BatchMode=yes",
        "-o",
        f"ConnectTimeout={args.connect_timeout}",
        "-o",
        "StrictHostKeyChecking=accept-new",
        "-P" if scp else "-p",
        str(args.port),
    ]
    identity = getattr(args, "identity", None)
    if identity is not None:
        identity = identity.expanduser().resolve()
        if not identity.is_file():
            raise RuntimeError(f"SSH identity file does not exist: {identity}")
        options.extend(["-o", "IdentitiesOnly=yes", "-i", str(identity)])
    return options


def _ssh(args: argparse.Namespace, script: str, *script_args: object, stdout: object | None = None) -> None:
    command = ["ssh", *_connection_options(args)]
    command.extend([args.target, "sh", "-s", "--", *(str(value) for value in script_args)])
    subprocess.run(command, input=script.encode(), stdout=stdout, check=True)


def _ssh_interactive(args: argparse.Namespace, script: str, *script_args: object) -> None:
    remote_command = "exec sh -c " + shlex.quote(script) + " --"
    if script_args:
        remote_command += " " + " ".join(shlex.quote(str(value)) for value in script_args)
    command = ["ssh", *_connection_options(args), "-tt", args.target, remote_command]
    subprocess.run(command, check=True)


def _scp(args: argparse.Namespace, source: Path, remote_path: str) -> None:
    resolved = source.expanduser().resolve()
    if not resolved.is_file():
        raise RuntimeError(f"local file does not exist: {resolved}")
    command = ["scp", "-O", *_connection_options(args, scp=True), str(resolved), f"{args.target}:{remote_path}"]
    subprocess.run(command, check=True)


def doctor(args: argparse.Namespace) -> int:
    _ssh(args, _DOCTOR, args.phy)
    return 0


def prepare(args: argparse.Namespace) -> int:
    _ssh(args, _PREPARE, args.phy)
    return 0


def configure(args: argparse.Namespace) -> int:
    _ssh(args, _CONFIGURE, args.channel, args.radio)
    return 0


def restore(args: argparse.Namespace) -> int:
    _ssh(args, _RESTORE)
    return 0


def capture(args: argparse.Namespace) -> int:
    output = args.output.expanduser().resolve()
    if output.exists():
        raise RuntimeError(f"refusing to overwrite {output}")
    output.parent.mkdir(parents=True, exist_ok=True)
    partial = output.with_name(f".{output.name}.part")
    if partial.exists():
        raise RuntimeError(f"remove stale partial capture first: {partial}")
    try:
        with partial.open("xb") as stream:
            _ssh(
                args,
                _CAPTURE,
                args.channel,
                args.phy,
                args.interface,
                args.duration,
                int(getattr(args, "hop", False)),
                stdout=stream,
            )
        if partial.stat().st_size < 24:
            raise RuntimeError("router returned an empty or invalid capture")
        partial.replace(output)
    except BaseException:
        partial.unlink(missing_ok=True)
        raise
    print(f"Saved capture to {output}")
    return 0


def _parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="nxldn-router",
        description="Prepare and capture from an authorized OpenWrt ath9k router",
    )
    parser.add_argument(
        "--target",
        type=_target,
        default="root@192.168.8.1",
        help="SSH destination (default: root@192.168.8.1)",
    )
    parser.add_argument("--port", type=_positive_int, default=22)
    parser.add_argument("--connect-timeout", type=_positive_int, default=5)
    parser.add_argument("--identity", type=Path, default=Path("private/router_id_ed25519"))
    parser.add_argument("--phy", type=_checked_name, default="phy0")
    subparsers = parser.add_subparsers(dest="command", required=True)

    doctor_parser = subparsers.add_parser("doctor", help="read-only board and radio checks")
    doctor_parser.set_defaults(handler=doctor)

    prepare_parser = subparsers.add_parser("prepare", help="install missing iw/tcpdump packages")
    prepare_parser.set_defaults(handler=prepare)

    configure_parser = subparsers.add_parser("configure", help="back up UCI wireless settings and pin 2.4 GHz")
    configure_parser.add_argument("--channel", type=_channel, default=1)
    configure_parser.add_argument("--radio", type=_checked_name, default="radio0")
    configure_parser.set_defaults(handler=configure)

    capture_parser = subparsers.add_parser("capture", help="stream a radiotap PCAP from a temporary monitor interface")
    capture_parser.add_argument("output", type=Path)
    capture_parser.add_argument("--channel", type=_channel, default=1)
    capture_parser.add_argument("--duration", type=_duration, default=60)
    capture_parser.add_argument("--interface", type=_checked_name, default="mon0")
    capture_parser.add_argument("--hop", action="store_true", help="temporarily stop Wi-Fi and scan channels 1-13")
    capture_parser.set_defaults(handler=capture)

    restore_parser = subparsers.add_parser("restore", help="restore the wireless config saved by configure")
    restore_parser.set_defaults(handler=restore)
    return parser


def main() -> None:
    parser = _parser()
    args = parser.parse_args()
    try:
        raise SystemExit(args.handler(args))
    except (RuntimeError, subprocess.CalledProcessError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        raise SystemExit(1) from exc


if __name__ == "__main__":
    main()
