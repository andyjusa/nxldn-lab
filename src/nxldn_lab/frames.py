"""Parser for the legacy protocol 0x0101 Nintendo LDN ActionFrame."""

from __future__ import annotations

from dataclasses import asdict, dataclass
import hashlib
import ipaddress

from .crypto import aes_ctr_crypt, derive_aes_key


FRAME_PREFIX_SIZE = 8
VISIBLE_HEADER_SIZE = 0x48
CONTENT_SIZE = 0x500
TOTAL_DATA_SIZE = FRAME_PREFIX_SIZE + VISIBLE_HEADER_SIZE + CONTENT_SIZE


@dataclass(frozen=True)
class LdnNode:
    ipv4: str
    mac: str
    connected: bool
    flags: int
    username: str
    local_communication_version: int


@dataclass(frozen=True)
class NetworkInfo:
    server_random: str
    security_mode: int
    node_count_max: int
    node_count: int
    nodes: tuple[LdnNode, ...]
    advertise_data_size: int
    advertise_data: str


@dataclass(frozen=True)
class ActionFrame:
    local_communication_id: str
    scene_id: str
    session_id: str
    auth_version: int
    encryption_type: int
    content_size: int
    counter: str
    integrity: str
    encrypted_content: bytes
    raw_network_id: bytes
    raw_action_data: bytes

    @property
    def ssid(self) -> str:
        return self.session_id

    @property
    def action_key_material_sha256(self) -> str:
        return hashlib.sha256(self.raw_network_id).hexdigest()

    def decrypt(self, *, action_kek: bytes | None = None, action_key: bytes | None = None) -> NetworkInfo:
        if self.encryption_type != 2:
            raise ValueError(f"only NX AES-128-CTR ActionFrames are supported, got {self.encryption_type}")
        if (action_kek is None) == (action_key is None):
            raise ValueError("provide exactly one of action_kek or action_key")
        key = action_key if action_key is not None else derive_aes_key(action_kek, self.raw_network_id)
        decrypted = aes_ctr_crypt(key, bytes.fromhex(self.counter), self.encrypted_content)
        expected_integrity = decrypted[:32]
        plaintext = decrypted[32:]
        self._verify_integrity(plaintext, expected_integrity)
        return parse_network_info(plaintext)

    def _verify_integrity(self, plaintext: bytes, expected: bytes) -> None:
        rebuilt = bytearray(self.raw_action_data)
        rebuilt[0x28:0x48] = bytes(0x20)
        rebuilt[0x48 : 0x48 + len(plaintext)] = plaintext
        actual = hashlib.sha256(rebuilt[: 0x48 + self.content_size]).digest()
        if actual != expected:
            raise ValueError("ActionFrame SHA-256 mismatch: wrong key or damaged frame")


def parse_action_frame(payload: bytes) -> ActionFrame:
    if len(payload) < TOTAL_DATA_SIZE:
        raise ValueError(f"ActionFrame is truncated: {len(payload)} bytes")
    if payload[:2] != b"\x04\x00" or payload[2:4] != b"\x01\x01":
        raise ValueError("not a legacy NX LDN protocol 0x0101 ActionFrame")
    action = payload[FRAME_PREFIX_SIZE:]
    if action[0x21] not in (1, 2, 3):
        raise ValueError("invalid ActionFrame encryption type")
    content_size = int.from_bytes(action[0x22:0x24], "big")
    if content_size != CONTENT_SIZE:
        raise ValueError(f"unexpected NX ActionFrame content size: {content_size}")
    return ActionFrame(
        local_communication_id=f"{int.from_bytes(action[0:8], 'big'):016x}",
        scene_id=f"{int.from_bytes(action[0x0A:0x0C], 'big'):04x}",
        session_id=action[0x10:0x20].hex(),
        auth_version=action[0x20],
        encryption_type=action[0x21],
        content_size=content_size,
        counter=action[0x24:0x28].hex(),
        integrity=action[0x28:0x48].hex(),
        encrypted_content=action[0x28 : 0x48 + content_size],
        raw_network_id=action[0:0x20],
        raw_action_data=action[: 0x48 + content_size],
    )


def parse_network_info(content: bytes) -> NetworkInfo:
    if len(content) != CONTENT_SIZE:
        raise ValueError(f"NetworkInfo content must be {CONTENT_SIZE} bytes")
    node_count_max = content[0x16]
    node_count = content[0x17]
    if not 1 <= node_count_max <= 8 or not 1 <= node_count <= node_count_max:
        raise ValueError("decrypted NetworkInfo has invalid node counts")
    nodes: list[LdnNode] = []
    for index in range(node_count):
        offset = 0x18 + index * 0x38
        raw = content[offset : offset + 0x38]
        ipv4 = str(ipaddress.IPv4Address(raw[0:4]))
        mac = ":".join(f"{value:02x}" for value in raw[4:10])
        username = raw[0x0C:0x2C].split(b"\0", 1)[0].decode("utf-8", errors="replace")
        nodes.append(
            LdnNode(
                ipv4=ipv4,
                mac=mac,
                connected=bool(raw[0x0A]),
                flags=raw[0x0B],
                username=username,
                local_communication_version=int.from_bytes(raw[0x2C:0x2E], "big", signed=True),
            )
        )
    advertise_size = int.from_bytes(content[0x1D8:0x1DA], "big")
    if advertise_size > 0x180:
        raise ValueError("decrypted NetworkInfo has invalid advertise data size")
    return NetworkInfo(
        server_random=content[0:0x10].hex(),
        security_mode=int.from_bytes(content[0x10:0x12], "big"),
        node_count_max=node_count_max,
        node_count=node_count,
        nodes=tuple(nodes),
        advertise_data_size=advertise_size,
        advertise_data=content[0x1DC : 0x1DC + advertise_size].hex(),
    )


def serialise(value: ActionFrame | NetworkInfo) -> dict[str, object]:
    result = asdict(value)
    result.pop("encrypted_content", None)
    result.pop("raw_network_id", None)
    result.pop("raw_action_data", None)
    if isinstance(value, ActionFrame):
        result["ssid"] = value.ssid
        result["action_key_material_sha256"] = value.action_key_material_sha256
    return result
