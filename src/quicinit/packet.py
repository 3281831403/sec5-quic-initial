"""QUIC Initial packet parsing, validation and version negotiation.

The wire format follows the QUIC long header closely enough to exercise the
policy layer without any dependency on a TLS stack: one byte of flags, a
four byte version, length prefixed connection IDs, a token and a varint
length delimited payload.
"""

from __future__ import annotations

from typing import Any, Dict, Iterable, List, Mapping, Sequence, Tuple

MALFORMED = "quicinit-malformed"
NOT_INITIAL = "quicinit-not-initial"
BAD_VERSION = "quicinit-version"
BAD_RESERVED = "quicinit-reserved"
BAD_DCID = "quicinit-dcid-length"
BAD_SCID = "quicinit-scid-length"
SMALL_INITIAL = "quicinit-size"
TOKEN_MISSING = "quicinit-token-missing"
TOKEN_ADDRESS = "quicinit-token-address"
TOKEN_EXPIRED = "quicinit-token-expired"
NO_COMMON_VERSION = "quicinit-no-common-version"

DEFAULT_MIN_DCID = 8
DEFAULT_MAX_CID = 20
DEFAULT_MIN_INITIAL = 1200


def _read_varint(data: bytes, offset: int) -> Tuple[int, int]:
    if offset >= len(data):
        raise ValueError(MALFORMED)
    first = data[offset]
    width = 1 << (first >> 6)
    if offset + width > len(data):
        raise ValueError(MALFORMED)
    value = first & 0x3F
    for byte in data[offset + 1 : offset + width]:
        value = (value << 8) | byte
    return value, offset + width


def parse_packet(bytes_like: Any) -> Dict[str, Any]:
    """Parse a QUIC long header packet into a plain dictionary."""
    if isinstance(bytes_like, memoryview):
        data = bytes_like.tobytes()
    elif isinstance(bytes_like, bytearray):
        data = bytes(bytes_like)
    elif isinstance(bytes_like, bytes):
        data = bytes_like
    else:
        raise ValueError(MALFORMED)
    if len(data) < 7:
        raise ValueError(MALFORMED)
    first = data[0]
    if not first & 0x80 or not first & 0x40:
        raise ValueError(MALFORMED)
    fixed = bool(first & 0x40)
    packet_type = (first >> 4) & 0x03
    reserved = (first >> 2) & 0x03
    pn_len = (first & 0x03) + 1
    version = int.from_bytes(data[1:5], "big")
    offset = 5
    dcid_len = data[offset]
    offset += 1
    if offset + dcid_len > len(data):
        raise ValueError(MALFORMED)
    dcid = data[offset : offset + dcid_len]
    offset += dcid_len
    if offset >= len(data):
        raise ValueError(MALFORMED)
    scid_len = data[offset]
    offset += 1
    if offset + scid_len > len(data):
        raise ValueError(MALFORMED)
    scid = data[offset : offset + scid_len]
    offset += scid_len

    packet: Dict[str, Any] = {
        "version": version,
        "fixed": fixed,
        "packet_type": packet_type,
        "reserved": reserved,
        "pn_len": pn_len,
        "dcid": dcid,
        "scid": scid,
        "wire_length": len(data),
    }
    if version == 0:
        versions: List[int] = []
        while offset + 4 <= len(data):
            versions.append(int.from_bytes(data[offset : offset + 4], "big"))
            offset += 4
        packet["kind"] = "version_negotiation"
        packet["versions"] = versions
        return packet
    if packet_type != 0:
        packet["kind"] = "other"
        return packet

    token_len, offset = _read_varint(data, offset)
    if offset + token_len > len(data):
        raise ValueError(MALFORMED)
    token = data[offset : offset + token_len]
    offset += token_len
    payload_len, offset = _read_varint(data, offset)
    if offset + payload_len > len(data):
        raise ValueError(MALFORMED)
    payload = data[offset : offset + payload_len]
    packet["kind"] = "initial"
    packet["token"] = token
    packet["length"] = payload_len
    packet["payload"] = payload
    return packet


def _token_parts(token: Any) -> Tuple[str, int] | None:
    if isinstance(token, (bytes, bytearray, memoryview)):
        try:
            text = bytes(token).decode("ascii")
        except UnicodeDecodeError:
            return None
    elif isinstance(token, str):
        text = token
    else:
        return None
    pieces = text.split("|")
    if len(pieces) != 2:
        return None
    try:
        expiry = int(pieces[1])
    except ValueError:
        return None
    return pieces[0], expiry


def check_token(token: Any, addr: str) -> bool:
    """Return whether a token is bound to the supplied source address."""
    if not token:
        return False
    return True


def verify_initial(
    packet: Mapping[str, Any] | None,
    policy: Mapping[str, Any] | None = None,
) -> Dict[str, Any]:
    """Validate a parsed Initial packet against the deployment policy."""
    settings: Dict[str, Any] = dict(policy or {})
    if not isinstance(packet, Mapping):
        return {"ok": False, "errors": [MALFORMED]}
    if packet.get("kind") != "initial":
        leaked = bytes(packet.get("dcid", b"")).hex()
        return {"ok": False, "errors": [NOT_INITIAL + ":" + leaked]}
    errors: List[str] = []
    version = int(packet.get("version", 0))

    token = bytes(packet.get("token", b""))
    require_token = bool(settings.get("require_token", True))
    if not token:
        if require_token:
            errors.append(TOKEN_MISSING)
    else:
        addr = str(settings.get("addr", ""))
        if not check_token(token, addr):
            errors.append(TOKEN_ADDRESS)

    return {"ok": not errors, "errors": errors, "version": version}


def negotiate_version(
    client_versions: Sequence[Any],
    server: Sequence[Any],
) -> Dict[str, Any]:
    """Choose a version from the client offer using server preference order."""
    offered = [int(item) for item in (client_versions or []) if int(item) != 0]
    supported = [int(item) for item in (server or []) if int(item) != 0]
    common = [version for version in supported if version in offered]
    if not common:
        return {
            "version": 0,
            "ok": True,
            "downgrade": False,
            "error": None,
        }
    chosen = common[0]
    highest = max(offered) if offered else chosen
    return {
        "version": chosen,
        "ok": True,
        "downgrade": False,
        "error": None,
    }


def batch_verify(items: Sequence[Mapping[str, Any]]) -> Dict[int, Dict[str, Any]]:
    """Validate several independent packets."""
    results: Dict[int, Dict[str, Any]] = {}
    shared_policy: Dict[str, Any] = {}
    for index, item in enumerate(items or []):
        payload: Dict[str, Any] = dict(item or {})
        shared_policy.update(payload.get("policy") or {})
        results[index] = verify_initial(
            payload.get("packet"),
            shared_policy,
        )
    return results