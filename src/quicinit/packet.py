"""QUIC Initial packet parsing, validation and version negotiation.

The wire format follows the QUIC long header closely enough to exercise the
policy layer without any dependency on a TLS stack: one byte of flags, a
four byte version, length prefixed connection IDs, a token and a varint
length delimited payload.
"""

from __future__ import annotations

from typing import Any, Dict, Mapping, Sequence, Tuple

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
    """Parse a QUIC long header packet into a plain dictionary.

    The input is never modified and parsing the same byte string always
    yields the same result.
    """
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
    # Long header: the top two bits of the first byte must both be set.
    if not (first & 0x80) or not (first & 0x40):
        raise ValueError(MALFORMED)
    fixed = bool(first & 0x40)
    packet_type = (first >> 4) & 0x03
    reserved = (first >> 2) & 0x03
    pn_len = (first & 0x03) + 1
    # Version is a big-endian four byte field.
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
        "dcid_len": dcid_len,
        "scid_len": scid_len,
        "wire_length": len(data),
    }

    # Version 0 marks a version negotiation packet: only a sequence of
    # four byte version numbers follows, and it must never be validated
    # as an Initial packet.
    if version == 0:
        versions = []
        while offset + 4 <= len(data):
            versions.append(int.from_bytes(data[offset : offset + 4], "big"))
            offset += 4
        if offset != len(data):
            raise ValueError(MALFORMED)
        packet["kind"] = "version_negotiation"
        packet["versions"] = versions
        return packet

    if packet_type != 0:
        packet["kind"] = "other"
        return packet

    # Initial: token_len varint, token, payload_len varint, payload.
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
    """Return whether a token is bound to the supplied source address.

    A token has the textual form ``address|expiry-seconds``; the address
    must match the policy address exactly. Empty or malformed tokens,
    including tokens bound to any other address, are rejected.
    """
    if not token:
        return False
    parts = _token_parts(token)
    if parts is None:
        return False
    bound_addr, _expiry = parts
    return bound_addr == addr


def verify_initial(
    packet: Mapping[str, Any] | None,
    policy: Mapping[str, Any] | None = None,
) -> Dict[str, Any]:
    """Validate a parsed Initial packet against the deployment policy.

    Every applicable check contributes its fixed error code; error codes
    never carry connection IDs, tokens or address contents.
    """
    settings: Dict[str, Any] = dict(policy or {})
    if not isinstance(packet, Mapping):
        return {"ok": False, "errors": [MALFORMED]}
    if packet.get("kind") != "initial":
        # Version negotiation and other long-header packets are never
        # Initials; report only the fixed code, never the DCID.
        return {"ok": False, "errors": [NOT_INITIAL]}

    errors: list[str] = []
    version = int(packet.get("version", 0))

    supported = settings.get("supported_versions")
    if supported is None or version not in supported:
        errors.append(BAD_VERSION)

    if packet.get("reserved", 0) != 0:
        errors.append(BAD_RESERVED)

    min_dcid = int(settings.get("min_dcid_len", DEFAULT_MIN_DCID))
    max_cid = int(settings.get("max_cid_len", DEFAULT_MAX_CID))
    dcid = bytes(packet.get("dcid", b""))
    scid = bytes(packet.get("scid", b""))
    if not (min_dcid <= len(dcid) <= max_cid):
        errors.append(BAD_DCID)
    if len(scid) > max_cid:
        errors.append(BAD_SCID)

    min_initial_size = int(settings.get("min_initial_size", DEFAULT_MIN_INITIAL))
    if int(packet.get("wire_length", 0)) < min_initial_size:
        errors.append(SMALL_INITIAL)

    require_token = bool(settings.get("require_token", True))
    token = bytes(packet.get("token", b""))
    if not token:
        if require_token:
            errors.append(TOKEN_MISSING)
    else:
        addr = str(settings.get("addr", ""))
        parts = _token_parts(token)
        if not check_token(token, addr):
            errors.append(TOKEN_ADDRESS)
        if parts is not None and parts[1] <= int(settings.get("now", 0)):
            errors.append(TOKEN_EXPIRED)

    return {"ok": not errors, "errors": errors, "version": version}


def _coerce_versions(values: Sequence[Any]) -> list[int]:
    coerced: list[int] = []
    for item in values or []:
        try:
            value = int(item)
        except (TypeError, ValueError):
            continue
        # Version zero is reserved for version negotiation itself and can
        # never be a negotiable result.
        if value != 0:
            coerced.append(value)
    return coerced


def negotiate_version(
    client_versions: Sequence[Any],
    server: Sequence[Any],
) -> Dict[str, Any]:
    """Choose a version from the client offer using server preference order.

    The first non-zero version in the server preference list that the
    client also offers wins; the client's listing order is irrelevant.
    When nothing is shared the fixed no-common-version error is returned.
    """
    offered = _coerce_versions(client_versions)
    supported = _coerce_versions(server)
    common = [version for version in supported if version in offered]
    if not common:
        return {
            "version": None,
            "ok": False,
            "downgrade": False,
            "error": NO_COMMON_VERSION,
        }
    chosen = common[0]
    downgrade = offered and chosen < max(offered)
    return {
        "version": chosen,
        "ok": True,
        "downgrade": downgrade,
        "error": None,
    }


def batch_verify(
    items: Sequence[Mapping[str, Any]],
) -> Dict[int, Dict[str, Any]]:
    """Validate several independent packets.

    Each item carries its own packet and policy; no policy or token state
    is carried over from one item to the next.
    """
    results: Dict[int, Dict[str, Any]] = {}
    for index, item in enumerate(items or []):
        payload: Mapping[str, Any] = item or {}
        results[index] = verify_initial(
            payload.get("packet"),
            payload.get("policy"),
        )
    return results
