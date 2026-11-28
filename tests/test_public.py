"""Public smoke tests for QUIC Initial packets and version negotiation."""

from __future__ import annotations

from typing import Any, Dict

from quicinit import (
    batch_verify,
    check_token,
    negotiate_version,
    parse_packet,
    verify_initial,
)

NOW = 1_800_000_000
ADDR = "203.0.113.7:443"


def _varint(value: int) -> bytes:
    if value < 0x40:
        return bytes([value])
    if value < 0x4000:
        return (value | 0x4000).to_bytes(2, "big")
    if value < 0x40000000:
        return (value | 0x80000000).to_bytes(4, "big")
    return (value | 0xC000000000000000).to_bytes(8, "big")


def _packet(
    version: int = 1,
    dcid: bytes = b"\x01" * 8,
    scid: bytes = b"\x02" * 8,
    token: bytes = b"",
    reserved: int = 0,
    payload: bytes = b"\x00",
    pad: int = 0,
    versions: Any = None,
    packet_type: int = 0,
) -> bytes:
    first = 0x80 | 0x40 | (packet_type << 4) | (reserved << 2)
    data = (
        bytes([first])
        + int(version).to_bytes(4, "big")
        + bytes([len(dcid)])
        + dcid
        + bytes([len(scid)])
        + scid
    )
    if version == 0:
        for item in versions or []:
            data += int(item).to_bytes(4, "big")
    elif packet_type == 0:
        data += _varint(len(token)) + token + _varint(len(payload)) + payload
    if pad:
        data += b"\x00" * pad
    return data


def _token(addr: str = ADDR, expiry: int = NOW + 100) -> bytes:
    return f"{addr}|{expiry}".encode("ascii")


def _policy(**overrides: Any) -> Dict[str, Any]:
    policy: Dict[str, Any] = {
        "supported_versions": [1],
        "addr": ADDR,
        "now": NOW,
    }
    policy.update(overrides)
    return policy


def test_version_zero_is_a_negotiation_packet() -> None:
    parsed = parse_packet(_packet(version=0, versions=[1, 2]))
    assert parsed["kind"] == "version_negotiation"
    assert parsed["versions"] == [1, 2]
    result = negotiate_version([1], [2])
    assert result["ok"] is False
    assert result["version"] is None


def test_reserved_bits_must_be_zero() -> None:
    packet = parse_packet(_packet(reserved=2, token=_token(), pad=1200))
    result = verify_initial(packet, _policy())
    assert result["ok"] is False
    assert "quicinit-reserved" in result["errors"]


def test_token_is_bound_to_the_source_address() -> None:
    assert check_token(_token(), ADDR) is True
    assert check_token(_token(addr="198.51.100.9:443"), ADDR) is False
    assert check_token(b"", ADDR) is False


def test_downgrade_is_reported() -> None:
    result = negotiate_version([1, 2], [1])
    assert result["ok"] is True
    assert result["version"] == 1
    assert result["downgrade"] is True


def test_batch_verifications_are_isolated() -> None:
    supported = _policy(supported_versions=[1])
    items = [
        {"packet": parse_packet(_packet(version=1, token=_token(), pad=1200)), "policy": supported},
        {"packet": parse_packet(_packet(version=2, token=_token(), pad=1200)), "policy": supported},
    ]
    result = batch_verify(items)
    assert result[0]["ok"] is True
    assert result[1]["ok"] is False