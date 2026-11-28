"""Passkey assertion parsing, flag checking and verification helpers.

The wire format of the authenticator data, the meaning of the flag bits and
the trusted-context checks are described in the repository README.  Nothing in
this module reads the system clock or any ambient state: every decision is a
function of the arguments, and no argument is ever mutated.
"""

from __future__ import annotations

import hashlib
import hmac
import json
from typing import Any, Dict, List, Mapping, Optional, Sequence, Tuple
from urllib.parse import urlsplit

FLAG_UP = 0x01
FLAG_UV = 0x04
FLAG_BE = 0x08
FLAG_BS = 0x10
FLAG_AT = 0x40
FLAG_ED = 0x80

# Bits 1 and 5 are reserved and must always be zero.
_RESERVED_MASK = 0x02 | 0x20
_MIN_CREDENTIAL_ID = 16
_MAX_CREDENTIAL_ID = 1023
_DEFAULT_PORTS = {"https": 443, "http": 80}
_UV_POLICIES = ("required", "preferred", "discouraged")
_HEX_DIGITS = frozenset("0123456789abcdefABCDEF")


def _failure(reason: str) -> Dict[str, Any]:
    return {
        "ok": False,
        "reason": reason,
        "credential_id": None,
        "sign_count": None,
        "user_verified": False,
        "backup_eligible": False,
        "backup_state": False,
        "extensions": None,
    }


def check_flags(flags: int) -> Dict[str, bool]:
    """Return the decoded flag bits, rejecting illegal combinations."""
    if not isinstance(flags, int) or isinstance(flags, bool):
        raise ValueError("flags must be an integer")
    if flags < 0 or flags > 0xFF:
        raise ValueError("flags must fit in one byte")
    if flags & _RESERVED_MASK:
        raise ValueError("reserved flag bits must be zero")
    decoded = {
        "up": bool(flags & FLAG_UP),
        "uv": bool(flags & FLAG_UV),
        "be": bool(flags & FLAG_BE),
        "bs": bool(flags & FLAG_BS),
        "at": bool(flags & FLAG_AT),
        "ed": bool(flags & FLAG_ED),
    }
    if decoded["uv"] and not decoded["up"]:
        raise ValueError("user verification requires user presence")
    if decoded["bs"] and not decoded["be"]:
        raise ValueError("backup state requires backup eligibility")
    if decoded["ed"] and not decoded["at"]:
        raise ValueError("extension data requires attested credential data")
    return decoded


def parse_auth_data(data: bytes) -> Dict[str, Any]:
    """Parse authenticator data into its structural components.

    Any truncation, inconsistent declared length or trailing byte that the
    flag bits do not account for is rejected as a structural error.
    """
    if not isinstance(data, (bytes, bytearray)):
        raise ValueError("authenticator data must be bytes")
    raw = bytes(data)
    if len(raw) < 37:
        raise ValueError("authenticator data is shorter than the fixed prefix")
    rp_id_hash = raw[:32]
    flags = raw[32]
    sign_count = int.from_bytes(raw[33:37], "big")
    position = 37
    attested: Optional[Dict[str, Any]] = None
    if flags & FLAG_AT:
        # AAGUID (16 bytes) followed by the 2-byte credential id length.
        if len(raw) < position + 18:
            raise ValueError("attested credential data is truncated")
        aaguid = raw[position:position + 16]
        position += 16
        credential_id_length = int.from_bytes(raw[position:position + 2], "big")
        position += 2
        if not _MIN_CREDENTIAL_ID <= credential_id_length <= _MAX_CREDENTIAL_ID:
            raise ValueError("credential id length is out of range")
        # The credential id is followed by a 2-byte public-key length.
        if len(raw) < position + credential_id_length + 2:
            raise ValueError("credential id is truncated")
        credential_id = raw[position:position + credential_id_length]
        position += credential_id_length
        key_length = int.from_bytes(raw[position:position + 2], "big")
        position += 2
        if key_length == 0:
            raise ValueError("credential public key is empty")
        if len(raw) < position + key_length:
            raise ValueError("credential public key is truncated")
        public_key = raw[position:position + key_length]
        position += key_length
        attested = {
            "aaguid": aaguid,
            "credential_id": credential_id,
            "public_key": public_key,
        }
    extensions: Optional[bytes] = None
    if flags & FLAG_ED:
        if len(raw) < position + 2:
            raise ValueError("extension data is truncated")
        extension_length = int.from_bytes(raw[position:position + 2], "big")
        position += 2
        if len(raw) < position + extension_length:
            raise ValueError("extension data is truncated")
        extensions = raw[position:position + extension_length]
        position += extension_length
    if position != len(raw):
        raise ValueError("unexpected trailing authenticator data")
    return {
        "rp_id_hash": rp_id_hash,
        "flags": flags,
        "sign_count": sign_count,
        "up": bool(flags & FLAG_UP),
        "uv": bool(flags & FLAG_UV),
        "be": bool(flags & FLAG_BE),
        "bs": bool(flags & FLAG_BS),
        "at": bool(flags & FLAG_AT),
        "ed": bool(flags & FLAG_ED),
        "attested_credential_data": attested,
        "extensions": extensions,
    }


def _parse_client_data(client_data_json: Any) -> Dict[str, Any]:
    if isinstance(client_data_json, (bytes, bytearray)):
        try:
            text = bytes(client_data_json).decode("utf-8")
        except UnicodeDecodeError as exc:
            raise ValueError("client data is not valid utf-8") from exc
    elif isinstance(client_data_json, str):
        text = client_data_json
    else:
        raise ValueError("client data must be bytes or text")
    try:
        payload = json.loads(text)
    except (TypeError, ValueError) as exc:
        raise ValueError("client data is not valid json") from exc
    if not isinstance(payload, dict):
        raise ValueError("client data must be a json object")
    return payload


def _origin_key(value: Any) -> Tuple[str, str, int]:
    """Return a canonical (scheme, host, port) tuple for an origin string.

    The scheme and host compare case-insensitively, the default port is
    normalised away, and an origin that carries a path, query, fragment or
    user-info is rejected outright.
    """
    if not isinstance(value, str) or not value:
        raise ValueError("origin must be a non-empty string")
    try:
        parsed = urlsplit(value)
    except ValueError as exc:
        raise ValueError("origin is not a valid url") from exc
    scheme = parsed.scheme.lower()
    if scheme not in _DEFAULT_PORTS:
        raise ValueError("origin scheme is not supported")
    host = parsed.hostname
    if not host:
        raise ValueError("origin is missing a host")
    if parsed.username or parsed.password:
        raise ValueError("origin must not carry user info")
    if parsed.path not in ("",):
        raise ValueError("origin must not carry a path")
    if parsed.query or parsed.fragment:
        raise ValueError("origin must not carry a query or fragment")
    try:
        port = parsed.port
    except ValueError as exc:
        raise ValueError("origin port is invalid") from exc
    if port is None:
        port = _DEFAULT_PORTS[scheme]
    return (scheme, host.lower(), port)


def _hex_id(value: Any) -> str:
    """Validate a hex credential identifier and return it lower-cased."""
    if not isinstance(value, str) or not value:
        raise ValueError("credential id must be a non-empty hex string")
    if len(value) % 2:
        raise ValueError("credential id must have an even number of digits")
    if any(character not in _HEX_DIGITS for character in value):
        raise ValueError("credential id must be hexadecimal")
    raw = bytes.fromhex(value)
    if not _MIN_CREDENTIAL_ID <= len(raw) <= _MAX_CREDENTIAL_ID:
        raise ValueError("credential id length is out of range")
    return value.lower()


def normalize_credential(record: Mapping[str, Any]) -> Dict[str, Any]:
    """Return a canonical stored-credential record."""
    if not isinstance(record, Mapping):
        raise ValueError("credential record must be a mapping")
    credential_id = _hex_id(record.get("credential_id"))
    sign_count = record.get("sign_count")
    if not isinstance(sign_count, int) or isinstance(sign_count, bool):
        raise ValueError("sign count must be an integer")
    if sign_count < 0 or sign_count > 0xFFFFFFFF:
        raise ValueError("sign count is out of range")
    backup_eligible = record.get("backup_eligible")
    backup_state = record.get("backup_state")
    if not isinstance(backup_eligible, bool) or not isinstance(backup_state, bool):
        raise ValueError("backup flags must be booleans")
    return {
        "credential_id": credential_id,
        "sign_count": sign_count,
        "backup_eligible": backup_eligible,
        "backup_state": backup_state,
    }


def verify_assertion(
    auth_data: bytes,
    client_data_json: Any,
    expected: Mapping[str, Any],
    stored: Mapping[str, Any],
) -> Dict[str, Any]:
    """Verify one assertion against the expected ceremony context."""
    # Structural errors take precedence over every other rejection.
    try:
        auth = parse_auth_data(auth_data)
    except (TypeError, ValueError):
        return _failure("malformed_auth_data")
    try:
        flags = check_flags(auth["flags"])
    except ValueError:
        return _failure("illegal_flags")
    try:
        client = _parse_client_data(client_data_json)
    except ValueError:
        return _failure("malformed_client_data")
    try:
        record = normalize_credential(stored)
    except (TypeError, ValueError):
        return _failure("malformed_stored")
    if not isinstance(expected, Mapping):
        return _failure("unknown_credential")
    try:
        expected_id = _hex_id(expected.get("credential_id"))
    except (AttributeError, TypeError, ValueError):
        return _failure("unknown_credential")
    if expected_id != record["credential_id"]:
        return _failure("unknown_credential")
    attested = auth["attested_credential_data"]
    if attested is not None and attested["credential_id"].hex() != record["credential_id"]:
        return _failure("credential_id_mismatch")
    if client.get("type") != "webauthn.get":
        return _failure("client_data_type")
    if client.get("crossOrigin") is True:
        return _failure("cross_origin")
    try:
        client_origin = _origin_key(client.get("origin"))
        expected_origin = _origin_key(expected.get("origin"))
    except (AttributeError, TypeError, ValueError):
        return _failure("origin_mismatch")
    if client_origin != expected_origin:
        return _failure("origin_mismatch")
    challenge = expected.get("challenge")
    if not isinstance(challenge, str) or client.get("challenge") != challenge:
        return _failure("challenge_mismatch")
    rp_id = expected.get("rp_id")
    if not isinstance(rp_id, str) or not rp_id:
        return _failure("rp_id_mismatch")
    # Domain comparison is case-insensitive, so normalise before hashing.
    expected_hash = hashlib.sha256(rp_id.lower().encode("utf-8")).digest()
    if not hmac.compare_digest(auth["rp_id_hash"], expected_hash):
        return _failure("rp_id_mismatch")
    if not flags["up"]:
        return _failure("user_presence_required")
    policy = expected.get("user_verification", "required")
    if policy not in _UV_POLICIES:
        # Fail closed on an unknown policy.
        policy = "required"
    if policy == "required" and not flags["uv"]:
        return _failure("user_verification_required")
    # A zero on either side disables the monotonic counter check; otherwise
    # the new counter must be strictly greater, so equality is a replay.
    if auth["sign_count"] and record["sign_count"]:
        if auth["sign_count"] <= record["sign_count"]:
            return _failure("sign_count_replay")
    if flags["be"] != record["backup_eligible"]:
        return _failure("backup_eligible_mismatch")
    if flags["bs"] != record["backup_state"]:
        return _failure("backup_state_mismatch")
    return {
        "ok": True,
        "reason": "ok",
        "credential_id": record["credential_id"],
        "sign_count": auth["sign_count"],
        "user_verified": flags["uv"],
        "backup_eligible": flags["be"],
        "backup_state": flags["bs"],
        "extensions": auth["extensions"].hex() if auth["extensions"] is not None else None,
    }


def batch_verify(records: Sequence[Mapping[str, Any]]) -> List[Dict[str, Any]]:
    """Verify several independent assertions in order.

    Every entry is evaluated on its own: no deduplication set, counter or
    backup state is shared, so one entry can never influence another.
    """
    if not isinstance(records, (list, tuple)):
        raise ValueError("records must be a sequence")
    results: List[Dict[str, Any]] = []
    for item in records:
        if not isinstance(item, Mapping):
            results.append(_failure("malformed_stored"))
            continue
        results.append(
            verify_assertion(
                item.get("auth_data"),
                item.get("client_data_json"),
                item.get("expected"),
                item.get("stored"),
            )
        )
    return results
