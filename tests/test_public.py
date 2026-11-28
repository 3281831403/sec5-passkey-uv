"""Public smoke tests for passkey assertion verification."""

from __future__ import annotations

import hashlib
import json

import pytest

from passkeyuv import batch_verify, check_flags, verify_assertion

RP_ID = "example.com"
ORIGIN = "https://example.com"
CHALLENGE = "c2FtcGxlLWNoYWxsZW5nZQ"
CREDENTIAL_ID = "01" * 16


def auth_data(flags: int, sign_count: int, credential_id: bytes | None = None) -> bytes:
    payload = (
        hashlib.sha256(RP_ID.encode("utf-8")).digest()
        + bytes([flags])
        + sign_count.to_bytes(4, "big")
    )
    if credential_id is not None:
        payload += (
            b"\x00" * 16
            + len(credential_id).to_bytes(2, "big")
            + credential_id
            + (2).to_bytes(2, "big")
            + b"\xa0\x01"
        )
    return payload


def client_data() -> bytes:
    return json.dumps(
        {
            "type": "webauthn.get",
            "challenge": CHALLENGE,
            "origin": ORIGIN,
            "crossOrigin": False,
        }
    ).encode("utf-8")


def expected(**overrides: object) -> dict:
    values = {
        "rp_id": RP_ID,
        "origin": ORIGIN,
        "challenge": CHALLENGE,
        "user_verification": "required",
        "credential_id": CREDENTIAL_ID,
    }
    values.update(overrides)
    return values


def stored(**overrides: object) -> dict:
    values = {
        "credential_id": CREDENTIAL_ID,
        "sign_count": 4,
        "backup_eligible": False,
        "backup_state": False,
    }
    values.update(overrides)
    return values


def record(flags: int, sign_count: int) -> dict:
    return {
        "auth_data": auth_data(flags, sign_count),
        "client_data_json": client_data(),
        "expected": expected(),
        "stored": stored(),
    }


def test_assertion_requires_user_verification() -> None:
    result = verify_assertion(auth_data(0x01, 5), client_data(), expected(), stored())
    assert result["ok"] is False
    assert result["reason"] == "user_verification_required"


def test_flags_reject_backup_state_without_eligibility() -> None:
    with pytest.raises(ValueError):
        check_flags(0x10)


def test_equal_sign_count_is_replay() -> None:
    result = verify_assertion(auth_data(0x05, 4), client_data(), expected(), stored())
    assert result["ok"] is False
    assert result["reason"] == "sign_count_replay"


def test_backup_eligibility_must_not_escalate() -> None:
    result = verify_assertion(
        auth_data(0x1D, 5), client_data(), expected(), stored(backup_eligible=False)
    )
    assert result["ok"] is False
    assert result["reason"] == "backup_eligible_mismatch"


def test_batch_records_are_independent() -> None:
    results = batch_verify([record(0x05, 5), record(0x05, 5)])
    assert [item["ok"] for item in results] == [True, True]