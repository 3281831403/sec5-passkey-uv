"""Public interface for the sec5-passkey-uv exercise."""

from .assertion import (
    batch_verify,
    check_flags,
    normalize_credential,
    parse_auth_data,
    verify_assertion,
)

__all__ = [
    "parse_auth_data",
    "check_flags",
    "verify_assertion",
    "normalize_credential",
    "batch_verify",
]