"""Deterministic identifiers for test data."""
from __future__ import annotations

import hashlib
import uuid


def det_uuid(label: str) -> str:
    """A version 4, RFC 4122 variant UUID derived from a label, so regenerating reproduces every byte."""
    b = bytearray(hashlib.sha256(b"sb-test-uuid:" + label.encode("utf-8")).digest()[:16])
    b[6] = (b[6] & 0x0F) | 0x40
    b[8] = (b[8] & 0x3F) | 0x80
    return str(uuid.UUID(bytes=bytes(b)))
