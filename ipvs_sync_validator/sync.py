"""Deterministic checksum and batch identity helpers."""

from __future__ import annotations

import json
import zlib
from typing import Any, Dict

from .models import SyncBatch


def canonical_payload(batch: SyncBatch) -> Dict[str, Any]:
    payload = batch.to_dict()
    payload.pop("checksum", None)
    return payload


def batch_checksum(batch: SyncBatch) -> str:
    encoded = json.dumps(
        canonical_payload(batch),
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=False,
    ).encode("utf-8")
    return "%08x" % (zlib.crc32(encoded) & 0xFFFFFFFF)


def with_checksum(batch: SyncBatch) -> SyncBatch:
    batch.checksum = batch_checksum(batch)
    return batch
