"""Wrap a collected payload in a signed-off evidence envelope.

The envelope records who collected what, when, from where, and a SHA-256
digest of the payload so later tampering is detectable.
"""
import datetime as dt
import hashlib
import json
import uuid

SCHEMA_VERSION = 1
NAMESPACE = uuid.UUID("6f1c2a52-6d0b-4d55-9a3e-2b7c1c9e0a11")


def canonical(obj):
    """Serialize deterministically: same payload, same hash."""
    return json.dumps(obj, sort_keys=True, separators=(",", ":"),
                      ensure_ascii=False).encode("utf-8")


def digest(payload):
    return hashlib.sha256(canonical(payload)).hexdigest()


def utc_now():
    return dt.datetime.now(dt.timezone.utc).replace(microsecond=0)


def make_record(payload, control_ids, evidence_type, collector, source,
                owner, retention_days=1095, collected_at=None):
    when = collected_at or utc_now()
    stamp = when.strftime("%Y-%m-%dT%H:%M:%SZ")
    sha = digest(payload)
    eid = uuid.uuid5(NAMESPACE, f"{evidence_type}|{stamp}|{sha}")
    return {
        "schema_version": SCHEMA_VERSION,
        "evidence_id": str(eid),
        "control_ids": sorted(control_ids),
        "evidence_type": evidence_type,
        "collected_at": stamp,
        "collector": collector,
        "source": source,
        "owner": owner,
        "retention_days": retention_days,
        "payload_sha256": sha,
        "payload": payload,
    }


def verify_record(record):
    """Return True when the payload still matches its recorded digest."""
    return digest(record["payload"]) == record["payload_sha256"]
