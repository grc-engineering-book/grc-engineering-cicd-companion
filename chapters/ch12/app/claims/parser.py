"""Parse and validate claim records received from partner systems."""
import datetime as dt
import re

CLAIM_ID = re.compile(r"^CLM-[0-9]{8}$")


class ClaimError(ValueError):
    """Raised when a claim record is invalid."""


def parse_claim(record):
    """Validate a claim dict and return a normalized copy."""
    if not isinstance(record, dict):
        raise ClaimError("claim must be an object")
    claim_id = str(record.get("claim_id", ""))
    if not CLAIM_ID.match(claim_id):
        raise ClaimError(f"invalid claim_id: {claim_id!r}")
    try:
        amount = round(float(record["amount"]), 2)
    except (KeyError, TypeError, ValueError):
        raise ClaimError("amount must be a number") from None
    if amount < 0:
        raise ClaimError("amount must not be negative")
    try:
        service_date = dt.date.fromisoformat(record["service_date"])
    except (KeyError, TypeError, ValueError):
        raise ClaimError("service_date must be YYYY-MM-DD") from None
    return {"claim_id": claim_id, "amount": amount,
            "service_date": service_date.isoformat()}
