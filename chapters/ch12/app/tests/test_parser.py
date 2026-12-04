import pathlib
import sys

import pytest

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parents[1]))
from claims.parser import ClaimError, parse_claim  # noqa: E402


def test_valid_claim():
    out = parse_claim({"claim_id": "CLM-00012345", "amount": "120.456",
                       "service_date": "2026-05-01"})
    assert out == {"claim_id": "CLM-00012345", "amount": 120.46,
                   "service_date": "2026-05-01"}


@pytest.mark.parametrize("record", [
    {"claim_id": "X", "amount": 1, "service_date": "2026-05-01"},
    {"claim_id": "CLM-00012345", "amount": -5, "service_date": "2026-05-01"},
    {"claim_id": "CLM-00012345", "amount": "abc", "service_date": "2026-05-01"},
    {"claim_id": "CLM-00012345", "amount": 1, "service_date": "05/01/2026"},
    "not a dict",
])
def test_invalid_claims(record):
    with pytest.raises(ClaimError):
        parse_claim(record)
