"""Pure, offline Control Health comparison. No network calls or asserted external evidence."""
from dataclasses import dataclass
from typing import Optional

@dataclass(frozen=True)
class Comparison:
    status: str
    expected: str
    observed: Optional[str]
    reason: str

def compare(expected: str, observed: Optional[str], *, collection_error: bool = False) -> Comparison:
    """Fail closed: missing observations never mean compliant.

    Caller must independently establish inventory authority, collector identity,
    freshness and evidence provenance before treating the result as verified.
    """
    if not isinstance(expected, str) or not expected.strip():
        raise ValueError("expected must be nonempty")
    if collection_error:
        return Comparison("error", expected, None, "collection_failed")
    if observed is None or not isinstance(observed, str) or not observed.strip():
        return Comparison("not_evaluated", expected, None, "observation_missing")
    if observed == expected:
        return Comparison("ok", expected, observed, "exact_match")
    return Comparison("deviation", expected, observed, "exact_mismatch")
