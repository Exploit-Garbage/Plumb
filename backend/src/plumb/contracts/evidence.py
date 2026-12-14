"""Evidence — the append-only seam object every conclusion must cite (docs/06 §4 P0).

Seam contract: ``{id, task_id, kind, uri_or_blob_ref, created_at, simulation}``.
``simulation`` defaults True so isolated-lab provenance is recorded automatically rather than
relying on callers to pass a flag. No sha256 / preview fields: the no-hash rule (docs/06 §7.3)
removes hash-for-validation, and P0 does not need redacted previews (YAGNI).
"""

from dataclasses import dataclass


@dataclass(frozen=True, slots=True)
class Evidence:
    id: str
    task_id: str
    kind: str
    # Either a blob reference inside the evidence store or an external URI — the store
    # that produced this record knows which; downstream planes only pass the id around.
    uri_or_blob_ref: str
    created_at: float
    simulation: bool = True
