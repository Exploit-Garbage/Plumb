"""Service layer — the single orchestration face shared by CLI and API (docs/06 §4 P3).

``PlumbService`` composes the kernel store, the conductor loop, and metering into the operator-facing
operations (status / plan / approve / reject / stop / inject_note / report). Both the stdlib CLI
(``plumb.cli``) and the FastAPI app (``plumb.api``) are thin shells over this one object, so the
control-plane behavior lives here once (DRY) rather than being re-derived per entrypoint.
"""

from plumb.service.facade import PlumbService, TaskNotFound
from plumb.wiring import ensure_default_wiring

ensure_default_wiring()

__all__ = ['PlumbService', 'TaskNotFound']
