"""HTTP entry points for version-bound product research and operator recovery."""

from pathlib import PurePosixPath
from typing import Literal
from urllib.parse import quote

from fastapi.responses import Response
from pydantic import BaseModel, ConfigDict, Field, StrictBool

from plumb.api.responses import success


class ArtifactBody(BaseModel):
    model_config = ConfigDict(extra='forbid')
    path: str
    artifact_type: Literal['source', 'jar', 'elf']
    version: str


class ResearchBody(BaseModel):
    model_config = ConfigDict(extra='forbid')
    scope: str
    goal: str
    rounds: int | None = None
    tokens: int | None = None
    wall_clock_s: float | None = None
    cost_usd: float | None = None
    read_roots: list[str] = Field(default_factory=list)
    artifacts: list[ArtifactBody] = Field(default_factory=list)
    source_receipts: list[str] = Field(default_factory=list)
    regime: Literal['A', 'B', 'C', 'DAG'] = 'C'
    max_cycles: int = 1
    deployment: dict | None = None
    authorize_execution: StrictBool = False
    workflow_profile: str | None = None


class TakeoverBody(BaseModel):
    model_config = ConfigDict(extra='forbid')
    resume: StrictBool = False


class ReviewCorrectionBody(BaseModel):
    model_config = ConfigDict(extra='forbid')
    reason: str


class ActionBody(BaseModel):
    model_config = ConfigDict(extra='forbid')
    payload: dict = Field(default_factory=dict)


def add_research_routes(app, service) -> None:
    @app.post('/research-tasks')
    def start(body: ResearchBody):
        return success(service.start_research(**body.model_dump()))

    @app.get('/tasks/{task_id}/research')
    def state(task_id: str):
        return success(service.research_state(task_id))

    @app.post('/tasks/{task_id}/research/run')
    def run(task_id: str):
        return success(service.run_research(task_id))

    @app.post('/tasks/{task_id}/enqueue')
    def enqueue(task_id: str):
        return success(service.enqueue(task_id))

    @app.post('/scheduler/tick')
    def tick():
        return success(service.scheduler_tick())

    @app.get('/tasks/{task_id}/research-artifacts/{evidence_id}')
    def artifact(task_id: str, evidence_id: str):
        name, content = service.research_artifact(task_id, evidence_id)
        filename = quote(PurePosixPath(name).name, safe='')
        return Response(content, media_type='application/octet-stream', headers={
            'Content-Disposition': f"attachment; filename*=UTF-8''{filename}",
            'X-Content-Type-Options': 'nosniff',
        })

    @app.get('/tasks/{task_id}/stage-deliveries/{delivery_id}')
    def stage_package(task_id: str, delivery_id: str):
        name, content = service.stage_package(task_id, delivery_id)
        return Response(content, media_type='application/zip', headers={
            'Content-Disposition': f"attachment; filename*=UTF-8''{quote(name, safe='')}",
            'X-Content-Type-Options': 'nosniff',
        })

    _add_recovery_routes(app, service)
    _add_knowledge_routes(app, service)


def _add_recovery_routes(app, service) -> None:
    @app.post('/tasks/{task_id}/takeover')
    def takeover(task_id: str, body: TakeoverBody):
        return success(service.takeover(task_id, resume=body.resume))

    @app.post('/tasks/{task_id}/exit-reviews/{review_work_order_id}/re-review')
    def re_review(task_id: str, review_work_order_id: str, body: ReviewCorrectionBody):
        return success(service.re_review(task_id, review_work_order_id, reason=body.reason))

    @app.post('/tasks/{task_id}/publication/retry')
    def retry_publication(task_id: str):
        return success(service.retry_publication(task_id))


def _add_knowledge_routes(app, service) -> None:
    @app.get('/tasks/{task_id}/knowledge')
    def knowledge(task_id: str, query: str = ''):
        return success(service.knowledge(task_id, query=query))

    @app.post('/tasks/{task_id}/knowledge/{action}')
    def knowledge_action(task_id: str, action: str, body: ActionBody):
        return success(service.knowledge_action(task_id, action, body.payload))

    @app.post('/tasks/{task_id}/learning/{action}')
    def learning_action(task_id: str, action: str, body: ActionBody):
        return success(service.learning_action(task_id, action, body.payload))
