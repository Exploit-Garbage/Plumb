import type { SourceExperimentReport, SourceResearchReport } from './researchTypes'
import type { ProductResearchState, ResearchRegime } from './productTypes'

// Client-side mirrors of the API shapes (docs/06 §4 P3). These describe what the FastAPI control plane
// returns, not what Plumb stores — the backend is the source of truth. Kept intentionally loose where
// the backend's dicts are open-ended (coverage rows, usage roll-up) so a backend field addition does
// not break the build; the UI reads the fields it shows and passes the rest through.

// The one response envelope every endpoint wears (patterns.md): data on success, error on failure.
export interface Envelope<T> {
  success: boolean
  data: T | null
  error: string | null
}

// Observed usage stays separate from unknown actual totals; there are no task budget caps.
export interface ObservedUsage {
  rounds: number | null
  tokens: number | null
  wall_clock_s: number | null
  cost_usd: number | null
  rounds_complete: boolean
  tokens_complete: boolean
  cost_complete: boolean
  wall_clock_complete: boolean
}

// POST /tasks — the contract that originates a task: authorized scope, goal and readable paths.
export interface StartRequest {
  scope: string
  goal: string
  read_roots: string[]
  workflow?: 'adaptive' | 'source'
}

// GET /tasks/{id} — the cheap "where are we" read.
export interface TaskStatus {
  task_id: string
  status: string
  stop_reason: string | null
  goal: string
  research_start?: ResearchStart | null
  planning?: PlanningStatus | null
  historical_planning_faults?: HistoricalPlanningFault[]
  pause?: { reason?: string; source?: string } | null
  cleanup_pending?: { blocked?: boolean; reason?: string; dependency_only?: boolean } | null
  execution_failures?: ExecutionFailure[]
  environment?: ResearchSummary['environment']
  current_blockers?: ResearchBlocker[]
  progress_axes?: ProgressAxes
  settlement?: SettlementSummary
  health?: TaskHealthSummary
  scope: string
  read_roots?: string[]
  source_experiment_authorized?: boolean
  research_regime?: ResearchRegime | null
  execution_mode?: string
  goal_criteria?: string[]
  debug?: boolean
  debug_expert?: string
  scheduler?: Record<string, unknown> | null
  scheduling?: SchedulingStatus
  approval: 'pending_approval' | 'approved' | 'rejected' | 'stopped'
  converged: boolean
  work_orders_by_status: Record<string, string[]>
  budget_observed?: ObservedUsage
  leader_inputs?: LeaderInput[]
  leader_input_recording_reason?: string
}

export interface LeaderInput {
  input_id: string
  text: string
  status: 'queued' | 'assessed' | 'recorded' | 'cancelled'
  reason?: string
  assessment?: {
    disposition: 'accepted' | 'partial' | 'deferred' | 'rejected'
    reason: string
    next_step: string
  }
}

export interface PlanningStatus {
  state: 'blocked'
  reason: string
  failure_kind?: string
  active_expert_count: number
}

export interface HistoricalPlanningFault {
  session_id: string
  failure_kind: string
  reason: string
  state: string
  recorded_at: number | null
  resolved_at: number | null
  resolution: string | null
}

export interface ProgressAxes {
  activity: {
    lead_sessions: number
    research_sessions: number
    report_review_sessions: number
    active_sessions: number
    lab_operations: { total: number; succeeded: number; failed: number; cancelled: number; running: number }
  }
  work: {
    completed_ports: string[]
    spine_stage: string
    research_work_counts: Record<string, number>
    reporting_work_counts: Record<string, number>
    executed_research_work_orders: number
    waiting_unexecuted_work_orders: string[]
    last_executed_work_order: { work_order_id: string; expert_id: string; status: string; attempts: number } | null
  }
  goal: {
    verified: boolean
    static_candidates: number
    dynamic_confirmed: number
    zero_days_exported: number
    exhaustion_proven: boolean | null
  }
}

export interface SettlementSummary {
  original_goal: { status: string; verified: boolean; delivery_id: string | null; assessment_status?: string }
  formal_report: { status: string; delivery_id: string | null; publication_status: string }
  blocked_snapshot: { status: string; acceptance_effect: string; delivery_id: string | null; current: boolean }
  cleanup: { status: string; cleanup_confirmed: boolean | null; scope: string; untracked_remote_applications: string }
}

export interface TaskHealthSummary {
  state: 'healthy' | 'warning' | 'stalled' | 'blocked'
  terminal_classification: string
  warnings: { code: string; severity: 'info' | 'warn' | 'error'; message: string }[]
}

export interface SchedulingStatus {
  max_inflight: number
  max_inflight_per_task: number
  provider_max_inflight: number | null
  provider_id: string
  active_total: number
  active_task: number
  active_provider: number
  roles: Record<string, number>
  reviewing_count: number
  rework_count: number
  format_repair_count?: number
  active_sessions: {
    session_id: string
    agent_id: string | null
    work_order_id: string
    expert_id: string
    role: string
  }[]
  waiting: { work_order_id: string; expert_id: string; kind: string; reason: string }[]
}

// One rejected proposal in a planning round (profile + why the gate refused it).
export interface RejectedProposal {
  profile_id: string
  reason: string
}

// GET /tasks/{id}/plan — the result of running one planning round (held pending approval).
export interface PlanResult {
  planned: boolean
  converged: boolean
  reason?: string
  dispatched?: string[]
  materialized?: string[]
  rejected?: RejectedProposal[]
  narrative?: string
  stop_recommendation?: boolean
  plan_rejected?: boolean
}

// One criterion row in the coverage matrix (docs/02 §4). Open-ended beyond the fields the UI shows.
export interface CoverageRow {
  criterion_id: string
  verdict: string
  [key: string]: unknown
}

export interface GoalSummary {
  criteria: string[]
  verified: boolean
  verification_work_order_id: string | null
  verification_delivery_id: string | null
  verification_disposition: string | null
  coverage: CoverageRow[]
  open_criteria: CoverageRow[]
  feedback: string | null
  assessment_status?: 'pending' | 'valid' | 'invalid'
  assessment_current?: boolean
  author_coverage?: CoverageRow[]
  verification_checks?: DeliveryCheck[]
}

export type DeliveryCheck =
  | { item_id: string; verdict: string; reason: string }
  | { path: string; code: string; message: string }

export interface StageDelivery {
  delivery_id: string
  title: string
  directory: string
  archive_path?: string
  package_error?: string
  package_issues?: string[]
  navigation_entry?: string
  publication_scope?: 'accepted_stage_materials' | 'limited_report'
  artifacts: { relative_path: string; artifact_ref: string; bytes: number; path: string }[]
}

export interface PublicationStatus {
  status: 'not_evaluated' | 'outdated' | 'failed' | 'blocked' | 'empty' | 'partial' | 'published'
  reason: string
  diagnostics?: { poc_id?: string; chain_id?: string; code?: string; reason: string }[]
}

// GET /tasks/{id}/report — the full convergence read.
export interface ReportResult {
  task_id: string
  status: string
  stop_reason: string | null
  planning?: PlanningStatus | null
  historical_planning_faults?: HistoricalPlanningFault[]
  progress_axes?: ProgressAxes
  settlement?: SettlementSummary
  health?: TaskHealthSummary
  converged: boolean
  coverage: CoverageRow[]
  open_criteria: CoverageRow[]
  work_orders_by_status: Record<string, string[]>
  usage: Record<string, unknown> | null
  goal?: GoalSummary | null
  debug?: boolean
  debug_expert?: string
  source_research?: SourceResearchReport
  source_experiment?: SourceExperimentReport
  product_research?: ProductResearchState
  expert_deliveries?: ExpertDelivery[]
  stage_deliveries?: StageDelivery[]
  publication?: PublicationStatus
  execution_failures?: ExecutionFailure[]
  research_summary?: ResearchSummary
  leader_inputs?: LeaderInput[]
}

export interface ResearchSummary {
  objective: string
  research_start?: ResearchStart | null
  unresolved: string[]
  current_blockers?: ResearchBlocker[]
  continuation?: { action: string; command: string | null; automatic_resume: boolean; reason: string }
  constrained_report?: {
    report_kind: string
    acceptance_effect: string
    formal_report_review_status?: string
    original_goal_achieved?: boolean
    artifact_snapshot_current: boolean
    report_path?: string
  }
  environment: {
    stage: string; status: string; material_ready: boolean; service_ready: boolean; lead_managed?: boolean
  } | null
  outstanding: {
    work_order_id: string
    expert_id: string
    status: string
    phase: string
    wait_reason: string
    delivery_reason?: string
    upstream_work_order_ids: string[]
    host_refusals?: { refusal_id: string; reason: string }[]
    prerequisites: {
      request_id: string
      status: string
      producer_work_order_id: string | null
      blocker_code: string | null
      resume_condition: string | null
    }[]
  }[]
}

export interface ResearchBlocker {
  work_order_id: string
  code: string
  category: string
  owner: string
  reason: string
  resume_condition: string
  required: boolean
}

export interface ResearchStart {
  submitted_at: number | null
  material: { lower: number | null; upper: number | null; source_ids: string[] } | null
  research: { lower: number | null; upper: number | null; source_ids: string[] } | null
  result: { lower: number | null; upper: number | null; source_ids: string[] } | null
  research_delay_s: TimingInterval
  result_delay_s: TimingInterval
  material_wait_s: TimingInterval
  qualification: string
  note: string
}

export interface TimingInterval {
  lower: number | null
  upper: number | null
  status: 'met' | 'missed' | 'unknown'
}

export interface ExecutionFailure {
  session_id: string
  work_order_id: string | null
  expert_id: string
  phase: string
  error_kind?: string
  reason: string
  retry_state: string
  cleanup_confirmed: boolean | null
}

export interface ExpertDelivery {
  work_order_id: string
  expert_id: string
  session_id: string
  attempt: number
  status: string
  disposition: string
  reason: string
  accepted: boolean
  checks: DeliveryCheck[]
  review_coverage: { item_id: string; verdict: string; reason: string }[]
  artifacts: { relative_path: string; media_type: string; artifact_ref: string; bytes: number }[]
}

// The approve/reject/stop/notes mutations each return a small ack dict.
export interface ControlResult {
  approval?: string
  dispatched?: string[]
  converged?: boolean
  status?: string
  note_recorded?: boolean
  input_id?: string
  audience?: string
}
