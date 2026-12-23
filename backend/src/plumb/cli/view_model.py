"""Plain-human-Chinese read-only ViewModel, L1/L2/L3 milestone router, and 4-slot hysteresis scheduler.

Strictly upholds core architectural redlines while removing all bureaucratic disclaimers, internal field
names (e.g. acceptance_effect=none), and cryptic jargon:
- Work-order completion uses cyan ('▪ 这位专家已完成'); emerald green ('✔') is exclusively
  reserved for independently verified Goal and independently reviewed Formal Report.
- Four-way settlement (Goal / Formal Report / Blocked Snapshot / Environment Cleanup) stays
  orthogonally separated; untracked remote layers stay honestly marked unknown.
- Abnormally cancelled research orders (outside exploratory_wait_closed_on_goal_verified)
  are always surfaced explicitly and never silently evaporated.
"""

from dataclasses import dataclass, field
from datetime import datetime
import time

from plumb.cli.cleanup_display import display_status
from plumb.cli.delivery_display import extract_zero_day_findings
from plumb.cli.expert_projection import expert_rows
from plumb.cli.markdown_ft import Fragment, FragmentLine, cell_width, clip_cells, pad_cells
from plumb.cli.working import elapsed_text, frame_at

# Plain human Chinese stage labels (no military/tactical jargon, no linear percentage illusion).
STAGE_LABELS = {
    'unobserved': '准备开始',
    'deploying': '部署测试环境',
    'deployment_ready': '环境已就绪',
    'extracted': '已提取代码',
    'restored': '已还原源码',
    'routes_mapped': '已梳理接口',
    'static_audited': '静态排查中',
    'dynamically_probed': '实机验证中',
    'chained': '利用链已跑通',
    'poc_verified': '复现脚本已验证',
    'report_reviewed': '最终报告已复核',
}

EXPERT_STATUS_LABELS = {
    'running': '正在排查',
    'review_running': '正在复核',
    'reviewing': '等待复核',
    'rework': '需要补充材料',
    'format_repair': '修正输出格式',
    'format_repair_running': '正在修正格式',
    'waiting': '等待前置步骤',
    'external_input': '需要你补充信息',
    'blocked': '遇到阻碍',
    'failed': '执行出错',
    'completed': '这位专家已完成',
    'accepted': '这位专家已完成',
    'paused': '已暂停',
    'cancelled': '已停止',
    'cleanup_pending': '等待环境清理确认',
    'planned': '待开始',
    'idle': '空闲',
}

_EXPLORATORY_CLOSE_REASON = 'exploratory_wait_closed_on_goal_verified'


@dataclass(frozen=True, slots=True)
class SettlementPill:
    key: str
    icon: str
    label: str
    style: str


@dataclass(frozen=True, slots=True)
class ExpertSlot:
    slot_index: int
    agent_id: str
    name: str
    status: str
    icon: str
    icon_style: str
    activity: str
    elapsed: str
    tier: int
    work_order_id: str | None = None


@dataclass(frozen=True, slots=True)
class MilestoneChip:
    key: str
    icon: str
    style: str
    timestamp: str
    text: str


@dataclass(frozen=True, slots=True)
class CleanupOperationItem:
    operation_id: str
    label: str
    confirmed: bool
    status: str


@dataclass(frozen=True, slots=True)
class ResearchViewModel:
    mode_kind: str  # 'chat' | 'running' | 'paused' | 'cleanup' | 'blocked' | 'done'
    mode_label: str
    mode_style: str
    stage_text: str
    stage_locked_reason: str
    static_candidates: int
    dynamic_confirmed: int
    observations_count: int
    zero_days: tuple[dict, ...]
    settlement_pills: tuple[SettlementPill, ...]
    slots: tuple[ExpertSlot, ...]
    active_count: int
    total_experts: int
    overflow_active: int
    abnormal_cancelled: int
    queued_messages: int
    reply_state: str
    causal_badges: dict[str, tuple[str, str]]
    cleanup_items: tuple[CleanupOperationItem, ...]
    untracked_remote_unknown: bool
    elapsed: str
    spinner: str
    has_active_task: bool
    pending_candidates: int = 0
    excluded_candidates: int = 0
    condition_blocked_candidates: int = 0
    attack_chains: int = 0
    verified_pocs: int = 0
    has_funnel_breakdown: bool = False
    is_draining: bool = False


class SwarmSlotScheduler:
    """5-tier deterministic attention scheduler with 3.0s dwell lease and slot index affinity."""

    DWELL_SECONDS = 3.0
    MAX_SLOTS = 4

    def __init__(self, *, max_slots: int = MAX_SLOTS, dwell_s: float = DWELL_SECONDS):
        self.max_slots = max_slots
        self.dwell_s = dwell_s
        # slot_index -> (agent_id, entered_at, tier)
        self._slots: dict[int, tuple[str, float, int]] = {}
        self._seen_since: dict[str, float] = {}

    def reset(self):
        self._slots.clear()
        self._seen_since.clear()

    def schedule(
        self,
        rows: list[dict],
        *,
        now: float,
        has_cleanup_pending: bool = False,
        has_queued_leader_input: bool = False,
    ) -> tuple[tuple[ExpertSlot, ...], int, int]:
        """Select up to ``max_slots`` experts with stable slot indices and anti-flicker hysteresis."""
        ranked = []
        by_id: dict[str, tuple[int, dict]] = {}
        for row in rows:
            agent_id = row['agent_id']
            tier = self._tier_for(row, has_cleanup_pending=has_cleanup_pending)
            by_id[agent_id] = (tier, row)
            if tier < 4:
                self._seen_since.setdefault(agent_id, now)
                ranked.append((tier, row.get('work_order_id') or '', agent_id, row))
            else:
                self._seen_since.pop(agent_id, None)

        _CLOSURE_PRIORITY_NAMES = ('poc_author', 'PoC', 'review_attack_validator', 'report_writer', '报告', 'report_compliance')

        def _closure_rank(row: dict) -> int:
            ident = f"{row.get('expert_id') or ''} {row.get('name') or ''}"
            return 0 if any(tok in ident for tok in _CLOSURE_PRIORITY_NAMES) else 1

        ranked.sort(key=lambda item: (item[0], _closure_rank(item[3]), item[1], item[2]))
        _RUNNING_SLOT_STATUSES = frozenset({'running', 'review_running', 'format_repair_running'})
        active_total = sum(
            1 for item in ranked if (item[3].get('status') or '') in _RUNNING_SLOT_STATUSES
        )

        # 1. Retain existing slotted agents that haven't retired (tier < 4)
        next_slots: dict[int, tuple[str, float, int]] = {}
        kept_ids: set[str] = set()
        for slot_idx in sorted(self._slots):
            agent_id, entered_at, _old_tier = self._slots[slot_idx]
            info = by_id.get(agent_id)
            if info is None:
                continue
            tier, _row = info
            if tier >= 4:
                continue
            next_slots[slot_idx] = (agent_id, entered_at, tier)
            kept_ids.add(agent_id)

        # 2. Preempt T2/T3 slots if T0/T1 urgent candidates arrive, or expired dwell slots for higher priority
        candidates = [item for item in ranked if item[2] not in kept_ids]
        for tier, _wo, agent_id, _row in candidates:
            free_idx = next((i for i in range(self.max_slots) if i not in next_slots), None)
            if free_idx is not None:
                next_slots[free_idx] = (agent_id, now, tier)
                kept_ids.add(agent_id)
                continue
            victim_idx = self._find_preempt_victim(next_slots, incoming_tier=tier, now=now)
            if victim_idx is not None:
                old_id = next_slots[victim_idx][0]
                kept_ids.discard(old_id)
                next_slots[victim_idx] = (agent_id, now, tier)
                kept_ids.add(agent_id)

        self._slots = next_slots
        result: list[ExpertSlot] = []
        for idx in sorted(next_slots):
            agent_id, entered_at, tier = next_slots[idx]
            row = by_id[agent_id][1]
            result.append(self._to_slot(idx, row, tier=tier, since=self._seen_since.get(agent_id, entered_at), now=now))
        overflow = max(0, len(ranked) - len(result))
        return tuple(result), active_total, overflow

    def _find_preempt_victim(self, slots: dict[int, tuple[str, float, int]], *, incoming_tier: int, now: float) -> int | None:
        # T0/T1 may preempt T2/T3 immediately regardless of dwell lease; T2 respects 3.0s dwell.
        # Evict lowest-priority (largest tier), longest-dwelling (largest now - entered_at) slot first.
        victims = []
        for idx, (_aid, entered_at, slot_tier) in slots.items():
            if incoming_tier < slot_tier:
                if incoming_tier <= 1 or (now - entered_at) >= self.dwell_s:
                    victims.append((slot_tier, now - entered_at, idx))
        if not victims:
            return None
        victims.sort(reverse=True)
        return victims[0][2]

    def _tier_for(self, row: dict, *, has_cleanup_pending: bool) -> int:
        status = row.get('status') or ''
        if status in ('cleanup_pending', 'external_input', 'blocked', 'failed', 'format_blocked'):
            return 0
        if has_cleanup_pending and status in ('pausing', 'cancelling'):
            return 0
        if status == 'review_running' or row.get('role') == '独立准出复核' and status == 'running':
            return 1
        if status in ('running', 'rework', 'format_repair_running', 'format_repair'):
            return 2
        if status in ('waiting', 'reviewing', 'startup_retry', 'provider_retry'):
            return 3
        return 4

    def _to_slot(self, idx: int, row: dict, *, tier: int, since: float, now: float) -> ExpertSlot:
        status = row.get('status') or 'idle'
        if status in ('running', 'review_running', 'format_repair_running'):
            icon, icon_style = frame_at(now), 'class:work.active'
            elapsed = elapsed_text(since, now)
        elif status == 'external_input':
            icon, icon_style = '✋', 'class:state.warn'
            elapsed = '待补充'
        elif status in ('blocked', 'failed', 'format_blocked', 'cleanup_pending'):
            icon, icon_style = '✕', 'class:state.danger'
            elapsed = '受阻'
        elif status in ('waiting', 'reviewing', 'rework', 'startup_retry', 'provider_retry'):
            icon, icon_style = '⏸', 'class:work.wait'
            elapsed = '—'
        else:
            icon, icon_style = '▪', 'class:work.done'
            elapsed = elapsed_text(since, now)

        activity = self._human_activity(row, status)
        return ExpertSlot(
            slot_index=idx,
            agent_id=row['agent_id'],
            name=row.get('name') or row['agent_id'],
            status=status,
            icon=icon,
            icon_style=icon_style,
            activity=activity,
            elapsed=elapsed,
            tier=tier,
            work_order_id=row.get('work_order_id'),
        )

    def _human_activity(self, row: dict, status: str) -> str:
        if status == 'external_input':
            return '需要你补充外部信息（按 Shift+Tab 到上方卡片填写）'
        if row.get('wait_reason'):
            return f'等待前置：{row["wait_reason"]}'
        action = (row.get('action') or '').strip()
        if action and '公开进展' not in action:
            return action
        if status in ('completed', 'accepted'):
            return '这位专家已完成 · 分析记录已归档'
        question = (row.get('question') or '').strip()
        if question and question != '尚无关联研究问题':
            return question
        return EXPERT_STATUS_LABELS.get(status, '处理中')


class MilestoneRouter:
    """L1/L2/L3 event router producing compact single-line human milestones with failure+recovery pairs."""

    def __init__(self):
        self._last_stage: str | None = None
        self._last_service_ready: bool | None = None
        self._active_faults: dict[str, tuple[str, str]] = {}  # owner_key -> (fault_label, expert_name)
        self._emitted_keys: set[str] = set()
        self._chips: list[MilestoneChip] = []

    def reset(self):
        self._last_stage = None
        self._last_service_ready = None
        self._active_faults.clear()
        self._emitted_keys.clear()
        self._chips.clear()

    def update(self, state: dict, agents: list[dict], *, now: float | None = None) -> tuple[MilestoneChip, ...]:
        ts = _clock_str(now)
        axes = state.get('progress_axes') if isinstance(state, dict) else None
        if isinstance(axes, dict):
            work = axes.get('work') or {}
            stage = work.get('spine_stage')
            if stage and stage != 'unobserved' and stage != self._last_stage:
                label = STAGE_LABELS.get(stage, stage)
                self._emit(
                    f'stage:{stage}',
                    icon='◈',
                    style='class:milestone.info',
                    timestamp=ts,
                    text=f'研究阶段推进：{label}',
                )
                self._last_stage = stage

        # Environment readiness transitions (explicitly honor invalidate -> needs_reverify)
        env = state.get('environment') if isinstance(state, dict) else None
        if isinstance(env, dict) and 'service_ready' in env:
            ready = bool(env.get('service_ready'))
            if self._last_service_ready is not None and ready != self._last_service_ready:
                if ready:
                    self._emit(
                        f'env_ready:{len(self._chips)}',
                        icon='✓',
                        style='class:milestone.recover',
                        timestamp=ts,
                        text='测试环境已通过实际检查，可以开始实机验证',
                    )
                else:
                    reason = env.get('invalidated_reason') or '环境状态发生变化'
                    self._emit(
                        f'env_unready:{len(self._chips)}',
                        icon='🔒',
                        style='class:milestone.warn',
                        timestamp=ts,
                        text=f'测试环境需要重新确认（{reason}），当前仅进行静态排查',
                    )
            self._last_service_ready = ready

        # Progress events: L1 milestones + failure/recovery pairing
        progress = state.get('progress') if isinstance(state, dict) else ()
        for event in progress or ():
            phase = event.get('phase') or ''
            owner = event.get('expert_id') or '专家'
            wo = event.get('work_order_id') or ''
            owner_key = f'{owner}:{wo}'
            if phase in ('provider_retry', 'startup_retry', 'format_repair', 'format_repair_running'):
                fault_label = {
                    'provider_retry': '模型限流自动重试中',
                    'startup_retry': '启动重试中',
                    'format_repair': '正在修正输出格式',
                    'format_repair_running': '正在修正输出格式',
                }[phase]
                self._active_faults[owner_key] = (fault_label, owner)
                self._emit(
                    f'fault:{event.get("id") or owner_key}:{phase}',
                    icon='⚡',
                    style='class:milestone.warn',
                    timestamp=ts,
                    text=f'{owner} 遇到临时波动（{fault_label}）',
                )
            elif phase in ('running', 'accepted', 'ready', 'completed') and owner_key in self._active_faults:
                _fault, name = self._active_faults.pop(owner_key)
                self._emit(
                    f'recover:{event.get("id") or owner_key}:{phase}',
                    icon='✓',
                    style='class:milestone.recover',
                    timestamp=ts,
                    text=f'已恢复 · {name} 继续推进检查',
                )
            if phase == 'accepted' and event.get('stage') == 'research' and event.get('observations'):
                obs = str(event['observations'][0])
                self._emit(
                    f'accepted:{event.get("id") or wo}',
                    icon='▪',
                    style='class:work.done',
                    timestamp=ts,
                    text=f'{owner} 完成阶段检查：{obs}',
                )
            elif phase == 'external_input':
                self._emit(
                    f'ext:{event.get("id") or wo}',
                    icon='✋',
                    style='class:milestone.warn',
                    timestamp=ts,
                    text=f'{owner} 需要你补充外部信息，可按 Shift+Tab 在上方卡片填写',
                )
            elif phase in ('blocked', 'failed', 'format_blocked', 'cleanup_pending') and state.get('status') in (
                'blocked', 'failed', 'pausing', 'cancelling',
            ):
                reason = event.get('text') or event.get('delivery_reason') or '检查受阻'
                self._emit(
                    f'blocked:{event.get("id") or wo}:{phase}',
                    icon='✕',
                    style='class:milestone.danger',
                    timestamp=ts,
                    text=f'{owner} 遇到阻碍：{reason}',
                )

        # Cross-expert handoffs
        for handoff in (state.get('research_handoffs') or ()) if isinstance(state, dict) else ():
            key = f'handoff:{handoff.get("key")}'
            text = handoff.get('text') or ''
            if text:
                self._emit(key, icon='→', style='class:milestone.info', timestamp=ts, text=f'成果交接：{text}')

        return tuple(self._chips)

    def _emit(self, key: str, *, icon: str, style: str, timestamp: str, text: str) -> None:
        if key in self._emitted_keys:
            return
        self._emitted_keys.add(key)
        self._chips.append(MilestoneChip(key=key, icon=icon, style=style, timestamp=timestamp, text=text))


def build_research_view_model(
    controller,
    *,
    scheduler: SwarmSlotScheduler | None = None,
    now: float | None = None,
) -> ResearchViewModel:
    """Build a 100% plain-human-Chinese, redline-faithful ViewModel for the interactive TUI."""
    wall_now = time.monotonic() if now is None else now
    state = controller.state if isinstance(controller.state, dict) else {}
    agents = list(getattr(controller, 'agents', ()) or ())
    task_id = getattr(controller, 'task_id', None) or state.get('task_id')
    status = display_status(state) if state else ''
    working = bool(getattr(controller, 'working', False))
    active_any = working or any(agent.get('status') == 'running' for agent in agents)

    axes = state.get('progress_axes') if isinstance(state.get('progress_axes'), dict) else {}
    activity_axes = axes.get('activity') if isinstance(axes.get('activity'), dict) else {}
    work_axes = axes.get('work') if isinstance(axes.get('work'), dict) else {}
    goal_axes = axes.get('goal') if isinstance(axes.get('goal'), dict) else {}
    active_sessions = int(activity_axes.get('active_sessions', 0) or 0)
    is_draining = bool(active_any or active_sessions > 0 or (getattr(controller, 'exiting', False) and task_id))

    # 1. Mode pill
    if status == 'cleanup_pending' or (getattr(controller, 'exiting', False) and task_id):
        if is_draining:
            mode_kind, mode_label, mode_style = 'cleanup', '🧹 正在清理环境', 'class:frame.title.mode.cleanup'
        else:
            mode_kind, mode_label, mode_style = (
                'cleanup', '⚠ 远端清理未确认 · 输入 /continue 核对恢复', 'class:frame.title.mode.cleanup',
            )
    elif status in ('pausing', 'cancelling'):
        if is_draining:
            mode_kind, mode_label, mode_style = 'cleanup', '🧹 正在停止并清理', 'class:frame.title.mode.cleanup'
        else:
            mode_kind, mode_label, mode_style = (
                'cleanup', '⏸ 已挂起等待清理确认 · 输入 /continue 恢复', 'class:frame.title.mode.cleanup',
            )
    elif status == 'running' or active_any:
        mode_kind, mode_label, mode_style = 'running', '⚡ 研究运行中', 'class:frame.title.mode.run'
    elif status == 'paused':
        mode_kind, mode_label, mode_style = 'paused', '⏸ 研究已暂停 · 可继续聊天', 'class:frame.title.mode.paused'
    elif status in ('blocked', 'failed'):
        mode_kind, mode_label, mode_style = 'blocked', '⚠ 研究暂时受阻 · 可继续聊天', 'class:frame.title.mode.paused'
    elif status == 'completed':
        mode_kind, mode_label, mode_style = 'done', '▪ 本轮研究已结束 · 可继续聊天', 'class:frame.title.mode.chat'
    else:
        mode_kind, mode_label, mode_style = 'chat', '💬 仅聊天 · 研究未启动', 'class:frame.title.mode.chat'

    # 2. Non-linear stage track + dynamic readiness lock
    stage_key = work_axes.get('spine_stage') or 'unobserved'
    stage_text = STAGE_LABELS.get(stage_key, '进行中')

    stage_locked_reason = ''
    env = state.get('environment') if isinstance(state.get('environment'), dict) else {}
    env_degraded = bool(
        env.get('needs_reverify')
        or env.get('status') in ('static_only', 'blocked', 'failed')
        or env.get('blockers')
    )
    if env_degraded or status == 'static_only':
        stage_locked_reason = (
            '🔒 仅静态排查（环境待复验）' if env.get('needs_reverify') else '🔒 仅静态排查（环境未就绪）'
        )
    elif goal_axes.get('exhaustion_proven') is True and status == 'blocked':
        stage_locked_reason = '主要路径已查完，未发现可复现漏洞'

    # 3. Evidence funnel counts (strictly separated orthogonal stages)
    static_candidates = int(goal_axes.get('static_candidates', 0) or 0)
    dynamic_confirmed = int(goal_axes.get('dynamic_confirmed', 0) or 0)
    has_funnel_breakdown = any(
        key in goal_axes
        for key in ('pending_candidates', 'excluded_candidates', 'condition_blocked_candidates',
                    'attack_chains', 'verified_pocs')
    )
    pending_candidates = int(goal_axes.get('pending_candidates', static_candidates) or 0)
    excluded_candidates = int(goal_axes.get('excluded_candidates', 0) or 0)
    condition_blocked_candidates = int(goal_axes.get('condition_blocked_candidates', 0) or 0)
    attack_chains = int(goal_axes.get('attack_chains', 0) or 0)
    verified_pocs = int(goal_axes.get('verified_pocs', 0) or 0)
    observations_count = int(work_axes.get('executed_research_work_orders', 0) or 0)
    zero_days = tuple(_collect_zero_days(controller, state))

    # 4. Four-way orthogonal settlement pills (zero boilerplate, 100% redline faithful)
    settlement_pills, untracked_unknown = _build_settlement_pills(state, is_draining=is_draining)

    # 5. Abnormal cancelled obligation check (fail-closed on both real list[str] and list[dict] schemas)
    abnormal_cancelled = _count_abnormal_cancelled(state, agents)

    # 6. Expert slots via 5-tier hysteresis scheduler
    entries = controller.transcript.visible(details=True) if getattr(controller, 'transcript', None) else ()
    rows = expert_rows(agents, entries, state)
    sched = scheduler or SwarmSlotScheduler()
    cleanup_raw = state.get('cleanup_pending')
    has_cleanup = bool(
        isinstance(cleanup_raw, dict)
        and cleanup_raw.get('blocked', True)
        and not cleanup_raw.get('dependency_only')
    )
    queued_leader = any(row.get('status') == 'queued' for row in state.get('leader_inputs', ()))
    slots, active_count, overflow = sched.schedule(
        rows, now=wall_now, has_cleanup_pending=has_cleanup, has_queued_leader_input=queued_leader,
    )

    # 7. User message causal badges (3-stage progression)
    causal_badges = _build_causal_badges(controller, state)

    # 8. Cleanup operation receipt checklist
    cleanup_items = _build_cleanup_items(state)

    # 9. Elapsed & reply state
    state_since = getattr(controller, 'state_since', None)
    elapsed = elapsed_text(state_since, wall_now) if state_since is not None and active_any else ''
    spinner = frame_at(wall_now) if active_any else '●'
    queued_count = len(controller.queued_messages()) if hasattr(controller, 'queued_messages') else 0
    reply_state = _human_reply_state(getattr(getattr(controller, 'dialogue', None), 'reply_state_text', ''))

    return ResearchViewModel(
        mode_kind=mode_kind,
        mode_label=mode_label,
        mode_style=mode_style,
        stage_text=stage_text,
        stage_locked_reason=stage_locked_reason,
        static_candidates=static_candidates,
        dynamic_confirmed=dynamic_confirmed,
        observations_count=observations_count,
        zero_days=zero_days,
        settlement_pills=settlement_pills,
        slots=slots,
        active_count=active_count,
        total_experts=len(rows),
        overflow_active=overflow,
        abnormal_cancelled=abnormal_cancelled,
        queued_messages=queued_count,
        reply_state=reply_state,
        causal_badges=causal_badges,
        cleanup_items=cleanup_items,
        untracked_remote_unknown=untracked_unknown,
        elapsed=elapsed,
        spinner=spinner,
        has_active_task=bool(task_id),
        pending_candidates=pending_candidates,
        excluded_candidates=excluded_candidates,
        condition_blocked_candidates=condition_blocked_candidates,
        attack_chains=attack_chains,
        verified_pocs=verified_pocs,
        has_funnel_breakdown=has_funnel_breakdown,
        is_draining=is_draining,
    )


def _collect_zero_days(controller, state: dict) -> list[dict]:
    items = extract_zero_day_findings(state)
    if items:
        return items
    cached = getattr(controller, '_cached_zero_days', None)
    return list(cached) if cached else []


def _build_settlement_pills(state: dict, *, is_draining: bool = False) -> tuple[tuple[SettlementPill, ...], bool]:
    settlement = state.get('settlement') if isinstance(state.get('settlement'), dict) else {}
    if not settlement:
        return (), False
    pills: list[SettlementPill] = []

    # 1. Original Goal (ONLY emerald green when independently verified!)
    og = settlement.get('original_goal') or {}
    if og.get('verified'):
        pills.append(SettlementPill('goal', '✔', '目标已达成', 'class:verdict.ok.pill'))
    else:
        pills.append(SettlementPill('goal', '○', '目标待验收', 'class:verdict.pending'))

    # 2. Formal Report (ONLY emerald green when independently reviewed!)
    fr = settlement.get('formal_report') or {}
    fr_status = fr.get('status', 'absent')
    if fr_status == 'reviewed':
        pills.append(SettlementPill('report', '✔', '报告已复核', 'class:verdict.ok.pill'))
    elif fr_status == 'present_unreviewed':
        pills.append(SettlementPill('report', '◔', '报告待复核', 'class:state.warn'))
    elif fr_status == 'stale':
        pills.append(SettlementPill('report', '↻', '报告需重新复核', 'class:state.warn'))
    else:
        pills.append(SettlementPill('report', '○', '正式报告未生成', 'class:verdict.pending'))

    # 3. Blocked Snapshot (strictly amber warning pill, never confused with findings)
    bs = settlement.get('blocked_snapshot') or {}
    if bs.get('delivery_id'):
        label = '卡住时的现场记录（非最终结论）' if bs.get('current', True) else '较早的卡住现场记录（非最终结论）'
        pills.append(SettlementPill('blocked_snapshot', '⚑', label, 'class:state.warn.pill'))

    # 4. Environment Cleanup (strict receipt honesty)
    cl = settlement.get('cleanup') or {}
    cl_status = cl.get('status', 'unknown')
    untracked = str(cl.get('untracked_remote_applications', 'unknown')) == 'unknown'
    cleanup_raw = state.get('cleanup_pending')
    owned_cleanup = bool(
        isinstance(cleanup_raw, dict)
        and cleanup_raw.get('blocked', True)
        and not cleanup_raw.get('dependency_only')
    )
    dep_cleanup = bool(
        isinstance(cleanup_raw, dict)
        and cleanup_raw.get('blocked')
        and cleanup_raw.get('dependency_only')
    )
    if cl_status == 'confirmed':
        if untracked:
            pills.append(SettlementPill('cleanup', '⚠', '已清理登记项（其余远端进程未知）', 'class:state.warn'))
        else:
            pills.append(SettlementPill('cleanup', '⛨', '环境已清理', 'class:work.done'))
    elif owned_cleanup and is_draining:
        pills.append(SettlementPill('cleanup', '🧹', '正在清理环境', 'class:state.danger'))
    elif dep_cleanup:
        pills.append(SettlementPill('cleanup', '⚠', '等待同节点其他任务完成清理', 'class:state.warn'))
    elif owned_cleanup or cl_status == 'unconfirmed':
        pills.append(SettlementPill('cleanup', '✕', '远端清理未确认', 'class:state.danger.pill'))
    else:
        pills.append(SettlementPill('cleanup', '?', '暂无清理记录', 'class:text.muted'))

    return tuple(pills), untracked


def _count_abnormal_cancelled(state: dict, agents: list[dict] | tuple[dict, ...] = ()) -> int:
    """Count abnormally cancelled research work orders (fail-closed across real service & mock schemas).

    Strictly honors workflow/conductor/coverage.py redline: ONLY skips cancelled work orders
    explicitly proven to be closed by exploratory_wait_closed_on_goal_verified, exit reviews, or host:limited_report.
    """
    if isinstance(state.get('abnormal_cancelled_work_orders'), (list, tuple)):
        return len(state['abnormal_cancelled_work_orders'])
    axes = state.get('progress_axes') if isinstance(state.get('progress_axes'), dict) else {}
    work_axes = axes.get('work') if isinstance(axes.get('work'), dict) else {}
    if isinstance(work_axes.get('abnormal_cancelled_work_orders'), (list, tuple)):
        return len(work_axes['abnormal_cancelled_work_orders'])

    work_groups = state.get('work_orders_by_status') if isinstance(state.get('work_orders_by_status'), dict) else {}
    cancelled = work_groups.get('cancelled') or ()
    if not cancelled:
        return 0
    wo_by_id: dict[str, dict] = {}
    for row in state.get('work_orders') or ():
        if isinstance(row, dict) and row.get('work_order_id'):
            wo_by_id[row['work_order_id']] = row
    for agent in (*agents, *(state.get('research_members') or ())):
        if not isinstance(agent, dict):
            continue
        for row in agent.get('work_orders') or ():
            if isinstance(row, dict) and row.get('work_order_id'):
                wo_by_id.setdefault(row['work_order_id'], row)
    count = 0
    for item in cancelled:
        meta = item if isinstance(item, dict) else wo_by_id.get(str(item))
        if isinstance(meta, dict):
            reason = (
                meta.get('close_reason')
                or meta.get('cancel_reason')
                or meta.get('wait_reason')
                or meta.get('reason')
                or ''
            )
            stage = meta.get('research_stage') or ''
            if (
                meta.get('exit_review_for')
                or stage == 'host:limited_report'
                or reason == _EXPLORATORY_CLOSE_REASON
                or 'independent original-Goal verification' in str(reason)
            ):
                continue
        # Fail-closed: unknown/unmatched or abnormally cancelled order MUST NOT evaporate silently!
        count += 1
    return count


def _build_causal_badges(controller, state: dict) -> dict[str, tuple[str, str]]:
    badges: dict[str, tuple[str, str]] = {}
    leader_inputs = {
        row.get('input_id'): row
        for row in (state.get('leader_inputs') or ())
        if isinstance(row, dict) and row.get('input_id')
    }
    conv = getattr(controller, 'conversation', None) or {}
    for msg in conv.get('messages') or ():
        if msg.get('role') != 'user':
            continue
        mid = msg['message_id']
        if msg.get('queue_action') == 'edited':
            badges[mid] = ('已修改为新消息', 'class:text.muted')
            continue
        if msg.get('queue_action') == 'withdrawn':
            badges[mid] = ('已撤回', 'class:text.muted')
            continue
        li = leader_inputs.get(mid)
        if li:
            st = li.get('status')
            if st == 'queued':
                badges[mid] = ('🧠 Plumb 评估中', 'class:causal.assessing')
            elif st == 'assessed':
                disp = (li.get('assessment') or {}).get('disposition', '')
                if disp in ('adopted', 'accepted', 'applied'):
                    badges[mid] = ('✓ Plumb 已采纳 · 已安排检查', 'class:causal.adopted')
                elif disp == 'partial':
                    badges[mid] = ('◔ Plumb 部分采纳 · 已安排检查', 'class:causal.adopted')
                elif disp == 'deferred':
                    badges[mid] = ('⏸ Plumb 暂缓处理', 'class:state.warn')
                elif disp in ('rejected', 'declined', 'ignored'):
                    badges[mid] = ('✕ Plumb 未采纳（已记录理由）', 'class:causal.rejected')
                else:
                    badges[mid] = ('✓ Plumb 已评估', 'class:causal.adopted')
            elif st == 'recorded':
                badges[mid] = ('已记录为会话上下文', 'class:text.muted')
            elif st == 'cancelled':
                badges[mid] = ('任务已停止 · 未评估', 'class:text.muted')
            continue
        reply_status = msg.get('reply_status')
        if reply_status == 'queued':
            badges[mid] = ('⏳ 等待回复 · 空框按↑可改', 'class:causal.queued')
        elif reply_status in ('answering', 'waiting'):
            badges[mid] = ('🧠 Plumb 正在回复', 'class:causal.assessing')
        elif reply_status == 'failed':
            badges[mid] = ('✕ 回复中断 · 上方卡片可重试', 'class:causal.rejected')
        elif reply_status == 'dismissed':
            badges[mid] = ('已跳过', 'class:text.muted')
    return badges


def _build_cleanup_items(state: dict) -> tuple[CleanupOperationItem, ...]:
    cleanup = state.get('cleanup_pending')
    if not isinstance(cleanup, dict) or cleanup.get('dependency_only'):
        return ()
    items = []
    seen_ids: set[str] = set()
    for op in cleanup.get('operations') or ():
        op_id = str(op.get('operation_id') or 'op')
        seen_ids.add(op_id)
        action = str(op.get('operation') or '清理远端资源')
        node = f' ({op["node_id"]})' if op.get('node_id') else ''
        confirmed = bool(op.get('cleanup_confirmed') is True and op.get('event') == 'finished')
        items.append(CleanupOperationItem(
            operation_id=op_id,
            label=f'{action}{node}',
            confirmed=confirmed,
            status=str(op.get('status') or 'pending'),
        ))
    for sid in cleanup.get('session_ids') or ():
        sid_str = str(sid)
        if sid_str and sid_str not in seen_ids:
            seen_ids.add(sid_str)
            items.append(CleanupOperationItem(
                operation_id=sid_str,
                label='停止模型执行会话进程',
                confirmed=False,
                status='pending',
            ))
    return tuple(items)


def _human_reply_state(raw: str) -> str:
    if not raw:
        return ''
    return raw.replace('Leader', 'Plumb')


def _clock_str(now: float | None = None) -> str:
    try:
        return datetime.fromtimestamp(time.time() if now is None else now).strftime('%H:%M')
    except (OSError, OverflowError, ValueError):
        return ''


# ---- Fixed-Height Two-Gear HUD Renderers (Zero Height Jitter) ---------------

def compute_hud_expanded(rows: int, *, has_active_task: bool, user_override: bool | None) -> bool:
    """Two-gear height state machine: manual override wins, else auto-expand at rows >= 28."""
    if not has_active_task:
        return False
    if user_override is not None:
        return bool(user_override)
    return rows >= 28


def _funnel_text(vm: ResearchViewModel, *, compact: bool = False) -> str:
    zd_count = len(vm.zero_days)
    has_positive_stage = bool(vm.dynamic_confirmed or vm.attack_chains or vm.verified_pocs or zd_count)
    excluded_total = vm.excluded_candidates + vm.condition_blocked_candidates
    if vm.has_funnel_breakdown:
        cand_part = (
            f'待查{vm.pending_candidates}(排{excluded_total})'
            if excluded_total > 0 else f'待查{vm.pending_candidates}'
        )
        if compact:
            if has_positive_stage:
                zd_part = f'★0day{zd_count}' if zd_count else '0day0'
                return (
                    f'{cand_part} · 原语{vm.dynamic_confirmed} → 链{vm.attack_chains} '
                    f'→ PoC{vm.verified_pocs} → {zd_part}'
                )
            return f'{cand_part} · 原语{vm.dynamic_confirmed}'
        if has_positive_stage:
            zd_part = f'★0day {zd_count}' if zd_count else '0day 0'
            return (
                f'{cand_part} · 原语 {vm.dynamic_confirmed} → 利用链 {vm.attack_chains} '
                f'→ PoC {vm.verified_pocs} → {zd_part}'
            )
        return f'{cand_part} · 原语 {vm.dynamic_confirmed}'
    zd_part = f' · ★0day {zd_count}' if zd_count else (' · 0day 0' if vm.dynamic_confirmed else '')
    return f'候选 {vm.static_candidates} · 原语 {vm.dynamic_confirmed}{zd_part}'


def render_hud_compact_line(vm: ResearchViewModel, width: int) -> FragmentLine:
    """Strictly 1-line compact pulse HUD (used when idle, <28 rows, or manually collapsed)."""
    cols = max(24, int(width))
    parts: list[Fragment] = [(' ', ' ')]
    if not vm.has_active_task:
        text = '就绪 · 输入问题开始交流'
        if vm.reply_state:
            text = f'{vm.spinner} {vm.reply_state}'
        parts.append(('class:text.muted', clip_cells(text, cols - 2)))
        return parts

    parts.append(('class:work.active', f'{vm.spinner} '))
    stage = f'{vm.stage_text}🔒' if vm.stage_locked_reason else f'阶段: {vm.stage_text}'
    parts.append(('class:state.warn.pill' if vm.stage_locked_reason else 'class:text.primary', stage))
    if vm.elapsed:
        parts.append(('class:text.muted', f' · {vm.elapsed}'))
    parts.append(('class:surface.rule', ' │ '))
    funnel_str = _funnel_text(vm, compact=True)
    funnel_style = (
        'class:verdict.0day' if vm.zero_days
        else ('class:evidence.confirmed' if (vm.dynamic_confirmed or vm.attack_chains or vm.verified_pocs)
              else 'class:evidence.candidate')
    )
    parts.append((funnel_style, funnel_str))
    parts.append(('class:surface.rule', ' │ '))
    pending_slots = len(vm.slots) + vm.overflow_active
    if vm.active_count > 0:
        parts.append(('class:work.done', f'专家 {vm.active_count}/{vm.total_experts} 活跃'))
    elif pending_slots > 0:
        parts.append(('class:state.warn', f'挂起{pending_slots}(0活跃)'))
    else:
        parts.append(('class:text.muted', f'专家 0/{vm.total_experts}'))
    if vm.abnormal_cancelled:
        parts.append(('class:state.danger', f' · 异常停止 {vm.abnormal_cancelled}'))
    if vm.reply_state:
        parts.append(('class:text.muted', f' · {vm.reply_state}'))
    # Clip entire line safely to 1 row
    used = sum(cell_width(text) for _style, text in parts)
    if used > cols:
        plain = ''.join(text for _style, text in parts)
        return [('class:work.active', clip_cells(plain, cols))]
    return parts


def render_hud_expanded_lines(vm: ResearchViewModel, width: int) -> list[FragmentLine]:
    """Strictly 6-line fixed-height high-contrast box (1 title + 4 fixed expert slots + 1 settlement footer).

    Zero height variance during execution: unused slots render calm placeholder rows; overflow
    active experts collapse into the 4th row suffix '(+N 位并行)'.
    """
    cols = max(40, int(width))
    inner = cols - 2

    # Line 1 (Top titled border with stage & orthogonal evidence funnel)
    pending_slots = len(vm.slots) + vm.overflow_active
    if vm.active_count > 0:
        left_title = f' ⚡ 正在工作的专家 · {vm.active_count}/{vm.total_experts} 活跃 '
    elif pending_slots > 0:
        left_title = f' ⏸ 研究已挂起 · {pending_slots} 项待处理(0活跃) '
    else:
        left_title = f' ▪ 专家状态 · 0/{vm.total_experts} 活跃 '

    stage_badge = (
        f' 阶段: {vm.stage_text} · 🔒待复验 '
        if vm.stage_locked_reason
        else f' 阶段: {vm.stage_text} '
    )
    progress_info = f' {_funnel_text(vm, compact=False)} '
    compact_progress = f' {_funnel_text(vm, compact=True)} '
    progress_style = (
        'class:verdict.0day' if vm.zero_days
        else ('class:evidence.confirmed' if (vm.dynamic_confirmed or vm.attack_chains or vm.verified_pocs)
              else 'class:evidence.candidate')
    )
    used_top = 2 + cell_width(left_title) + 1 + cell_width(stage_badge) + cell_width(progress_info) + 1
    used_mid = 2 + cell_width(left_title) + 1 + cell_width(stage_badge) + cell_width(compact_progress) + 1
    if used_top <= cols:
        fill = '─' * (cols - used_top)
        line1: FragmentLine = [
            ('class:frame.border.active', '╭─'),
            ('class:frame.title', left_title),
            ('class:frame.border.active', '─'),
            ('class:state.warn.pill' if vm.stage_locked_reason else 'class:text.primary', stage_badge),
            ('class:frame.border.active', fill),
            (progress_style, progress_info),
            ('class:frame.border.active', '╮'),
        ]
    elif used_mid <= cols:
        fill = '─' * (cols - used_mid)
        line1 = [
            ('class:frame.border.active', '╭─'),
            ('class:frame.title', left_title),
            ('class:frame.border.active', '─'),
            ('class:state.warn.pill' if vm.stage_locked_reason else 'class:text.primary', stage_badge),
            ('class:frame.border.active', fill),
            (progress_style, compact_progress),
            ('class:frame.border.active', '╮'),
        ]
    else:
        prefix = f'⏸ 挂起{pending_slots}(0活跃)' if (vm.active_count == 0 and pending_slots > 0) else f'⚡ 专家 {vm.active_count}/{vm.total_experts}'
        short_title = clip_cells(f' {prefix} · {vm.stage_text} · {_funnel_text(vm, compact=True)} ', cols - 4)
        fill = '─' * max(0, cols - 3 - cell_width(short_title))
        line1 = [
            ('class:frame.border.active', '╭─'),
            ('class:frame.title', short_title),
            ('class:frame.border.active', fill + '╮'),
        ]

    # Lines 2..5 (Fixed 4 expert slots — strictly preserving slot[0..3] index affinity)
    lines: list[FragmentLine] = [line1]
    slot_rows = list(vm.slots[:4])
    for idx in range(4):
        if idx < len(slot_rows):
            row_overflow = vm.overflow_active if idx == 3 else 0
            lines.append(_render_slot_row(slot_rows[idx], inner, overflow=row_overflow, active_mode=vm.active_count > 0))
        else:
            placeholder = '  · 暂无更多活跃专家，按 Ctrl+O 查看完整记录' if idx == 0 and not slot_rows else ''
            lines.append([
                ('class:frame.border.active', '│'),
                ('class:text.subtle', pad_cells(clip_cells(placeholder, inner), inner)),
                ('class:frame.border.active', '│'),
            ])

    # Line 6: Bottom border with orthogonal settlement pills
    settlement_frags: FragmentLine = [('class:frame.border.active', '╰─')]
    used_bot = 2
    if vm.abnormal_cancelled:
        tag = f' ⚠异常停止 {vm.abnormal_cancelled} '
        settlement_frags.append(('class:state.danger.pill', tag))
        used_bot += cell_width(tag)
    for pill in vm.settlement_pills:
        chip = f' [{pill.icon} {pill.label}] '
        if used_bot + cell_width(chip) + 2 > cols:
            break
        settlement_frags.append((pill.style, chip))
        used_bot += cell_width(chip)
    rem = max(0, cols - used_bot - 1)
    settlement_frags.append(('class:frame.border.active', '─' * rem + '╯'))
    lines.append(settlement_frags)
    return lines


def _render_slot_row(slot: ExpertSlot, inner_width: int, *, overflow: int, active_mode: bool = True) -> FragmentLine:
    icon_w = cell_width(slot.icon)
    time_text = f' {slot.elapsed}' if slot.elapsed else ''
    time_w = cell_width(time_text)
    suffix = (f' (+{overflow} 位并行)' if active_mode else f' (+{overflow} 项待处理)') if overflow > 0 else ''
    suffix_w = cell_width(suffix)
    fixed_overhead = 2 + icon_w + 1 + 2 + suffix_w + time_w
    avail = max(4, inner_width - fixed_overhead)
    name_w = min(18, max(6, avail // 3))
    act_budget = max(0, inner_width - (2 + icon_w + 1 + name_w + 2 + suffix_w + time_w))
    name_col = pad_cells(clip_cells(slot.name, name_w), name_w)
    act_col = clip_cells(slot.activity, act_budget) if act_budget >= 2 else ''
    used = 2 + icon_w + 1 + cell_width(name_col) + 2 + cell_width(act_col) + suffix_w + time_w
    if used > inner_width:
        # Strict narrow-screen guard: never overflow the right border '│'
        plain = clip_cells(f'  {slot.icon} {slot.name} {slot.activity}{suffix}{time_text}', inner_width)
        return [
            ('class:frame.border.active', '│'),
            ('class:text.primary', pad_cells(plain, inner_width)),
            ('class:frame.border.active', '│'),
        ]
    gap = ' ' * (inner_width - used)
    frags: FragmentLine = [
        ('class:frame.border.active', '│'),
        ('', '  '),
        (slot.icon_style, slot.icon),
        ('', ' '),
        ('class:text.primary', name_col),
        ('', '  '),
        ('class:text.muted', act_col),
    ]
    if suffix:
        frags.append(('class:work.done', suffix))
    frags.append(('', gap))
    if time_text:
        frags.append(('class:text.subtle', time_text))
    frags.append(('class:frame.border.active', '│'))
    return frags
