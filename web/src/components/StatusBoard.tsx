// Task status board (docs/06 §4 P3): the task's goal/scope, its lifecycle status, the approval gate,
// convergence, and the work-order tallies by status. Pure presentation over a TaskStatus.
import type { TaskStatus } from '../types'
import { ResearchStart } from './ResearchStart'
import { PlanningStatus } from './PlanningStatus'

const APPROVAL_TONE: Record<string, string> = {
  approved: 'ok',
  pending_approval: 'warn',
  rejected: 'bad',
  stopped: 'bad',
}

function convergencePill(status: TaskStatus): { label: string; tone: string } {
  if (status.converged) return { label: '已收敛', tone: 'ok' }
  if (status.status === 'running' || status.status === 'pending') return { label: '进行中', tone: '' }
  if (status.status === 'blocked') {
    const exhausted = status.progress_axes?.goal?.exhaustion_proven
    return exhausted === true
      ? { label: '未达标（主链已穷尽）', tone: 'warn' }
      : { label: '受阻未收敛（主链未穷尽）', tone: 'warn' }
  }
  return { label: '未收敛', tone: '' }
}

const SPINE_STAGE_LABELS: Record<string, string> = {
  unobserved: '尚未开始',
  deploying: '部署中',
  deployment_ready: '部署已就绪（待材料提取）',
  extracted: '材料已提取',
  restored: '源码已恢复',
  routes_mapped: '接口已映射',
  static_audited: '静态审计已产出',
  dynamically_probed: '动态验证已产出',
  chained: '攻击链已产出',
  poc_verified: 'PoC 已验证',
  report_reviewed: '正式报告已复核',
}

const TERMINAL_CLASS_LABELS: Record<string, string> = {
  goal_achieved: '目标已通过独立验收',
  completed_unverified: '任务结束（目标未独立验收）',
  blocked_exhausted: '受阻停机（研究主链已穷尽，未发现可验证目标链路）',
  blocked_unexhausted: '受阻未收敛（研究主链尚未穷尽，存在未解除阻塞）',
  waiting_external: '等待外部条件',
  model_output_fault: '上游模型输出异常阻塞（空响应或损坏 JSON）',
  internal_fault: '控制面或执行异常阻塞',
  paused: '已暂停',
  cancelled: '已停止',
  running: '运行中',
}

const FORMAL_REPORT_LABELS: Record<string, string> = {
  reviewed: '已通过独审',
  present_unreviewed: '已提交待独审',
  stale: '已过期（需重新复核）',
  absent: '无',
}

const CLEANUP_STATUS_LABELS: Record<string, string> = {
  confirmed: '已登记回执确认',
  unconfirmed: '存在未确认项',
  unknown: '未知/无记录',
}

const SEVERITY_LABELS: Record<string, string> = {
  error: '错误',
  warn: '告警',
  info: '提示',
}

export function StatusBoard({ status }: { status: TaskStatus }) {
  const conv = convergencePill(status)
  const axes = status.progress_axes
  const settlement = status.settlement
  const warnings = status.health?.warnings ?? []
  const tclass = status.health?.terminal_classification
  const blockedSnapLabel = settlement
    ? settlement.blocked_snapshot.delivery_id
      ? settlement.blocked_snapshot.current !== false
        ? `已接纳 ${settlement.blocked_snapshot.delivery_id}（非研究结论）`
        : `历史快照 ${settlement.blocked_snapshot.delivery_id}（已过期，非研究结论）`
      : '无'
    : '无'
  return (
    <section className="card">
      <h2>Task</h2>
      <div className="row">
        <span className="mono">{status.task_id}</span>
        <span className="subtle">Task 生命周期：</span>
        <span className="pill">{status.status}</span>
        <span className={`pill ${APPROVAL_TONE[status.approval] ?? ''}`}>{status.approval}</span>
        <span className={`pill ${conv.tone}`}>{conv.label}</span>
      </div>
      <p style={{ margin: '12px 0 4px' }}>{status.goal}</p>
      <p className="subtle mono">scope: {status.scope}</p>
      <ResearchStart timing={status.research_start} />
      {tclass && tclass !== 'running' && (
        <p className="subtle">运行定性：{TERMINAL_CLASS_LABELS[tclass] ?? tclass}</p>
      )}
      {axes && (
        <p className="subtle">
          三维进度：系统活动 Lead {axes.activity.lead_sessions} / 研究 {axes.activity.research_sessions} / 报告复核 {axes.activity.report_review_sessions}
          {' · '}工作进度 {SPINE_STAGE_LABELS[axes.work.spine_stage] ?? axes.work.spine_stage}（已执行非环境研究 {axes.work.executed_research_work_orders}）
          {' · '}目标进度 候选 {axes.goal.static_candidates} / 确诊 {axes.goal.dynamic_confirmed} / 0day {axes.goal.zero_days_exported}
        </p>
      )}
      {settlement && (
        <p className="subtle">
          四维结算：原 Goal {settlement.original_goal.verified ? '已通过独立验收' : '未通过验收'}
          {' · '}正式报告 {FORMAL_REPORT_LABELS[settlement.formal_report.status] ?? settlement.formal_report.status}
          {' · '}受限快照 {blockedSnapLabel}
          {' · '}资源清理 {CLEANUP_STATUS_LABELS[settlement.cleanup.status] ?? settlement.cleanup.status}
          （未跟踪远端应用：{settlement.cleanup.untracked_remote_applications === 'unknown' ? '未知' : settlement.cleanup.untracked_remote_applications}）
        </p>
      )}
      {warnings.length > 0 && (
        <ul>
          {warnings.map((item, idx) => (
            <li key={`${item.code}-${idx}`} className={item.severity === 'error' ? 'error' : 'subtle'}>
              [{SEVERITY_LABELS[item.severity] ?? item.severity}] {item.message}
            </li>
          ))}
        </ul>
      )}
      {status.stop_reason && <p className="error">{status.stop_reason}</p>}
      <PlanningStatus planning={status.planning} />

      <ExpertScheduling scheduling={status.scheduling} />

      <h2 style={{ marginTop: 16 }}>Work orders</h2>
      {Object.keys(status.work_orders_by_status).length === 0 ? (
        <p className="subtle">None materialized yet.</p>
      ) : (
        <div className="row">
          {Object.entries(status.work_orders_by_status).map(([state, ids]) => (
            <span key={state} className="pill">
              {state}: {ids.length}
            </span>
          ))}
        </div>
      )}
    </section>
  )
}

function ExpertScheduling({ scheduling }: { scheduling: TaskStatus['scheduling'] }) {
  if (!scheduling) return null
  return <>
    <h2 style={{ marginTop: 16 }}>专家执行</h2>
    <p>本任务在途 {scheduling.active_task} / {scheduling.max_inflight_per_task}
      {' · '}工作区在途 {scheduling.active_total} / {scheduling.max_inflight}
      {' · '}待验收 {scheduling.reviewing_count}
      {' · '}返工 {scheduling.rework_count}
      {' · '}格式修复 {scheduling.format_repair_count ?? 0}</p>
    {scheduling.provider_max_inflight !== null && <p className="subtle">
      服务商 {scheduling.provider_id}：{scheduling.active_provider}
      {' / '}{scheduling.provider_max_inflight}
    </p>}
    <div className="row">
      {scheduling.active_sessions.map(session => <span key={session.session_id} className="pill">
        {session.expert_id} · {session.agent_id ?? session.session_id}
      </span>)}
    </div>
    {scheduling.waiting.length > 0 && <ul>
      {scheduling.waiting.map(work => <li key={work.work_order_id}>
        {work.expert_id}（{work.work_order_id}）：{work.reason}
      </li>)}
    </ul>}
  </>
}
