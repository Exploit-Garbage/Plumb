// Convergence & metering report (docs/06 §4 P3; docs/02 §4): the coverage matrix (which acceptance
// criteria are met and where the gaps are) and the honest usage roll-up (docs/03 §1). Usage is shown
// exactly as the backend reports it — a null roll-up means "no billing trail", distinct from zeroed.
import type { CoverageRow, DeliveryCheck, ExecutionFailure, GoalSummary, ReportResult } from '../types'
import { researchArtifactUrl } from '../api'
import { ResearchProgress } from './ResearchProgress'
import { PlanningStatus } from './PlanningStatus'
import { StageDeliveries } from './StageDeliveries'

const VERDICT_TONE: Record<string, string> = { met: 'ok', partial: 'warn', unmet: 'bad' }
const RECOVERY_STATE: Record<string, string> = {
  waiting: '等待退避重试', ready: '等待重新启动', running: '正在重试', exhausted: '自动故障重试已耗尽',
  blocked: '需要处理执行故障', cleanup_pending: '清理尚未确认', resolved: '已恢复', superseded: '已有后续故障',
}

export function ReportPanel({ report, busy, onRetryPublication }: {
  report: ReportResult | null; busy?: boolean; onRetryPublication?: () => void
}) {
  if (!report) {
    return (
      <section className="card">
        <h2>Report</h2>
        <p className="subtle">Load the report to see coverage and usage.</p>
      </section>
    )
  }
  return (
    <section className="card">
      <StageDeliveries taskId={report.task_id} deliveries={report.stage_deliveries ?? []}
        publication={report.publication} busy={busy} onRetryPublication={onRetryPublication} />
      {report.stop_reason && <p className="error">{report.stop_reason}</p>}
      <PlanningStatus planning={report.planning} />
      {report.goal && <GoalReview goal={report.goal} stopReason={report.stop_reason} />}
      <ExecutionFailures failures={report.execution_failures ?? []} />
      {report.research_summary && <ResearchProgress summary={report.research_summary} />}
      {!!report.expert_deliveries?.length && <>
        <h2>专家交付与验收</h2>
        {report.expert_deliveries.map(delivery => <details key={delivery.work_order_id}>
          <summary>{delivery.expert_id} · 第 {delivery.attempt} 次执行 ·
            {' '}{delivery.accepted ? '验收通过' : delivery.disposition === 'review_required'
              ? '待独立验收' : '尚未验收通过'}</summary>
          <p>{delivery.reason}</p>
          <ul>{[...delivery.checks, ...delivery.review_coverage].map((check, index) =>
            <li key={index}>{checkText(check)}</li>)}</ul>
          <ul>{delivery.artifacts.map(artifact => <li key={artifact.artifact_ref}>
            <a href={researchArtifactUrl(report.task_id, artifact.artifact_ref)} download>
              {artifact.relative_path}
            </a>（{artifact.bytes} bytes）
          </li>)}</ul>
        </details>)}
      </>}
      <Coverage rows={report.coverage} />
      <h2 style={{ marginTop: 16 }}>Usage (honest roll-up)</h2>
      {report.usage ? (
        <pre className="mono" style={{ whiteSpace: 'pre-wrap', margin: 0 }}>
          {JSON.stringify(report.usage, null, 2)}
        </pre>
      ) : (
        <p className="subtle">No billing trail available (unknown, not zero).</p>
      )}
    </section>
  )
}

function GoalReview({ goal, stopReason }: { goal: GoalSummary; stopReason?: string | null }) {
  const failed = goal.verification_checks?.filter(check =>
    !('verdict' in check) || !['met', 'not_applicable'].includes(check.verdict)) ?? []
  return <>
    <h2>Goal 独立验收</h2>
    <p><span className={`pill ${goal.verified ? 'ok' : 'warn'}`}>
      {goal.verified ? '已通过独立验收' : '尚未通过独立验收'}
    </span></p>
    {goal.feedback && goal.feedback !== stopReason && <p className="subtle">{goal.feedback}</p>}
    {!!failed.length && <ul>{failed.map((check, index) =>
      <li key={index}>{checkText(check)}</li>)}</ul>}
    <Coverage rows={goal.coverage} />
  </>
}

function checkText(check: DeliveryCheck) {
  return 'item_id' in check ? `${check.item_id}：${check.verdict} · ${check.reason}`
    : `${check.path}：${check.message}`
}

function ExecutionFailures({ failures }: { failures: ExecutionFailure[] }) {
  if (!failures.length) return null
  return <>
    <h2>执行故障与恢复</h2>
    {failures.map(failure => <details key={failure.session_id}
      open={!['resolved', 'superseded'].includes(failure.retry_state)}>
      <summary>{failure.expert_id} · {failure.error_kind === 'provider_rate_limit' ? '服务商限流'
        : failure.phase === 'initialize' ? '初始化握手' : failure.phase}
        {' · '}{RECOVERY_STATE[failure.retry_state] ?? failure.retry_state}</summary>
      <p>{failure.reason}</p>
      <p className="subtle">会话 {failure.session_id}
        {failure.work_order_id && ` · 工单 ${failure.work_order_id}`}
        {' · '}{failure.cleanup_confirmed === true ? '故障时执行清理已确认' : '故障时未取得清理确认'}</p>
    </details>)}
  </>
}

function Coverage({ rows }: { rows: CoverageRow[] }) {
  return <>
    <h2>Coverage</h2>
    {rows.length === 0 ? <p className="subtle">No acceptance criteria recorded yet.</p> : (
      <table>
        <thead><tr><th>work_order</th><th>criterion</th><th>verdict</th></tr></thead>
        <tbody>{rows.map(row => (
          <tr key={`${row.work_order_id ?? ''}:${row.criterion_id}`}>
            <td className="mono">{typeof row.work_order_id === 'string' ? row.work_order_id : '—'}</td>
            <td className="mono">{row.criterion_id}</td>
            <td><span className={`pill ${VERDICT_TONE[(row.verdict ?? '').toLowerCase()] ?? ''}`}>
              {row.verdict}
            </span></td>
          </tr>
        ))}</tbody>
      </table>
    )}
  </>
}
