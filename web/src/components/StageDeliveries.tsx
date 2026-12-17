import type { PublicationStatus, StageDelivery } from '../types'
import { researchArtifactUrl, stagePackageUrl } from '../api'

const LABELS: Record<PublicationStatus['status'], string> = {
  not_evaluated: '尚未检查', outdated: '待按当前来源重新检查', failed: '发布失败',
  blocked: '发布条件未满足', empty: '没有符合严格出口的成果',
  partial: '部分已发布', published: '已发布',
}

export function StageDeliveries({ taskId, deliveries, publication, busy, onRetryPublication }: {
  taskId: string; deliveries: StageDelivery[]; publication?: PublicationStatus
  busy?: boolean; onRetryPublication?: () => void
}) {
  if (!deliveries.length && !publication) return null
  const acceptedStage = deliveries.filter(delivery => delivery.publication_scope !== 'limited_report')
  const limitedSnapshots = deliveries.filter(delivery => delivery.publication_scope === 'limited_report')
  const renderList = (items: StageDelivery[]) => items.map(delivery => <details key={delivery.delivery_id} open>
    <summary>{delivery.title} · {delivery.artifacts.length} 个文件</summary>
    <p><a href={stagePackageUrl(taskId, delivery.delivery_id)} download>下载成果包</a></p>
    {delivery.navigation_entry && <p className="subtle">解压后打开 {delivery.navigation_entry}，可浏览各版本原件。</p>}
    {delivery.publication_scope === 'limited_report' &&
      <p className="subtle">此包仅记录阻塞现场与覆盖限制（acceptance_effect=none），不构成研究结论或原 Goal 验收。</p>}
    {delivery.package_error && <p className="error">成果包生成失败：{delivery.package_error}</p>}
    {delivery.package_issues?.map(issue => <p className="subtle" key={issue}>{issue}</p>)}
    <ul>{delivery.artifacts.map(artifact => <li key={artifact.artifact_ref}>
      <a href={researchArtifactUrl(taskId, artifact.artifact_ref)} download>{artifact.relative_path}</a>
    </li>)}</ul>
  </details>)
  return <>
    {!!acceptedStage.length && <>
      <h2>已有阶段成果</h2>
      <p className="subtle">文件已接纳。原 Goal、严格成果发布与清理状态分别验收。</p>
      {renderList(acceptedStage)}
    </>}
    {!!limitedSnapshots.length && <>
      <h2>受限阻塞快照（非研究结论）</h2>
      <p className="subtle">仅用于保存阻塞现场（acceptance_effect=none）；原 Goal 与正式研究报告另行独立验收。</p>
      {renderList(limitedSnapshots)}
    </>}
    {publication && <>
      <h2>严格成果发布</h2>
      <p>{LABELS[publication.status]}</p>
      {publication.reason && <p className="subtle">{publication.reason}</p>}
      {!!publication.diagnostics?.length && <ul>{publication.diagnostics.map((item, index) =>
        <li key={index}>{[item.poc_id, item.chain_id, item.code].filter(Boolean).join(' / ')
          || '发布检查'}：{item.reason}</li>)}</ul>}
      {onRetryPublication && <button disabled={busy} onClick={onRetryPublication}>重新检查并发布</button>}
    </>}
  </>
}
