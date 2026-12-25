"""Identify assigned-evidence audits without treating a research method as permission."""


def assigned_evidence_review(store, work):
    from plumb.kernel.limited_report import request_for_work

    return bool(work.parent_delivery or local_evidence_review(store, work)
                or request_for_work(store, work))


def local_evidence_review(store, work):
    """These audit contracts cannot stage files or acquire remote host tools.

    A parent-delivery link alone does not close the artifact-submission capability;
    keep it out of resource exemptions even though it selects assigned evidence.
    """
    if work.exit_review_for or work.research_stage.endswith(':challenge'):
        return True
    if not store.load_task(work.task_id).record.goal_criteria:
        return False
    return any(event.get('kind') == 'goal_verification_requested'
               and event.get('work_order_id') == work.work_order_id
               for event in store.list_events(work.task_id, kinds=('goal_verification_requested',)))
