"""Join the active report to its exact author submission and independent audit."""

from plumb.contracts.io_registry import PortType
from plumb.kernel import statuses
from plumb.kernel.port_bus import list_packets
from plumb.kernel.port_publication import current_dag_epoch

BOUND = 'report_source_bound'


def freeze_report_basis(store, ids, work, session):
    from plumb.kernel.limited_report import source_basis

    if work.expert_id != 'report_writer' or work.exit_review_for:
        return
    source = session.repair_of_session_id or session.session_id
    if any(row['session_id'] == source for row in store.list_events(work.task_id, kinds=(BOUND,))):
        return
    store.append_event(ids.mint('evt'), {'kind': BOUND, 'task_id': work.task_id,
        'work_order_id': work.work_order_id, 'session_id': source, 'basis_version': 2,
        'epoch': current_dag_epoch(store, work.task_id), 'basis': source_basis(store, work.task_id),
        'simulation': True})


def report_state(store, task_id):
    from plumb.kernel.limited_report import reviewed_delivery

    packets = [packet for packet in list_packets(store, task_id, allow_provisional=False)
               if packet.port_type == PortType.PRODUCT_REPORT_BUNDLE.value]
    for packet in reversed(packets):
        stored = store.load_work_order(packet.work_order_id)
        if (stored is None or stored.record.expert_id != 'report_writer'
                or stored.record.research_stage == 'host:limited_report'):
            continue
        work = stored.record
        delivery = _packet_delivery(store, work, packet)
        if delivery is None:
            continue
        fresh = report_current(store, work, delivery)
        reviewed = fresh and reviewed_delivery(store, work, delivery)
        return {'status': ('independently_reviewed' if reviewed else
                           'author_accepted_unreviewed' if fresh else 'stale'),
                'work_order_id': work.work_order_id, 'delivery_id': delivery['delivery_id'],
                'source_delivery_id': delivery.get('source_delivery_id', delivery['delivery_id']),
                'packet_id': packet.packet_id, 'epoch': packet.epoch, 'generation': packet.generation,
                'artifact_refs': [row['artifact_ref'] for row in delivery.get('artifacts', ())],
                'reviewed': reviewed, 'current': fresh}
    return {'status': 'absent', 'reviewed': False, 'current': False, 'artifact_refs': []}


def report_current(store, work, delivery):
    from plumb.kernel.limited_report import basis_matches, current, request_for_work

    request = request_for_work(store, work)
    if request is not None:
        return current(store, request)
    session = store.load_session(delivery['session_id'])
    source = (session.record.repair_of_session_id or session.record.session_id) if session else delivery['session_id']
    binding = next((row for row in store.list_events(work.task_id, kinds=(BOUND,))
                    if row['session_id'] == source and row['work_order_id'] == work.work_order_id), None)
    return bool(binding and basis_matches(
        store, work.task_id, binding['basis'], version=binding['basis_version']))


def _packet_delivery(store, work, packet):
    if work.status != statuses.COMPLETED:
        return None
    return next((row for row in reversed(store.list_deliveries_for_work_order(work.work_order_id))
                 if row['disposition'] == 'accepted' and row['attempt'] == work.attempts
                 and packet.delivery_id in (row['delivery_id'], row.get('source_delivery_id'))), None)


def review_facts(store, task_id, report):
    if not report.get('work_order_id'):
        return []
    return [dict(row) for row in store.list_events(task_id, kinds=('expert_exit_review_settled',))
            if row.get('work_order_id') == report['work_order_id']
            and row.get('source_delivery_id') == report['source_delivery_id']]
