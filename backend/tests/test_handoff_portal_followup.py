import unittest
from types import SimpleNamespace

from plumb.kernel.port_bus import _extract_handoff_details


class _FakeStore:
    def __init__(self, work_orders, deliveries_by_wo):
        self._work_orders = [SimpleNamespace(record=w) for w in work_orders]
        self._deliveries = deliveries_by_wo

    def list_work_orders(self, task_id):
        return self._work_orders

    def list_deliveries_for_work_order(self, wo_id):
        return self._deliveries.get(wo_id, [])


class HandoffPortalFollowupTest(unittest.TestCase):
    def test_surfaces_unrun_targets_and_one_shot_cross_expert_followup(self):
        wo_sqli = SimpleNamespace(work_order_id='wo-5', expert_id='vuln_sqli', exit_review_for='')
        wo_vce = SimpleNamespace(work_order_id='wo-6', expert_id='vuln_code_exec', exit_review_for='')
        store = _FakeStore(
            [wo_sqli, wo_vce],
            {
                'wo-6': [{
                    'disposition': 'accepted',
                    'output': {
                        'open_items': [
                            'handoff_exposure[vuln_sqli]: GdalAPIHelper.java:194->gdal_translate — unescaped INSERT fragment via -co INSERT=...',
                            'handoff_exposure[vuln_mem_primitive]: GdalRunner.java->gdal_translate — native libgdal parser reachable from user input',
                            'handoff_exposure[vuln_code_exec]: self-handoff should be ignored',
                        ]
                    },
                }]
            },
        )
        ready = {'vuln_sqli', 'vuln_mem_primitive', 'vuln_code_exec'}
        targets, followups = _extract_handoff_details(
            store, 'task-1',
            ready_non_retired=ready,
            completed_experts={'vuln_sqli', 'vuln_code_exec'},
            inflight_experts=set(),
        )
        self.assertEqual(len(targets), 1)
        self.assertEqual(targets[0]['target'], 'vuln_mem_primitive')
        self.assertEqual(targets[0]['from'], 'vuln_code_exec')
        self.assertIn('gdal_translate', targets[0]['summary'])

        self.assertEqual(len(followups), 1)
        self.assertEqual(followups[0]['target'], 'vuln_sqli')
        self.assertEqual(followups[0]['from'], 'vuln_code_exec')
        self.assertIn('INSERT', followups[0]['summary'])

        # Once a later focused follow-up WO (wo-7) exists for vuln_sqli, followup clears (no loop!)
        wo_sqli_2 = SimpleNamespace(work_order_id='wo-7', expert_id='vuln_sqli', exit_review_for='')
        store_after = _FakeStore([wo_sqli, wo_vce, wo_sqli_2], store._deliveries)
        _, followups_after = _extract_handoff_details(
            store_after, 'task-1',
            ready_non_retired=ready,
            completed_experts={'vuln_sqli', 'vuln_code_exec'},
            inflight_experts=set(),
        )
        self.assertEqual(followups_after, [])


if __name__ == '__main__':
    unittest.main()
