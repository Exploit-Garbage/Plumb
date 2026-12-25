"""Inspect or explicitly refresh expert supply without constructing the research runtime."""

import json
import os

from plumb.adapters.knowledge_supply import KnowledgeSupply
from plumb.config import resolve_workspace


def add_knowledge_supply_parser(sub):
    supply = sub.add_parser('knowledge-supply', help='Inspect or refresh installed expert supply.')
    actions = supply.add_subparsers(dest='supply_action', required=True)
    status = actions.add_parser('status', help='Read supply sources without mounting or starting a task.')
    status.add_argument('--task', dest='supply_task_id', help='Show a task binding or legacy fallback.')
    actions.add_parser('refresh', help='Activate a fresh supply generation for future tasks only.')
    actions.add_parser('check', help='Validate installed knowledge-supply checker scripts and L0 isomorphism.')


def run_knowledge_supply(args, out):
    if args.supply_action == 'check':
        from plumb.verifier import validate_knowledge_supply_contracts

        report = validate_knowledge_supply_contracts()
        json.dump({'ok': report['passed'], 'data': report}, out, indent=2, sort_keys=True)
        out.write('\n')
        return 0 if report['passed'] else 1
    product_id = args.product or os.environ.get('PLUMB_PRODUCT')
    if not product_id:
        raise ValueError('Set --product or $PLUMB_PRODUCT.')
    supply = KnowledgeSupply(resolve_workspace(args.workspace))
    if args.supply_action == 'refresh':
        supply.refresh(product_id=product_id)
    result = supply.status(product_id=product_id, task_id=getattr(args, 'supply_task_id', None))
    json.dump({'ok': True, 'data': result}, out, indent=2, sort_keys=True)
    out.write('\n')
    return 0
