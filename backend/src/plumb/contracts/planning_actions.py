"""Host assembly for versioned Lead actions; local failures keep their original slots."""

from copy import deepcopy
from dataclasses import replace

from plumb.contracts.environment_responsibility import responsibilities
from plumb.contracts.plan import (
    FULL_PROPOSAL_SCHEMA, REPLACEMENT_SCHEMA, Plan, ProposedWorkOrder, _gap_assignments,
    _proposal_wire_defaults, plan_defaults,
)

LOCAL_FIELDS = ('next_work_orders', 'gap_assignments', 'environment_responsibilities')
HOST_FIELDS = ('purpose', 'operation', 'work_order_id', 'replacement_of',
               'replacement_reason', 'rebind_dependents')


def action_schema(schema, *, choices=None):
    schema = deepcopy(schema)
    proposal = schema['properties']['next_work_orders']['items']['anyOf'][0]
    for name in HOST_FIELDS:
        proposal['properties'].pop(name)
        proposal['required'].remove(name)
    material = proposal['properties']['material_requirements']['items']
    material['properties'].pop('criterion_ids')
    material['required'].remove('criterion_ids')
    material['properties']['criterion_indexes'] = {
        'type': 'array', 'minItems': 1,
        'items': {'type': 'integer', 'minimum': 0},
        'description': 'Zero-based positions in this proposal acceptance array.',
    }
    material['required'].append('criterion_indexes')
    proposal['properties']['acceptance']['description'] = (
        'The original criteria for this new work. Material bindings select their positions.')
    gap = schema['properties']['gap_assignments']['items']
    gap['required'] = ['gap_ref', 'work_order_index', 'reason']
    gap['properties'] = {
        'gap_ref': _reference((choices or {}).get('gaps')),
        'work_order_index': {'type': 'integer', 'minimum': 0}, 'reason': {'type': 'string'},
    }
    _responsibility_schema(schema, choices)
    _replacement_schema(schema, choices)
    _repair_resolution_schema(schema, choices)
    if _host_materials(choices):
        schema['properties'].pop('materials_index')
        schema['required'].remove('materials_index')
    return schema


def _host_materials(choices):
    return bool(choices and choices.get('version', 5) >= 6
                and choices.get('material_mode') == 'portbus')


def _replacement_schema(schema, choices):
    if choices is None or 'replacements' not in choices:
        return  # Historical Lead sessions retain their frozen contract.
    alternatives = schema['properties']['next_work_orders']['items']['anyOf']
    replacement = alternatives[2]
    if choices['replacements']:
        replacement['properties']['replacement_of'] = _reference(choices['replacements'])
    else:
        alternatives.remove(replacement)


def _repair_resolution_schema(schema, choices):
    if choices is None or 'repair_candidates' not in choices:
        return  # Historical Lead sessions retain their frozen contract.
    rows = choices.get('repair_candidates') or ()
    consumers = list(dict.fromkeys(
        row['work_order_id'] for row in rows
        if isinstance(row, dict) and row.get('work_order_id') and row.get('accepted_candidates')
    ))
    repair_wos = list(dict.fromkeys(
        cand['repair_work_order_id'] for row in rows if isinstance(row, dict)
        for cand in (row.get('accepted_candidates') or ())
        if isinstance(cand, dict) and cand.get('repair_work_order_id')
    ))
    repair_dels = list(dict.fromkeys(
        cand['repair_delivery_id'] for row in rows if isinstance(row, dict)
        for cand in (row.get('accepted_candidates') or ())
        if isinstance(cand, dict) and cand.get('repair_delivery_id')
    ))
    for field_name in ('repair_resolutions', 'runtime_gap_resolutions'):
        prop = schema['properties'].get(field_name)
        if not isinstance(prop, dict):
            continue
        if not consumers or not repair_wos or not repair_dels:
            prop['maxItems'] = 0
            continue
        item_props = (prop.get('items') or {}).get('properties')
        if isinstance(item_props, dict):
            if 'work_order_id' in item_props:
                item_props['work_order_id'] = _reference(consumers)
            if 'repair_work_order_id' in item_props:
                item_props['repair_work_order_id'] = _reference(repair_wos)
            if 'repair_delivery_id' in item_props:
                item_props['repair_delivery_id'] = _reference(repair_dels)


def _reference(values):
    result = {'type': 'string', 'minLength': 1}
    if values:
        result['enum'] = list(values)
    return result


def _responsibility_schema(schema, choices):
    row = schema['properties']['environment_responsibilities']['items']
    for name in ('source_work_order_id', 'work_order_index', 'instance_evidence_ref'):
        row['properties'].pop(name)
        row['required'].remove(name)
    row['properties'].update(
        instance_ref=_reference((choices or {}).get('instances')),
        source={'anyOf': [
            {'type': 'object', 'additionalProperties': False, 'required': ['work_order_index'],
             'properties': {'work_order_index': {'type': 'integer', 'minimum': 0}}},
            {'type': 'object', 'additionalProperties': False, 'required': ['work_order_id'],
             'properties': {'work_order_id': {'type': 'string', 'minLength': 1}}},
        ]},
    )
    row['required'].extend(('source', 'instance_ref'))


def envelope_schema(schema):
    # Local schema failures are handled alongside their proposal, not as global format failure.
    schema = deepcopy(schema)
    for name in LOCAL_FIELDS:
        schema['properties'][name]['items'] = {}
    return schema


def action_defaults(output):
    if not isinstance(output, dict):
        return output
    # Normalize only the envelope here. Each proposal owns its own decoding failure.
    body = plan_defaults({**output, 'next_work_orders': []})
    if 'next_work_orders' in output:
        body['next_work_orders'] = output['next_work_orders']
    else:
        body.pop('next_work_orders')
    return body


def parse_actions(output, choices):
    body = action_defaults(output)
    if _host_materials(choices) and body.get('materials_index') is not None:
        raise ValueError('materials_index is host-owned for this PortBus session. '
                         'Select accepted inputs through the declared port_bindings instead.')
    errors, proposals = [], []
    for index, raw in enumerate(body['next_work_orders']):
        path = f'$.next_work_orders[{index}]'
        try:
            _check_replacement_choice(raw, choices)
            expanded = _proposal(raw)
            proposals.append(ProposedWorkOrder.from_dict(expanded, path=path))
        except (KeyError, TypeError, ValueError) as error:
            proposals.append(ProposedWorkOrder('', '', 0))
            errors.append(_error(path, error, [index], raw))
    assembled = {**body, 'next_work_orders': []}
    relation_indexes = {}
    for name in LOCAL_FIELDS[1:]:
        assembled[name], relation_indexes[name] = _relations(name, body[name], choices, errors)
    plan = Plan.from_dict(assembled)
    return replace(plan, next_work_orders=tuple(proposals), action_errors=tuple(errors),
                   relation_indexes=relation_indexes)


def _check_replacement_choice(raw, choices):
    if (not isinstance(raw, dict) or 'replacements' not in choices
            or not raw.get('replacement_of') or not set(raw) <= set(REPLACEMENT_SCHEMA['required'])):
        return  # Full legacy proposals retain explicit original-material correction semantics.
    if raw['replacement_of'] not in choices['replacements']:
        raise ValueError('replacement_of must select a currently eligible frozen replacement: '
                         + repr(list(choices['replacements']))
                         + '. Running work must continue; reuse does not release a wait.')


def _proposal(raw):
    if not isinstance(raw, dict):
        raise ValueError('A work proposal must be an object.')
    body = deepcopy(_proposal_wire_defaults(raw))
    if body.get('purpose', '') not in FULL_PROPOSAL_SCHEMA['properties']['purpose']['enum']:
        raise ValueError('purpose must be environment, static, dynamic, or empty.')
    for row in body.get('material_requirements', ()):
        if 'criterion_indexes' not in row:
            continue  # A complete legacy proposal remains an explicit compatibility input.
        if 'criterion_ids' in row:
            raise ValueError('Select criterion_indexes without also supplying criterion_ids.')
        indexes = row.pop('criterion_indexes')
        criteria = body['acceptance']
        if (not isinstance(indexes, list) or not indexes
                or any(type(index) is not int or not 0 <= index < len(criteria) for index in indexes)
                or len(set(indexes)) != len(indexes)):
            raise ValueError('criterion_indexes must be distinct positions in this proposal acceptance.')
        row['criterion_ids'] = [criteria[index] for index in indexes]
    from plumb.contracts.environment import new_work_purpose

    if not body.get('work_order_id') and not body.get('replacement_of'):
        body['purpose'] = new_work_purpose(body['profile_id'], body.get('purpose', ''))
    return body


def _relations(name, rows, choices, errors):
    parsed, original_indexes = [], []
    for index, raw in enumerate(rows):
        path = f'$.{name}[{index}]'
        indexes = _proposal_indexes(raw)
        try:
            row = (_gap(raw, choices) if name == 'gap_assignments'
                   else _responsibility(raw, choices))
            parsed.extend(_gap_assignments([row]) if name == 'gap_assignments'
                          else responsibilities([row]))
            original_indexes.append(index)
        except (KeyError, TypeError, ValueError) as error:
            errors.append({**_error(path, error, indexes, raw), **_gap_context(name, raw, choices)})
    return parsed, original_indexes


def _gap_context(name, raw, choices):
    if name != 'gap_assignments' or not isinstance(raw, dict):
        return {}
    reference = raw.get('gap_ref')
    if not isinstance(reference, str) or reference not in choices['gaps']:
        return {}
    gap = choices['gaps'][reference]
    return {'gap_obligations': [{key: gap[key] for key in
                                ('consumer_work_order_id', 'request_id', 'gap_id')}]}


def _proposal_indexes(row):
    if not isinstance(row, dict):
        return []
    source = row.get('source', row)
    index = source.get('work_order_index') if isinstance(source, dict) else None
    return [index] if type(index) is int and index >= 0 else []


def _gap(raw, choices):
    if 'gap_ref' not in raw:
        return raw
    if set(raw) != {'gap_ref', 'work_order_index', 'reason'}:
        raise ValueError('Gap action uses gap_ref, work_order_index and reason only.')
    source = choices['gaps'].get(raw['gap_ref'])
    if source is None:
        raise ValueError('gap_ref must select a gap from this Lead session.')
    return {'consumer_work_order_id': source['consumer_work_order_id'], 'gap_id': source['gap_id'],
            'work_order_index': raw['work_order_index'], 'reason': raw['reason']}


def _responsibility(raw, choices):
    if 'source' not in raw:
        return raw
    body = dict(raw)
    source, reference = body.pop('source'), body.pop('instance_ref')
    if any(name in body for name in ('work_order_index', 'source_work_order_id', 'instance_evidence_ref')):
        raise ValueError('Use source and instance_ref without legacy identity fields.')
    if set(source) == {'work_order_index'}:
        body.update(work_order_index=source['work_order_index'], source_work_order_id='')
    elif set(source) == {'work_order_id'}:
        body.update(work_order_index=-1, source_work_order_id=source['work_order_id'])
    else:
        raise ValueError('Select one source work_order_index or work_order_id.')
    if reference not in choices['instances']:
        raise ValueError('instance_ref must select a fixed observation from this Lead session.')
    body['instance_evidence_ref'] = reference
    return body


def _error(path, error, indexes, raw):
    if isinstance(error, KeyError):
        field = error.args[0]
        reason = f'Required field {field!r} is missing.'
        return {'path': path, 'reason': reason, 'proposal_indexes': indexes, 'raw': raw,
                'diagnostics': [{'path': f'{path}.{field}', 'code': 'required',
                                 'message': reason, 'proposal_indexes': indexes}]}
    diagnostics = getattr(error, 'diagnostics', ({'path': path, 'code': 'action_contract',
                                                'message': str(error)},))
    return {'path': path, 'reason': str(error), 'proposal_indexes': indexes, 'raw': raw,
            'diagnostics': [{**row, 'proposal_indexes': indexes} for row in diagnostics]}
