from plumb.executor.structured_output import OutputFormatError, parse_object, parse_object_with_span


def test_recovers_a_missing_closed_object_prefix():
    text = 'work_order_id": "wo-1",\n  "status": "complete"\n}'
    assert parse_object(text) == {'work_order_id': 'wo-1', 'status': 'complete'}


def test_preserves_a_valid_object():
    assert parse_object('{"work_order_id": "wo-1"}') == {'work_order_id': 'wo-1'}


def test_rejects_malformed_syntax_beyond_the_missing_prefix():
    text = 'work_order_id": "wo-1",\n  "status": "complete"\n'
    try:
        parse_object(text)
    except OutputFormatError:
        pass
    else:
        raise AssertionError('invalid JSON must not be accepted')

def test_recovers_a_missing_prefix_after_commentary_and_preserves_the_root_object():
    text = ('Explanation before the wire object.\n'
            'work_order_id": "wo-1", "status": "partial", '
            '"findings": ["kept"], "outer": {"status": "nested"}}')
    assert parse_object(text) == {'work_order_id': 'wo-1', 'status': 'partial',
                                   'findings': ['kept'], 'outer': {'status': 'nested'}}


def test_selects_a_unique_complete_object_from_exact_partial_fragments():
    text = (
        '{"work_order_id": "wo-1", "status": "complete", "findings": ["kept"]}\n'
        '{"open_items": [], "evidence_produced": [], "artifact_refs": ["staged-1"]}\n'
        '{"work_order_id": "wo-1", "status": "complete", "findings": ["kept"], '
        '"open_items": [], "evidence_produced": [], "artifact_refs": ["staged-1"]}\n'
    )
    assert parse_object(text) == {
        'work_order_id': 'wo-1', 'status': 'complete', 'findings': ['kept'],
        'open_items': [], 'evidence_produced': [], 'artifact_refs': ['staged-1'],
    }


def test_selects_one_copy_when_repeated_objects_are_identical():
    text = '{"work_order_id": "wo-1", "status": "complete"}\n{"work_order_id": "wo-1", "status": "complete"}\n'
    assert parse_object(text) == {'work_order_id': 'wo-1', 'status': 'complete'}


def test_rejects_incomparable_multiple_objects_even_when_each_fragment_is_valid():
    text = (
        '{"work_order_id": "wo-1", "status": "partial"}\n'
        '{"status": "complete", "open_items": ["different"]}\n'
    )
    try:
        parse_object(text)
    except OutputFormatError:
        pass
    else:
        raise AssertionError('incomparable complete objects must remain ambiguous')


def test_repairs_one_missing_key_colon_and_preserves_every_value():
    text = (
        '{"work_order_id": "wo-1", "status": "complete", '
        '"results": [{"gate_id": "gate-x", "verdict": "met", '
        '"reason","description retained verbatim"}], '
        '"numbers": [1, 2], "enabled": true, "nested": {"kept": ["value"]}}'
    )
    assert parse_object(text) == {
        'work_order_id': 'wo-1',
        'status': 'complete',
        'results': [{
            'gate_id': 'gate-x',
            'verdict': 'met',
            'reason': 'description retained verbatim',
        }],
        'numbers': [1, 2],
        'enabled': True,
        'nested': {'kept': ['value']},
    }


def test_repairs_an_adjacent_missing_key_colon_for_non_string_values():
    text = '{"reason" 7, "status": "retained", "nested": {"value": true}}'
    assert parse_object(text) == {
        'reason': 7,
        'status': 'retained',
        'nested': {'value': True},
    }


def test_rejects_a_missing_colon_repair_that_leaves_another_defect():
    text = '{"reason", "retained" "status"}'
    try:
        parse_object(text)
    except OutputFormatError:
        pass
    else:
        raise AssertionError('a second structural defect must remain rejected')


def test_rejects_a_missing_colon_repair_that_causes_a_duplicate_key():
    text = '{"reason", "retained", "reason": "changed"}'
    try:
        parse_object(text)
    except OutputFormatError:
        pass
    else:
        raise AssertionError('repair must not select one value from duplicate fields')


def test_repairs_multiple_missing_colons_fullwidth_colon_and_fenced_object():
    multi = '{"goal" "audit", "priority" 1, "progress_narrative"： "ok", "tags" , ["a"]}'
    assert parse_object(multi) == {
        'goal': 'audit',
        'priority': 1,
        'progress_narrative': 'ok',
        'tags': ['a'],
    }
    fenced = 'Here is the plan:\n```json\n{"next_work_orders" [], "stop_recommendation"： false}\n```'
    assert parse_object(fenced) == {
        'next_work_orders': [],
        'stop_recommendation': False,
    }


def test_parse_object_with_span_covers_repaired_fenced_missing_prefix_and_retry_fragments():
    fenced = 'Prefix note.\n```json\n{"work_order_id": "wo-1", "findings" ["obs 1"], "reason", "comma"}\n```\nSuffix note.'
    body, start, end = parse_object_with_span(fenced)
    assert body == {'work_order_id': 'wo-1', 'findings': ['obs 1'], 'reason': 'comma'}
    assert fenced[:start] == 'Prefix note.\n```json\n'
    assert fenced[end:] == '\n```\nSuffix note.'

    bare_trailing = '\ufeff {"work_order_id": "wo-1", "reason" "missing colon"}\nTrailing text.'
    body2, start2, end2 = parse_object_with_span(bare_trailing)
    assert body2 == {'work_order_id': 'wo-1', 'reason': 'missing colon'}
    assert bare_trailing[start2:end2] == '{"work_order_id": "wo-1", "reason" "missing colon"}'
    assert bare_trailing[end2:] == '\nTrailing text.'

    missing_prefix = 'Intro line.\nwork_order_id": "wo-1", "status": "complete"}'
    body3, start3, end3 = parse_object_with_span(missing_prefix)
    assert body3 == {'work_order_id': 'wo-1', 'status': 'complete'}
    assert missing_prefix[:start3] == 'Intro line.\n'
    assert missing_prefix[end3:] == ''

    retry = (
        'Before.\n'
        '{"work_order_id": "wo-1"}\n'
        '{"work_order_id": "wo-1", "status": "complete", "findings": ["kept"]}\n'
        'After.'
    )
    body4, start4, end4 = parse_object_with_span(retry)
    assert body4 == {'work_order_id': 'wo-1', 'status': 'complete', 'findings': ['kept']}
    assert retry[:start4] == 'Before.\n'
    assert retry[end4:] == '\nAfter.'

    try:
        parse_object_with_span('{"work_order_id" "wo-1"} {"work_order_id": "wo-2"}')
    except OutputFormatError:
        pass
    else:
        raise AssertionError('conflicting trailing object after colon repair must remain rejected')
