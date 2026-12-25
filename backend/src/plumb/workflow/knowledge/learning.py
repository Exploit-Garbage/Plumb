"""Evaluate declarative evidence-matching rules before publishing an immutable release.

These scores measure the supplied deterministic rule detector, not an LLM's research quality.
Study labels stay in the evaluation record; a released pack contains only matching rules.
"""

from plumb.contracts.research import evidence_text


STUDIES = 'learning_studies'
RELEASES = 'learning_releases'
ACTIVE = 'learning_active'


def learning_action(*, store, evidence, ids, task_id, action, payload):
    required = {'create': ('study_id', 'baseline', 'candidate', 'cases'),
                'evaluate': ('study_id',), 'publish': ('study_id', 'reason'),
                'rollback': ('version', 'reason'), 'list': ()}
    if action not in required or not isinstance(payload, dict):
        raise ValueError('Unknown learning action or non-object payload.')
    if any(key not in payload for key in required[action]):
        raise ValueError(f'Learning {action} requires fields {required[action]}.')
    for key in ('study_id', 'reason', 'version'):
        if key in payload and (not isinstance(payload[key], str) or not payload[key].strip()):
            raise ValueError(f'Learning {key} must be non-empty text.')
    task = store.load_task(task_id).record
    repo = store._repo
    if action == 'create':
        return _create(repo, evidence, task, payload)
    if action == 'evaluate':
        return _evaluate(repo, evidence, task, payload['study_id'])
    if action == 'publish':
        return _publish(repo, task, payload['study_id'], payload['reason'])
    if action == 'rollback':
        return _rollback(repo, task, payload['version'], payload['reason'])
    if action == 'list':
        return learning_state(repo, task.product_id)
    raise ValueError('Learning action must be create, evaluate, publish, rollback or list.')


def _create(repo, evidence, task, payload):
    study_id = payload['study_id']
    if not isinstance(study_id, str) or not study_id.strip():
        raise ValueError('study_id is required.')
    baseline, candidate = payload['baseline'], payload['candidate']
    _validate_pack(baseline)
    _validate_pack(candidate)
    current = active_pack(repo, task.product_id)
    if current is not None and current != baseline:
        raise ValueError('Study baseline must be the currently active rule pack.')
    if baseline['version'] == candidate['version']:
        raise ValueError('Baseline and candidate versions must differ.')
    cases = payload['cases']
    _validate_cases(cases, evidence, task.task_id)
    body = {'study_id': study_id, 'product_id': task.product_id, 'task_id': task.task_id,
            'baseline': baseline, 'candidate': candidate, 'cases': cases,
            'evaluation': None, 'simulation': True}
    repo.save(STUDIES, f'{task.product_id}:{study_id}', body, 0)
    return _public_study(body)


def _validate_pack(pack):
    if not isinstance(pack, dict) or set(pack) != {'version', 'rules'}:
        raise ValueError('A rule pack contains version and rules only.')
    if not isinstance(pack['version'], str) or not pack['version'].strip():
        raise ValueError('A rule pack version is required.')
    if not isinstance(pack['rules'], list) or not pack['rules']:
        raise ValueError('A rule pack needs non-empty rules.')
    seen = set()
    for rule in pack['rules']:
        if not isinstance(rule, dict) or set(rule) != {'id', 'contains'}:
            raise ValueError('Each rule contains id and a literal contains string.')
        if any(not isinstance(rule[key], str) or not rule[key].strip() for key in ('id', 'contains')):
            raise ValueError('Rule id and contains must be non-empty text.')
        if rule['id'] in seen:
            raise ValueError('Rule ids must be unique.')
        seen.add(rule['id'])


def _validate_cases(cases, evidence, task_id):
    if not isinstance(cases, list) or not cases:
        raise ValueError('Learning requires labeled evidence cases.')
    ids, bodies, splits = set(), set(), set()
    for case in cases:
        if not isinstance(case, dict) or set(case) != {'id', 'split', 'evidence_id', 'expected'}:
            raise ValueError('Cases contain id, split, evidence_id and expected.')
        if any(not isinstance(case[key], str) or not case[key].strip()
               for key in ('id', 'split', 'evidence_id')):
            raise ValueError('Case id, split and evidence_id must be non-empty text.')
        if case['id'] in ids or case['split'] not in ('train', 'validation', 'holdout'):
            raise ValueError('Case ids must be unique and splits must be train/validation/holdout.')
        if type(case['expected']) is not bool:
            raise ValueError('Each case expected result is boolean.')
        body = evidence_text(evidence.read_bytes(task_id, case['evidence_id']))
        if body in bodies:
            raise ValueError('Duplicate evidence content would leak between evaluation cases.')
        ids.add(case['id'])
        bodies.add(body)
        splits.add(case['split'])
    if splits != {'train', 'validation', 'holdout'}:
        raise ValueError('Train, validation and holdout evidence are all required.')


def _study(repo, task, study_id):
    row = repo.load(STUDIES, f'{task.product_id}:{study_id}')
    if row is None or row[0]['task_id'] != task.task_id:
        raise ValueError('Study is not owned by this task.')
    return row


def _evaluate(repo, evidence, task, study_id):
    with repo.transaction() as transaction:
        body, revision = _study(transaction, task, study_id)
        if body['evaluation'] is not None:
            return _public_study(body)
        scores = {name: _scores(body[name], body['cases'], evidence, task.task_id)
                  for name in ('baseline', 'candidate')}
        passed = all(scores['candidate'][split]['accuracy'] >= scores['baseline'][split]['accuracy']
                     for split in ('validation', 'holdout'))
        passed = passed and scores['candidate']['holdout']['accuracy'] > scores['baseline']['holdout']['accuracy']
        evaluation = {'passed': passed, 'scores': scores,
                      'kind': 'deterministic_literal_rule_evaluation', 'simulation': True}
        updated = {**body, 'evaluation': evaluation}
        transaction.save(STUDIES, f'{task.product_id}:{study_id}', updated, revision)
        return _public_study(updated)


def _scores(pack, cases, evidence, task_id):
    scores = {}
    for split in ('train', 'validation', 'holdout'):
        selected = [case for case in cases if case['split'] == split]
        correct = 0
        for case in selected:
            text = evidence_text(evidence.read_bytes(task_id, case['evidence_id']))
            prediction = any(rule['contains'] in text for rule in pack['rules'])
            correct += prediction == case['expected']
        scores[split] = {'correct': correct, 'total': len(selected), 'accuracy': correct / len(selected)}
    return scores


def _publish(repo, task, study_id, reason):
    if not isinstance(reason, str) or not reason.strip():
        raise ValueError('Publishing requires an operator review reason.')
    with repo.transaction() as transaction:
        body, _ = _study(transaction, task, study_id)
        if not body['evaluation'] or not body['evaluation']['passed']:
            raise ValueError('Candidate did not pass the baseline/holdout publication gate.')
        current = active_pack(transaction, task.product_id)
        if current is not None and current != body['baseline']:
            raise ValueError('Active baseline changed; evaluate a new study before publishing.')
        for pack in (body['baseline'], body['candidate']):
            key = f'{task.product_id}:{pack["version"]}'
            existing = transaction.load(RELEASES, key)
            if existing and existing[0]['pack'] != pack:
                raise ValueError('A released version is immutable.')
            if not existing:
                transaction.save(RELEASES, key, {'product_id': task.product_id, 'pack': pack,
                                 'study_id': study_id, 'task_id': task.task_id, 'simulation': True}, 0)
        _activate(transaction, task.product_id, body['candidate']['version'], 'publish', reason)
    return learning_state(repo, task.product_id)


def _rollback(repo, task, version, reason):
    if not isinstance(reason, str) or not reason.strip():
        raise ValueError('Rollback requires an operator reason.')
    with repo.transaction() as transaction:
        if transaction.load(RELEASES, f'{task.product_id}:{version}') is None:
            raise ValueError('Rollback version has not been released.')
        _activate(transaction, task.product_id, version, 'rollback', reason)
    return learning_state(repo, task.product_id)


def _activate(repo, product_id, version, action, reason):
    prior = repo.load(ACTIVE, product_id)
    body = {'product_id': product_id, 'version': version, 'simulation': True}
    repo.save(ACTIVE, product_id, body, prior[1] if prior else 0)
    sequence = (
        repo.count_collection('learning_audit')
        if hasattr(repo, 'count_collection')
        else len(repo.list_collection('learning_audit'))
    ) + 1
    repo.save('learning_audit', f'release-{sequence}',
              {**body, 'action': action, 'reason': reason, 'previous': prior[0] if prior else None}, 0)


def active_pack(repo, product_id):
    active = repo.load(ACTIVE, product_id)
    if active is None:
        return None
    return repo.load(RELEASES, f'{product_id}:{active[0]["version"]}')[0]['pack']


def learning_state(repo, product_id):
    return {
        'simulation': True, 'active_pack': active_pack(repo, product_id),
        'studies': [_public_study(body) for _, body, _ in repo.list_collection(STUDIES)
                    if body['product_id'] == product_id],
        'releases': [body for _, body, _ in repo.list_collection(RELEASES)
                     if body['product_id'] == product_id],
        'history': [body for _, body, _ in repo.list_collection('learning_audit')
                    if body['product_id'] == product_id],
    }


def _public_study(body):
    return {key: body[key] for key in ('study_id', 'task_id', 'product_id', 'simulation', 'evaluation')}
