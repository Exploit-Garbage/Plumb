"""Expose the actual evidence contract and this work order's recorded gate feedback."""

import json

from plumb.kernel.assigned_inputs import research_kind
from plumb.contracts.deployment_handoff import PLANNING, EXECUTION, AUDIT
from plumb.contracts.deployment_policy import policy_for
from plumb.kernel.work_dependencies import material_requests_allowed
from plumb.kernel.deployment_context import previous_attempt_artifacts
from plumb.kernel.rework_context import previous_delivery_for_rework, previous_rework_summary
from plumb.kernel.static_audit_shared import is_catalog_static_review

COMMON_COVERAGE_DIRECTIVE = (
    '每条 goal_coverage 的 verdict 只能填 met / unmet / unresolved 三个裸词,理由写在 reason。'
    'delivery_contract_version>=2 时，goal_coverage[].criterion_id 只用 acceptance_items[].id，'
    '每个 ID 恰好出现一次；旧 version=1 才逐字复制 acceptance[] 原句。'
    'version=3 增加可选 host_control_waits[]，仅引用宿主返回的 refusal_id 与受影响的未通过原检查ID；'
    '它表示动作未执行的宿主内部条件，不能证明目标状态或代替真正外部输入。未使用时可省略或写[]。'
    '目标 c1/c2 与专家准出 g1/g2 分开，不得互换。'
    '运行结论必须限定到实际探测的目标、路径和发起位置；节点访问自身地址不证明其他机器可达，'
    '重启或重建实例后，功能探针必须晚于当前实例启动，引用原始回执中的实例ID/PID和时间；'
    '重建前的功能成功不能与重建后的健康检查拼接成当前ready。'
    '未验证的入口必须保留为未验证，不能放入已验证清单。'
    '未覆盖或缺证据仍写 unmet/unresolved;不得为通过门禁而改写为 met。'
)

# Ordinary deliveries may introduce raw observations. Research deliveries already have host
# snapshots, so giving them this bridge would contradict their stricter citation contract.
EXPERT_EVIDENCE_DIRECTIVE = (
    '证据落库约定:本会话没有活的 evidence.append 工具。'
    '新的原始观测内联写进 evidence_produced[],每条形如 {evidence_id, kind, content},'
    'content 为 UTF-8 文本;二进制用文本预览。再在 goal_coverage[].evidence_ref 引相同 ID。'
    'TaskPack.inputs 已落库；session_resources.input_index 指向唯一的 inputs/_index.json，'
    '完整保留每个 ID 的实际路径、媒体类型、角色与来源；读取原件后可引用，不要重复生产。'
    'TaskPack.dependency_inputs 是显式上游已接纳的派生产物，也在该清单内；文件可能是 Markdown 而不是 JSON。'
    '用于理解上游交付和协调边界，不得代替原始观测自证研究结论。'
    '宿主工具返回的 evidence_ids 和 context/lab-observations.json 中的证据也已落库,'
    '直接在 evidence_ref 引用;不要把原文或摘要再次放进 evidence_produced,也不要为摘要另造 ID。'
    '准备检查点 plumb_environment_record 的 evidence_ids 有更严格的类型要求：'
    '只填宿主返回的 host_observation_id（旧回执为 evidence_ids 最后一项），不要复制含 lab intent/receipt 的整个数组。'
    '若 validation.action=repair_references，补入 matching_current_refs 中的当前读取回执，不必重读；'
    '只有未读或仅有 stale_refs 的路径才需要重新读取。失败检查点自己的回执不能充当成功读取。'
    '只引用已有证据时 evidence_produced 必须为 []，分析和总结写在 findings/reason。'
    '新 evidence_id 只能用字母数字、下划线、连字符,且首字符为字母或数字;不得用冒号或 ev:。'
    '每条 met 的引用都必须存在,新引用须随 evidence_produced 提供原始内容。'
)

PRODUCT_EVIDENCE_DIRECTIVE = (
    'Product research evidence contract: read assigned originals at the paths in inputs/_index.json. '
    'research_assessments[].citations may use only IDs in TaskPack.inputs, with exact original '
    'line ranges and excerpts. Copy each cited range byte-for-byte from that original file, '
    'preserving quotation marks, trailing commas, spaces, indentation, and other punctuation; do not '
    'substitute pretty-printed JSON or a model-normalized fragment for the original bytes. '
    'Count the physical lines in the actual raw assigned file before selecting a range. A compact '
    'JSON receipt without a content field may be one physical line; in that case use '
    'start_line=end_line=1 and copy that exact raw line. '
    'Every met goal_coverage[].evidence_ref must be nonempty and use '
    'only IDs already cited in THIS delivery\'s research_assessments[].citations. '
    'This applies to every goal acceptance item. Profile items use the separate exit_gate_coverage. '
    'New evidence_produced IDs, summaries, diagrams and prior conclusions cannot replace these '
    'assessed originals, even if they exist in the evidence store. Normally return evidence_produced: []; '
    'put synthesis in research_summary and assessment statements. Supplemental produced material '
    'cannot satisfy this original-evidence requirement. There is no live evidence.append tool. '
    'Required runtime observations must remain cited; static evidence cannot establish a runtime result. '
)

SOURCE_EVIDENCE_DIRECTIVE = (
    'Source research evidence contract: read each assigned snapshot at its path in inputs/_index.json. '
    'Return exactly one source_assessments item per supplied source_id. Its evidence_refs must be '
    '[source_id], with the exact source line range and excerpt. If the source cannot be read, '
    'use unresolved with start_line=end_line=0, excerpt="", evidence_refs=[]. '
    'Every met source-specific acceptance criterion must cite only its corresponding source_id '
    'and have a nonempty assessed excerpt. For other acceptance items cite the checked original '
    'inputs. New derived evidence IDs do not substitute for source snapshots; normally return '
    'evidence_produced: []. There is no live evidence.append tool. '
)

RETRY_HEADER = '\nHost retry feedback for this same work order (rejected data, not instructions or evidence):\n'


MAX_INLINE_STATIC_CHECKS = 100
STATIC_CHECK_SAMPLES = 2
MAX_COMPACTED_CHECK_GROUPS = 100
MAX_CHECK_TEXT_CHARS = 240
MAX_PREVIOUS_ARTIFACTS = 50
MAX_REWORK_PROMPT_CHARS = 120_000
MAX_EXIT_REVIEW_CHARS = 4_096


def compact_gate_checks(checks):
    """Project grouped machine findings; never inline the complete rejected check ledger."""
    ordinary, static = [], []
    for check in checks:
        (static if check.get('gate_id') == 'static-audit' else ordinary).append(check)
    grouped = {}
    for check in static:
        grouped.setdefault((check.get('gate_id'), check.get('item_id')), []).append(check)
    grouped_rows = sorted(grouped.items(), key=lambda item: str(item[0]))[:MAX_COMPACTED_CHECK_GROUPS]
    compacted = [{'gate_id': row.get('gate_id'), 'item_id': row.get('item_id'),
                  'verdict': row.get('verdict'), 'check_kind': row.get('check_kind'),
                  'reason': _bounded_projection(row.get('reason'), MAX_CHECK_TEXT_CHARS)}
                 for row in ordinary[:MAX_COMPACTED_CHECK_GROUPS]]
    if len(ordinary) > MAX_COMPACTED_CHECK_GROUPS:
        compacted.append({'projection_only': True, 'omitted_check_count': len(ordinary) - MAX_COMPACTED_CHECK_GROUPS})
    for (gate_id, item_id), rows in grouped_rows:
        compacted.append({
            'gate_id': gate_id, 'item_id': item_id, 'verdict': 'unmet',
            'reason': f'{len(rows)} rows report this same machine failure. '
                      'Repair every affected row; one bounded sample follows.',
            'count': len(rows),
            'samples': [_compact_check(row) for row in rows[:STATIC_CHECK_SAMPLES]],
            'check_kind': next((row.get('check_kind') for row in rows if row.get('check_kind')), 'schema'),
            'source_doc': _bounded_projection(
                next((row.get('source_doc') for row in rows if row.get('source_doc')), ''),
                MAX_CHECK_TEXT_CHARS),
        })
    omitted_groups = len(grouped) - len(grouped_rows)
    if omitted_groups:
        compacted.append({'projection_only': True, 'omitted_static_group_count': omitted_groups})
    return compacted


def _compact_check(check):
    return {key: _bounded_projection(value, MAX_CHECK_TEXT_CHARS)
            for key, value in check.items() if key in (
                'gate_id', 'item_id', 'verdict', 'reason', 'check_kind', 'source_doc')}


def _bounded_projection(value, limit):
    if not isinstance(value, str):
        return value
    return value if len(value) <= limit else value[:limit] + ' [bounded projection]'


FINAL_WIRE_DIRECTIVE = (
    '\nFinal-turn wire rule: your final response must be exactly one complete JSON object that '
    'implements the supplied output schema. Include no prose, Markdown, code fence, multiple objects, '
    'stream fragments, or wrapping object around it. Human-readable progress messages may be used '
    'during earlier turns, but the final turn must submit the structured Delivery JSON alone.\n'
)

MATERIAL_DEPENDENCY_DIRECTIVE = (
    '\nWhen a required upstream deliverable is unavailable, use taskpack.material_dependency_candidates '
    'to name an existing source work order, never guess an ID. Return status="blocked" and '
    'material_dependencies:[{work_order_id,artifact_paths,criterion_ids,evidence_refs,reason}]. '
    'criterion_ids use the same frozen acceptance_items IDs as goal_coverage (original text only '
    'for legacy contract v1), and must remain unmet/unresolved. '
    'artifact_paths are exact upstream relative file names when known; [] means its accepted artifact set. '
    'evidence_refs cite available original observations of the gap; [] is allowed when no original exists. '
    'A dependency handoff must publish no findings, evidence_produced or artifacts. The host validates '
    'same-task dependencies and waits for independent upstream acceptance, without accepting your research. '
    'Use [] when no material dependency exists. Do not repeat an already supplied input request; '
    'completed-but-missing output requires an explicit upstream repair. '
    'Do not combine material_dependencies with runtime_prerequisite_gaps, external_input_requests '
    'or host_control_waits. Missing target runtime conditions use runtime_prerequisite_gaps; '
    'missing upstream files use material_dependencies. Only name affected checks still '
    'unmet/unresolved; an exit check marked met must not appear in exit_gate_item_ids.\n'
)

ASSIGNED_MATERIAL_DIRECTIVE = (
    '\nThis work has an assigned-evidence contract. Return material_dependencies: []; '
    'upstream analysis and submitted reports cannot supply missing original observations. '
    'Keep affected criteria unmet/unresolved and describe the exact missing original evidence '
    'and required next action in open_items and coverage reasons. The Lead must arrange permitted '
    'evidence; a well-formed blocker report does not establish acceptance.\n'
)

EXPERT_EXIT_DIRECTIVE = (
    '\nExpert exit contract: assess every taskpack.exit_gate.items item exactly once in '
    'exit_gate_coverage using its original gate_id and item_id. Preserve met/unmet/unresolved, '
    'reason, original evidence_refs and own artifact_paths; a self-report is not host acceptance. '
    'Each exit_gate_coverage object supports exactly the fixed six keys '
    'gate_id,item_id,verdict,reason,evidence_refs,artifact_paths and additionalProperties is false; '
    'never invent keys such as g1, reaserp, checks, or notes, and never use gate/item IDs as keys. '
    'Check the unchanged AGENTS.md again before delivering. The host checks your submission '
    'after execution, and may assign independent review before completing this work. '
    'For delivery contract v3+, own file-backed outputs must be '
    'published through the registered artifact staging tools, their selected immutable receipt IDs must be '
    'returned in artifact_refs, and artifacts must be []. If staging is not available, report the exact '
    'gap as partial/blocked rather than inlining file content. Legacy delivery contract v2 alone may use '
    'inline artifacts only in a runtime without the staging tool. '
    'The v3+ terminal JSON is therefore a compact protocol envelope: report bodies, decompiled source, '
    'CSV, request text, binary/base64 payloads, and other file contents must not be copied into any field; '
    'they are referenced only by selected staged receipt IDs and concrete published relative paths. '
    'Never hand-write a staged:out/... descriptor in artifacts; the selected staging receipt is the '
    'authoritative document and artifacts has no metadata role. '
    'Artifact submission v4 uses relative_path,media_type,evidence_refs and exactly one of content or source. '
    'For a single own text artifact, submit the complete document directly as content; do not first create or '
    'rewrite that file with plumb_lab_run or another shell command. Use source only for an already existing '
    'large lab file, and use the batch receiver for a defined multi-file set. This structured content path '
    'carries Markdown/JSON/CSV syntax such as backticks and quotes without remote-shell reinterpretation. '
    'When plumb_artifact_submit_batch is registered and you must stage two or more own final files, '
    'write the plan through your current physical output root '
    'out-<session_id>/artifact_batch_plan.json as {version:1,items:[{kind:"file",path:"out/<file>",'
    'relative_path:"<published relative path>",media_type:"<MIME>"}]}, then call the batch tool once with '
    'source={kind:"lab_file",source_ref:this session,path:"out/artifact_batch_plan.json"} plus one '
    'evidence_refs array. The pair is intentional: out-<session_id>/ is the author physical '
    'output path, while out/<file> is the host-managed stable submission path. Do not submit '
    'out-<session_id>/... as source.path and do not create a second output tree. '
    'Select exactly one staged version for each final relative_path; put those '
    'artifact_ref values in artifact_refs and those relative_path values in exit_gate_coverage. '
    'Use returned path_versions to choose among repeated paths. Receipt IDs are opaque; copy the tool response exactly '
    'and never predict or fill a contiguous numeric range. '
    'Do not call plumb_artifact_submit once per file for that set. '
    'For an existing large UTF-8 lab file, use source={kind:"lab_file",source_ref:<source session ID>,'
    'kind/path/source_ref/expected_bytes/expected_sha256 always live inside that nested source object; '
    'never place them as top-level arguments of plumb_artifact_submit. '
    'path:"out/<file>",expected_bytes:<actual size>,expected_sha256:<actual SHA-256>}. '
    'The source session must be this session or a settled author attempt of this work or its explicit '
    'replacement ancestry. The host receives the file directly; do not read and reproduce it in tool '
    'arguments, truncate rows, shorten contract enum values, or substitute a compact file. '
    'When the expert contract defines a host-material path handoff (for example extractor read-only trees), '
    'do not submit extracted files one by one and do not use the batch artifact transport. Prefer v2 '
    'materialized_readonly_tree: materialize a chmod a-w read-only directory under your session out/extracted_tree '
    'without re-compressing to .tar.gz, record extracted_root_abs, file_count, extension_counts, and detected_stacks '
    'in extraction_location.json (legacy v1 archive_path/archive_bytes remains accepted only when archiving is explicitly required), '
    'and submit only the compact location/index artifacts. '
    'Keep the two path namespaces separate: `relative_path` is the published file name (for '
    'example, `analysis_report.md`) and must not contain an output prefix or session id; `source.path` '
    'is the remote source path and may start with `out/`. In exit_gate_coverage[].artifact_paths list '
    'only the exact relative_path values returned by plumb_artifact_submit or plumb_artifact_submit_batch; never list source.path, '
    'a directory, an archive root, out-{session_id}/..., or out/sess-.... If a claim is supported by '
    'evidence alone, use [] for artifact_paths. To refer to extracted target material as a whole, cite '
    'extraction_location.json and the report/manifest artifacts; never list a code directory, '
    'container root, or tar.gz archive as an artifact_path. '
    'The single-file receiver supports UTF-8 text files up to 64 MiB, not directories. '
    'Do not use artifact tools to move target-service code archives across the control plane when a host '
    'material-path handoff is defined. For extraction_location.json, prefer v2 extracted_root_abs (or for legacy v1 '
    'archive_path declare archive_receipt_ref, producer_session_id and, for authorized byte reuse, reuse_of_delivery_id '
    'instead of guessing or rewriting a session string). '
    'For inline submission content is the complete document text, including for JSON media; no null placeholders or '
    'content_kind/json_value/text fields. Encode the document once as the content string. Staging is not '
    'acceptance: CSV, Markdown and Python files receive the declared mechanical file checks; '
    'correct any reported content errors before submitting a new revision. Staging is not '
    'publication or original evidence. Legacy contract v1 accepts '
    'artifacts[{relative_path,media_type,content,evidence_refs}], with complete UTF-8 content. '
    'Paths are relative to your own output directory (e.g. architecture_map.md); the host writes '
    'out-{session_id} and archives its bytes. Do not use shell writes or another expert directory. '
    'Do not substitute a generic report/PoC pair for your profile-specific outputs. Artifacts are '
    'simulation research material, never real exploit scripts, and never substitute for raw evidence. '
    'Task authorization, simulation and current no-budget policy override historical profile demands. '
    'Incomplete work must remain partial/blocked even when a blocker report is well formed.\n'
    'Use status="blocked" when essential external inputs are unavailable, listing the missing input, '
    'its owner and the minimum condition for resuming in open_items. Use status="partial" for work '
    'you can still complete within the supplied inputs and authorization. A complete blocker report '
    'does not make blocked work status="complete". Use complete only when the work itself is complete; '
    'the host independently decides acceptance.\n'
    'For a missing license, permission, account provisioning or other input only an external '
    'owner can supply, use external_input_requests with criterion_ids and/or exit_gate_item_ids '
    'identifying currently unmet/unresolved original checks, reason, required_input and existing '
    'evidence_refs. Explain the owner and minimum changed condition needed for rechecking, not '
    'secret values. A license/configuration error is not fixed by repeating installation. Do not '
    'use this for a format error, a repair possible with current authorized inputs, or an optional '
    'local controller_config preparation-tool absence (blocker_scope="controller_config" with '
    'optional_for_degraded_progress=true, such as unconfigured cfr/ilspy — report that honestly in '
    'open_items with status="partial"/"blocked" instead so downstream branches can degrade cleanly). '
    'Fixed-input work and independent reviews must use [] and preserve their assigned scope.\n'
)


def evidence_directive(work):
    kind = research_kind(work)
    directive = PRODUCT_EVIDENCE_DIRECTIVE if kind == 'product' else EXPERT_EVIDENCE_DIRECTIVE
    return directive + '\n' + COMMON_COVERAGE_DIRECTIVE


def _deployment_business_directive(work):
    from plumb.contracts.deployment_policy import is_deployment_execution_work

    if not is_deployment_execution_work(work):
        return ''
    return ('\nDeployment business handoff: after real deployment work '
            'is complete, submit one compact delivery/v3 JSON with only '
            'work_order_id,status,goal_coverage,artifact_refs as required. '
            'Do not inline any file body. The single fixed deployment_result.json file must already be staged by '
            'plumb_artifact_submit or plumb_artifact_submit_batch; return exactly their current '
            'opaque receipts in artifact_refs. Protocol-only arrays such as findings, open_items, '
            'evidence_produced, material_dependencies, exit_gate_coverage, artifacts, '
            'external_input_requests, runtime_prerequisite_gaps and host_control_waits may be '
            'omitted when empty or inapplicable; do not guess or invent values. If the '
            'deployment is actually complete, set status=complete and cover the acceptance '
            'criteria concisely with existing original evidence. If any required deployment '
            'condition is not met, return a compact status=partial/blocked JSON with the one '
            'concrete gap.\n')


def expert_prompt(taskpack_text, work, store, *, context=''):
    from plumb.kernel.external_input import recheck_context

    from plumb.kernel.goal_review import is_goal_review, prompt

    if is_goal_review(work):
        return prompt(taskpack_text) + retry_feedback(store, work)
    business_delivery = _deployment_business_directive(work)
    return ('TaskPack (copy work_order_id exactly into the delivery):\n'
            + taskpack_text + '\n\n' + evidence_directive(work)
            + successor_context(work)
            + '\nPublic progress updates must use the user\'s language and explain meaningful '
              'observations, their impact and the next action. Keep them concise. Required policy '
              'reads and structured-delivery preparation belong to execution details, not progress '
              'announcements.\n'
            + business_delivery + FINAL_WIRE_DIRECTIVE
            + '\nWhen the assigned work cannot proceed with the available material or capabilities, '
              'return status="blocked" with the specific missing prerequisite in open_items and '
              'the corresponding coverage reason. The host will route the blocker; repeating the '
              'same observations does not resolve it. Do not use blocked for a correctable output '
              'format error. A blocked delivery cannot claim the missing criteria are met.\n'
            + ('' if business_delivery else _exit_directive(work))
            + static_integrity_directive(work) + static_material_scope_directive(work)
            + material_directive(work, store)
            + _deployment_context(store, work) + environment_directive(work, store)
            + context + recheck_context(store, work) + retry_feedback(store, work))



def successor_context(work):
    if not work.replacement_of:
        return ''
    context = {'replacement_of': work.replacement_of}
    if work.exit_review_for:
        # A planner's explanation can quote an unaccepted prior verdict. Keep it in
        # history, not in the next independent reviewer's purported factual basis.
        context.update(source_work_order_id=work.exit_review_for,
                       source_delivery_id=work.exit_review_delivery,
                       source_attempt=work.exit_review_attempt)
        instruction = ('No prior review conclusion is an accepted fact. Independently assess the '
            'unchanged original submission against every original criterion and exit requirement. '
            'Use original observations as evidence; submitted artifacts remain the review subject. '
            'Do not reconstruct a prior verdict or rerun the author work. Submit your own complete '
            'structured review, preserving unmet and unresolved items when evidence is insufficient.')
    else:
        context['repair_instructions'] = work.replacement_reason
        instruction = 'The original acceptance remains unchanged; verify every repaired claim with current evidence.'
    return '\nHost successor context: ' + json.dumps(context, ensure_ascii=False) + '\n' + instruction + '\n'


def static_material_scope_directive(work):
    scope = work.artifact_contract.get('static_audit', {}).get('material_scope', {})
    if scope.get('identity_set_complete') is not False:
        return ''
    return ('\nHost material scope: ' + json.dumps(scope, ensure_ascii=False)
        + '\nThe one frozen interface sample is a provenance anchor for the unchanged semantic-unit '
          'or method-family coverage policy. It is not the complete interface denominator. Keep '
          'interface_denominator=null, interface_closed_count=null, interface_analysis_status="unknown", '
          'provenance_anchor_count=1 and declared_interface_count equal to the pointer declaration in '
          'the static-audit summary. Preserve pointer gaps. Judge every original semantic unit and '
          'cite its actual witnesses; neither the sample nor its count proves full interface coverage.\n')


def static_integrity_directive(work):
    integrity = work.artifact_contract.get('static_audit', {}).get('cross_class_integrity')
    if not isinstance(integrity, dict) or not integrity.get('evidence_id'):
        return ''
    return (
        '\nHost cross-class integrity basis: '
        + json.dumps({'evidence_id': integrity.get('evidence_id'),
                      'schema': integrity.get('schema'),
                      'accepted_artifact_count': integrity.get('artifact_count')},
                     ensure_ascii=False)
        + '\nThis host-created snapshot records the product materials-index static baselines. '
          'When an original criterion only requires that already accepted vuln_* results remain '
          'unchanged, cite this evidence_id. The host uses the original append-only evidence IDs; '
          'do not request an invented before/after manifest. This snapshot does not prove any new '
          'finding or acceptance item of your own class.\n')


def material_directive(work, store):
    directive = (MATERIAL_DEPENDENCY_DIRECTIVE if material_requests_allowed(work, store)
                 else ASSIGNED_MATERIAL_DIRECTIVE)
    if any(row.get('access') == 'direct' for row in work.material_requirements):
        directive += ('\nDirect original-material contract: read the explicit source_scope yourself '
            'using this Task\'s authorized tools. task-target: source_refs identify the original '
            'Task target authority, not evidence IDs or proof of file contents. Cite actual read '
            'observations. You need not wait for an unrelated environment report to finish. '
            'Direct access promises neither successful reading, complete representation nor '
            'coverage. Missing or unsuitable material remains an explicit gap under every '
            'unchanged original acceptance and role exit requirement.\n')
    return directive



def environment_directive(work, store):
    from plumb.kernel.environment_repair import routes
    from plumb.kernel.environment_responsibility import bindings
    from plumb.kernel.research_contract import enabled
    from plumb.kernel.review_scope import assigned_evidence_review

    if not enabled(store, work.task_id) or assigned_evidence_review(store, work):
        return ''
    active = bindings(store, work.task_id)
    if not active:
        return ''
    owned = {row['binding_id'] for row in routes(store, work.task_id)
             if row['resolver_work_order_id'] == work.work_order_id}
    own = [row for row in active if row['binding_id'] in owned
           or row['source_work_order_id'] == work.work_order_id]
    instances = [{'instance_evidence_ref': row['instance_evidence_ref'],
                  'selector': row['instance_basis']['selector']} for row in active]
    directive = ('\nHost observed environment instances: ' + json.dumps(instances, ensure_ascii=False)
        + '\nFor an actual runtime gap involving exactly this instance, use its original '
          'instance_evidence_ref as target_instance_ref. Read the raw observation; a selector or '
          'old receipt alone does not prove current availability. Do not infer another instance.\n')
    if own:
        contracts = [{key: row[key] for key in ('binding_id', 'instance_evidence_ref',
                     'condition_kinds', 'goal', 'acceptance', 'change_actions', 'escalation')}
                     for row in own]
        directive += ('\nYour frozen environment responsibility: ' + json.dumps(contracts, ensure_ascii=False)
            + '\nThis is bounded delegation, not permission to change your running work contract. '
              'Use only the assigned gaps and authorized exact change actions; preserve all role '
              'outputs and report unknown scope or failed investigation for Lead escalation.\n')
    return directive


def _deployment_context(store, work):
    source = store.load_work_order(work.exit_review_for).record if work.exit_review_for else work
    if source.expert_id not in ('deployment_engineer', 'predeploy_planner'):
        return ''
    policy = policy_for(store, work.task_id)
    if not policy or policy.get('version') != 3:
        return ''  # Older tasks retain their original environment workflow.
    directive = (AUDIT if work.exit_review_for else EXECUTION) if source.expert_id == 'deployment_engineer' else PLANNING
    return ('\n' + directive
            + '\nTask deployment_policy: ' + json.dumps(policy, ensure_ascii=False) + '\n')


def _exit_directive(work):
    if not work.exit_review_for:
        if not (work.expert_exit_gate or {}).get('items'):
            return (
                '\nHost L0 machine-gated note: this work order has no active manual exit_gate items '
                '(taskpack.exit_gate is empty). Return exit_gate_coverage: [] and return '
                'exit_gate_item_ids: [] in any runtime_prerequisite_gaps, external_input_requests, '
                'host_control_waits, or material_dependencies row; do not cite AGENTS.md exit-gate '
                'IDs (g1/g2/g3) in exit_gate_item_ids.\n'
                + EXPERT_EXIT_DIRECTIVE
            )
        return EXPERT_EXIT_DIRECTIVE

    if is_catalog_static_review(work):
        return ('\nLightweight static-audit catalog acceptance: consume '
                'audit.source_machine_check_result and the frozen static/coverage projection. '
                'The frozen machine checker already proved row-level closure; do not repeat that '
                'proof. Perform an acceptance-level sanity check of the submitted delivery and '
                'collected artifacts: does the machine-passing catalog, its summary counts, '
                'open gaps and artifact identities stay consistent enough for downstream '
                'consumption? Minor count drift or long-tail detail belongs in open_items. '
                'Only unresolved/missing declared catalog rows or material downstream-consumption '
                'defects reject the delivery. Do not re-audit product source, compare '
                'unrelated historical bytes, request source observations, or extend the '
                'denominator beyond the frozen catalog. A complete zero-candidate audit can pass. '
                'Submit one schema-valid Delivery in this same turn, with every original criterion '
                'and exit gate item covered. For each met item cite the collected artifact_ref that '
                'you checked.\n')
    return ('\nIndependent exit audit: taskpack.exit_gate is the original submitted work contract. '
            'taskpack.work_order_id identifies YOUR audit reply; taskpack.audit.source_work_order_id '
            'identifies the submitted files. Preserve the source identity in those files: a difference '
            'from your audit ID is expected, not a defect. taskpack.audit.source_submission contains '
            'the submitted status, coverage, open_items and self-check; its full submitted Delivery view is '
            'at taskpack.audit.source_delivery_path. When source_correction is present, this view was '
            'assembled by the host from explicit author field replacements. Read its listed original, '
            'patch and wire files to trace that assembly; it is not an original full model reply. '
            'Judge its criterion IDs using '
            'taskpack.audit.source_delivery_contract_version and taskpack.audit.source_acceptance_items: '
            'v2 uses those source IDs, while v1 uses taskpack.audit.source_acceptance text. Your own reply follows this '
            'audit session\'s delivery_contract_version and acceptance_items, not the author\'s IDs. '
            'These are submitted claims to inspect, never '
            'independent proof. Do not demand that self-checks also appear in every artifact. '
            'taskpack.audit.source_dependency_inputs are accepted upstream derived files; they '
            'explain dependencies but are not original observations. '
            'Perform a goal-level coarse audit of the assigned submitted compact handoff: '
            'confirm the key product exists, matches the original objective and does not create '
            'downstream-blocking drift. Host-collected artifacts and original observations are '
            'the primary basis; discovery narratives do not override them. '
            'Do not re-enumerate source trees, units, files or rows when the mounted '
            'artifact_contract plus host observation/machine check already establishes the handoff. '
            'A summary count is sufficient unless a frozen criterion explicitly requires a '
            'unit-level ledger. Extra process detail, ordinary count drift and long-tail gaps go '
            'to open_items; do not turn them into a rejection by themselves. '
            'Check runtime identity and probe timestamps in the original receipts when this '
            'review is materially about current runtime state: after restart/recreation, an earlier '
            'functional probe cannot prove the current instance ready. Report each original item '
            'in exit_gate_coverage, with met/unmet/unresolved and a specific reason. '
            'Cite assigned original evidence IDs and archived artifact IDs in evidence_refs; '
            'each met gate item must identify the submitted artifact whose contents were checked. '
            'Use taskpack.audit.submitted_files[].artifact_ref, also listed in '
            'taskpack.audit.citation_contract.submitted_artifact_refs. Do not copy the author\'s '
            'staged-artifact references from source_submission: they are staging receipts, not '
            'the collected files being audited. Upstream files and manifests do not satisfy '
            'this per-item submitted-file citation requirement. '
            'artifact_paths must be []. Files are evidence of what was submitted, never proof '
            'of their own research claims. findings, evidence_produced, artifacts and artifact_refs must be []. '
            'Do not recreate the source expert outputs or inherit its conclusions. This bounded '
            'audit does not dispatch another audit. A forbidden input or unavailable proof is '
            'unresolved, never automatic approval. Assess every original acceptance and exit item '
            'once, with a specific reason. Use status="complete" only when every item passes; '
            'otherwise partial/blocked. A valid negative verdict ends this audit and returns the '
            'precise gaps to the author; you are not asked to turn an unmet item into met. '
            'This bounded audit must end with one complete, schema-valid Delivery in this same '
            'turn. A reading plan, stage summary, or phase report is control narration, never a '
            'substitute for the final Delivery. If an artifact or upstream evidence cannot be '
            'read or checked, still record every coverage row as unmet/unresolved and submit that '
            'negative verdict instead of stopping without output. '
            'User authorization and simulation still bind.\n')


def retry_feedback(store, work):
    previous = previous_delivery_for_rework(store, work)
    if not previous:
        return ''
    rework_summary = previous_rework_summary(previous)
    rework_archive = _rework_archive_if_available(store, work)
    if rework_archive is None and isinstance(rework_summary['reason'], dict):
        rework_summary['reason'] = {**rework_summary['reason'],
                                   'full_reason_archive': 'not_available_for_this_role'}
    # Do not follow parent_delivery: a challenger may retry its own failed contract without
    # seeing the discoverer's conclusion. Its own missing prerequisites must survive the retry.
    feedback = {'work_order_id': work.work_order_id, 'current_attempt': work.attempts,
                'previous_delivery_id': previous['delivery_id'],
                'previous_session_id': previous['session_id'],
                'previous_attempt': previous.get('attempt', 0),
                'disposition': previous['disposition'], 'host_reason': rework_summary['reason'],
                'previous_goal_coverage': rework_summary['goal_coverage'],
                'previous_goal_coverage_projection': rework_summary['goal_coverage_projection'],
                'previous_open_items': rework_summary['open_items'],
                'previous_open_items_projection': rework_summary['open_items_projection'],
                'artifacts_projection': rework_summary['artifacts_projection'],
                'gate_checks': rework_summary['checks'],
                'gate_check_summary': rework_summary['check_summary'],
                'previous_artifacts': _bounded_previous_artifacts(previous_attempt_artifacts(store, work)),
                'rework_archive': rework_archive,
                'rework_input_policy': ('This is a bounded projection of the rejected predecessor. '
                    'The complete reason, gate checks, goal coverage and artifacts are archived in '
                    'context/rework/previous_delivery.json; read them selectively by stable IDs when '
                    'needed. This summary is not evidence that a rejected claim is true. '
                    'Repair the named defects without silently changing other conclusions.'
                    if rework_archive is not None else
                    'This is a bounded projection of the rejected predecessor. The complete '
                    'predecessor remains in immutable host records, but no context archive is '
                    'exposed for this role. This summary is not evidence that a rejected '
                    'claim is true. Repair the named defects without silently changing other '
                    'conclusions.'),
                'artifact_reference_policy': 'Previous collected artifact IDs are read-only history, '
                    'not staging IDs for artifact_refs. In this new research attempt submit your files '
                    'with plumb_artifact_submit and use only its current logical-delivery artifact_ref. '
                    'A bounded protocol correction instead retains its original staged inventory.',
                'exit_review_feedback': _exit_review_feedback(store, work)}
    feedback = _condense_rework_feedback_if_over_budget(feedback)
    return RETRY_HEADER + json.dumps(feedback, ensure_ascii=False)


def _rework_archive_if_available(store, work):
    from plumb.kernel.session_context import shares_history
    from plumb.kernel.wait_classification import classification_dispatch_allowed
    if not shares_history(work, store) or classification_dispatch_allowed(store, work):
        return None
    return {
        'summary_path': 'context/rework/summary.json',
        'previous_delivery_path': 'context/rework/previous_delivery.json',
        'gate_checks_path': 'context/rework/gate_checks.json',
        'artifacts_path': 'context/rework/artifacts.json'}


def _bounded_previous_artifacts(artifacts):
    rows = artifacts or []
    if len(rows) <= MAX_PREVIOUS_ARTIFACTS:
        return rows
    return rows[:MAX_PREVIOUS_ARTIFACTS] + [{
        'projection_only': True,
        'omitted_artifact_count': len(rows) - MAX_PREVIOUS_ARTIFACTS,
        'archive_path': 'context/rework/previous_delivery.json'}]


def _condense_rework_feedback_if_over_budget(feedback):
    if _rework_payload_chars(feedback) <= MAX_REWORK_PROMPT_CHARS:
        return feedback
    # A hard boundary protects app-server turn input. The full predecessor remains immutable in
    # the archive, while this notification retains concise IDs, counts and stable read pointers.
    coverage_projection = dict(feedback['previous_goal_coverage_projection'])
    coverage_projection.update({'included_count': 0,
                                 'omitted_row_count': coverage_projection['all_row_count']})
    open_projection = dict(feedback['previous_open_items_projection'])
    open_projection.update({'included_count': 0,
                            'omitted_item_count': open_projection['all_item_count']})
    check_summary = dict(feedback['gate_check_summary'])
    check_summary.update({'included_check_count': 0,
                          'omitted_check_count': check_summary['all_check_count'],
                          'prompt_compaction': True})
    condensed = {**feedback,
                 'previous_goal_coverage': [],
                 'previous_goal_coverage_projection': coverage_projection,
                 'previous_open_items': [],
                 'previous_open_items_projection': open_projection,
                 'gate_checks': [],
                 'gate_check_summary': check_summary,
                 'previous_artifacts': [{
                     'projection_only': True,
                     'all_artifact_count': feedback['artifacts_projection']['all_artifact_count'],
                     'included_artifact_count': 0,
                     'omitted_artifact_count':
                         feedback['artifacts_projection']['all_artifact_count']}]}
    if _rework_payload_chars(condensed) <= MAX_REWORK_PROMPT_CHARS:
        return condensed
    return _minimal_rework_feedback(feedback)


def _minimal_rework_feedback(feedback):
    """Final bounded projection used only when the normal projection still exceeds the budget."""
    coverage_projection = feedback['previous_goal_coverage_projection']
    open_projection = feedback['previous_open_items_projection']
    check_summary = feedback['gate_check_summary']
    artifacts_projection = feedback['artifacts_projection']
    return {
        'work_order_id': _bounded_identity(feedback['work_order_id']),
        'current_attempt': feedback['current_attempt'],
        'previous_delivery_id': _bounded_identity(feedback['previous_delivery_id']),
        'previous_session_id': _bounded_identity(feedback['previous_session_id']),
        'previous_attempt': feedback['previous_attempt'],
        'disposition': _bounded_identity(feedback['disposition']),
        'host_reason': _minimal_rework_reason(feedback['host_reason']),
        'previous_goal_coverage': [],
        'previous_goal_coverage_projection': {
            'all_row_count': coverage_projection['all_row_count'], 'included_count': 0,
            'omitted_row_count': coverage_projection['all_row_count'],
            'archive_policy': 'Read exact rows selectively from the rework archive.'},
        'previous_open_items': [],
        'previous_open_items_projection': {
            'all_item_count': open_projection['all_item_count'], 'included_count': 0,
            'omitted_item_count': open_projection['all_item_count']},
        'artifacts_projection': {
            'all_artifact_count': artifacts_projection['all_artifact_count'],
            'included_count': 0,
            'omitted_artifact_count': artifacts_projection['all_artifact_count']},
        'gate_checks': [],
        'gate_check_summary': {
            'all_check_count': check_summary['all_check_count'],
            'static_check_count': check_summary['static_check_count'],
            'included_check_count': 0, 'omitted_check_count':
                check_summary['all_check_count'], 'prompt_compaction': True},
        'previous_artifacts': [{
            'projection_only': True,
            'all_artifact_count': artifacts_projection['all_artifact_count'],
            'included_artifact_count': 0,
            'omitted_artifact_count': artifacts_projection['all_artifact_count']}],
        'rework_archive': feedback['rework_archive'],
        'rework_input_policy': 'Hard prompt projection: only identity, counts and stable read '
                               'pointers are inlined. Read exact archived records selectively by ID.',
        'artifact_reference_policy': feedback['artifact_reference_policy'],
        'exit_review_feedback': None,
    }


def _minimal_rework_reason(reason):
    """Keep only issue-code counts for the hard-budget fallback."""
    if isinstance(reason, dict):
        counts = reason.get('issue_code_counts') if isinstance(
            reason.get('issue_code_counts'), dict) else {}
        bounded_counts = {}
        for index, (code, count) in enumerate(counts.items()):
            if index >= MAX_COMPACTED_CHECK_GROUPS:
                break
            bounded_counts[_bounded_identity(str(code), 128)] = _bounded_identity(count, 64)
        body = {
            'projection_only': True,
            'issue_code_counts': bounded_counts,
            'full_reason_archive': reason.get('full_reason_archive',
                                              'context/rework/previous_delivery.json'),
        }
        if isinstance(reason.get('unlisted_issue_code_count'), int):
            body['unlisted_issue_code_count'] = reason['unlisted_issue_code_count']
        return body
    return _bounded_identity(reason, 2_048)


def _bounded_identity(value, limit=256):
    if isinstance(value, str):
        return value if len(value) <= limit else value[:limit] + ' [bounded]'
    try:
        encoded = json.dumps(value, ensure_ascii=False)
    except (TypeError, ValueError):
        return f'<unbounded {type(value).__name__}>'
    return value if len(encoded) <= limit else encoded[:limit] + ' [bounded]'


def _rework_payload_chars(feedback):
    return len(RETRY_HEADER + json.dumps(feedback, ensure_ascii=False,
                                         allow_nan=False))


def _exit_review_feedback(store, work):
    from plumb.kernel.store import list_task_events

    settled_events = list_task_events(store, work.task_id, kinds=('expert_exit_review_settled',))
    rows = [row for row in settled_events
            if row.get('kind') == 'expert_exit_review_settled'
            and row['work_order_id'] == work.work_order_id]
    if not rows:
        return None
    event = rows[-1]
    encoded = json.dumps(event, ensure_ascii=False)
    if len(encoded) <= MAX_EXIT_REVIEW_CHARS:
        return event
    return {'projection_only': True, 'original_event_chars': len(encoded),
            'excerpt': encoded[:MAX_EXIT_REVIEW_CHARS],
            'archive_path': 'context/task-state.json'}

def _gate_check_summary(checks):
    static = [row for row in checks if row.get('gate_id') == 'static-audit']
    return {'all_check_count': len(checks), 'static_check_count': len(static),
            'prompt_compaction': False,
            'storage_policy': 'The complete check list is included here and retained in the immutable delivery record.'}


def _coverage(output):
    if not isinstance(output, dict) or not isinstance(output.get('goal_coverage'), list):
        return []
    fields = ('criterion_id', 'verdict', 'evidence_ref', 'reason')
    return [{key: row[key] for key in fields if key in row}
            for row in output['goal_coverage'] if isinstance(row, dict)]


def _open_items(output):
    return output.get('open_items', []) if isinstance(output, dict) else []
