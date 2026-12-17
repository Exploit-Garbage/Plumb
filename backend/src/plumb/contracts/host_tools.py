"""Host capabilities are a separate task grant, never inferred from model text."""

import json
from plumb.contracts.environment import environment_instructions
from plumb.contracts.environment_tools import LAB_RUN_CLEANUP_PATHS_PROPERTY, environment_specs
from plumb.contracts.prerequisite import prerequisite_specs
from plumb.contracts.deployment_policy import lead_managed
from plumb.contracts.lab_processing import input_schema

COLLECTION = 'task_capabilities'

# Node capability describes what the transport can do, not which objects this task may inspect.
SSH_SCOPE_INSTRUCTIONS = (
    'TaskPack.authorization.scope remains the authority for every remote action, including '
    'inspect/read/material/run/verify. A dedicated node, allow_setup, read/research labels, '
    'default paths and available tools do not authorize additional targets or mutations. '
    'For a named target, address that exact instance and select only the necessary authorized '
    'fields before collecting output. Do not enumerate all host processes, sockets, containers '
    'or networks to locate an already named target; node-wide inventory requires scope coverage. '
    'For metadata checks, do not dump the full Config, Env, Cmd or Entrypoint and then filter it. '
    'Read only the required non-secret fields; credentials and secret values must not enter '
    'model input, command arguments or reports. Read-only access is not automatically in scope '
    'or free of secret exposure. Before accessing a related service, establish its dependency '
    'from minimum non-secret evidence on the authorized target and cite that receipt. A shared '
    'host, network or similar name is not dependency evidence. A proven dependency does not '
    'extend authorization: the related service and action must also be covered by the task scope. '
    'If authority or dependency evidence is missing, continue independent authorized work and '
    'report the affected item as partial/blocked with the missing evidence or permission. '
    'Do not broaden access to resolve uncertainty.'
)

SSH_RESEARCH_INSTRUCTIONS = (
    'Plumb, Lead, expert sessions, model calls and evidence storage stay on the local host. '
    'Use the provided SSH tools throughout remote research. The ECS contains the target product '
    'and research tools; never install or launch Plumb, Codex, an agent service or a worker there. '
    'Locate the supplied material and inspect the existing environment first. If packages or '
    'extracted files already exist in the remote product directory, use them in place: no local '
    'copy or upload is needed. Use plumb_lab_run with cwd set to that remote directory. '
    'Reuse running products when appropriate. Prepare missing dependencies or deploy the target '
    'only when observations require it and task scope permits it; plumb_lab_prepare is not a mandatory first step. '
    'Delegate preparation to predeploy_planner/deployment_engineer/env_doctor when needed. '
    'Never assume firmware is a native Linux installer.'
)


def grant_for(store, task_id):
    row = store._repo.load(COLLECTION, task_id)
    return row[0] if row else None


def allowed_operations(store, task_id):
    return ('read', 'research')


def capability_brief(store, task_id):
    from plumb.contracts.prerequisite import preparation_tool_availability

    grant = grant_for(store, task_id)
    if not grant:
        return ()
    projected_grant = dict(grant)
    prep_availability = preparation_tool_availability(grant.get('configured_preparation_tools'))
    if 'configured_preparation_tools' in grant or grant.get('node'):
        projected_grant['preparation_tool_availability'] = prep_availability
    unavailable_prep = sorted(
        action for action, info in prep_availability.items()
        if info.get('status') != 'available'
    )
    prep_notice = (
        (
            'Controller preparation_tools notice: fixed host actions '
            f'{unavailable_prep} are currently unavailable in local controller plumb.json '
            '(blocker_scope=controller_config, repairable_by_expert=false, optional_for_degraded_progress=true). '
            'This does NOT indicate a remote lab failure or prevent non-decompiler / fallback / '
            'EXTRACTED_TREE degraded research. Do NOT dispatch env_doctor to install local controller '
            'preparation_tools, and do NOT treat optional controller_config absence as a task-halting '
            'remote failure.'
        ),
    ) if (grant.get('node') and unavailable_prep) else ()
    return (
        'host_capabilities: ' + json.dumps(projected_grant, ensure_ascii=False),
        'Research tools are host-executed under this task grant. The read/research method label '
        'does not reduce these capabilities; local targets must belong to authorized_read_roots. Remote paths '
        'belong in the work goal, never in local targets. Lead has no tools.',
        *prep_notice,
        *((ssh_instructions(grant),) if grant.get('node') else ()),
        *((environment_instructions(grant),) if grant.get('environment_workflow') else ()),
        *((remote_target_instructions(grant),) if grant.get('remote_target') else ()),
        'Give the user concise public progress: what is known, who is doing what, the observed '
        'result, remaining gaps, and next step. A proposed deployment is not a ready service. '
        'Use actual host evidence IDs. Preserve independent review and the original goal.',
    )


def ssh_instructions(grant):
    if grant.get('lab_observation'):
        from plumb.contracts.observation_tools import INSTRUCTIONS

        return INSTRUCTIONS
    if not lead_managed(grant):
        return SSH_SCOPE_INSTRUCTIONS + '\n' + SSH_RESEARCH_INSTRUCTIONS
    return (SSH_SCOPE_INSTRUCTIONS + '\n'
            'Plumb, Lead, expert sessions, model calls and evidence storage stay on the local host. '
            'Host SSH tools operate only on this task-authorized laboratory node. The remote node '
            'contains target products and tools, never another Plumb/Codex worker. Existing remote '
            'files can be used in place with an explicit cwd; upload and prepare are optional. '
            'Choose necessary observations, preparation, execution and cleanup within task scope '
            'from the user goal and current facts; no mandatory first tool or expert sequence is imposed.')


def remote_target_instructions(grant):
    if lead_managed(grant):
        return ('The remote_target remains the task target. SSH and other host tools follow the '
                'task grant, independently of read/research labels. Local read roots do not replace the remote '
                'target. Record actual access failures and let the Lead decide the affected work.')
    return ('The remote_target is fixed for this task. First inspect it using plumb_lab_inspect. '
            'All proposed work orders must use operation="research". Local read roots are permission '
            'only: never replace the remote product with a search for local copies. '
            'If SSH access fails, report the actual missing prerequisite and stop that branch.')


def tool_specs(grant):
    specs = [session_read_spec(), *_environment_tools(grant)]
    if grant.get('node'):
        specs.append(_tool('plumb_observations', 'Search this task\'s stored host observations, including '
                           'receipts produced by other active sessions; this performs no SSH operation. '
                           'query matches paths, archive members and discovered directory entries. '
                           'Call plumb_observations(evidence_id=the_returned_ID), or use its read_action, '
                           'to obtain the original. A live ID need not exist in the local Session snapshot. '
                           'For your own successful preparation request, result_reads also provides exact '
                           'actions to read its fixed-result receipt and derived supplements; these do not '
                           'become assigned original research inputs. '
                           'Use exact discovered paths/members instead of guessing names or versions. '
                           'Failed and stale receipts remain labeled; none establishes live readiness.',
                           {'query': {'type': 'string'}, 'evidence_id': {'type': 'string'},
                            'offset': {'type': 'integer'}, 'limit': {'type': 'integer'}}, ()))
        specs.append(_tool('plumb_lab_inspect', 'Inspect existing files over SSH without deployment. '
                           'Select an exact path within TaskPack.authorization.scope. Defaults to the task '
                           'remote target, then the configured product directory or /; a default is not '
                           'permission to inspect it. Supply an authorized path when the default is too broad.',
                           {'path': {'type': 'string'}}, ()))
    if (grant.get('node') or {}).get('allow_setup'):
        specs.extend([
            _tool('plumb_lab_upload', 'Upload material only when it is local. Existing remote packages '
                  'are used in place and do not need this tool.',
                  {'local_path': {'type': 'string'}}, ('local_path',)),
            _capability_stage_spec(),
            _tool('plumb_lab_prepare', 'Prepare missing Python and scratch space only when needed; '
                  'this does not install Plumb or deploy the target product.', {}, ()),
            _process_spec(),
            _lab_run_spec(grant),
        ])
    providers = [name for name in grant['services'] if name in ('fofa', 'shodan')]
    if providers:
        specs.append(_tool('plumb_exposure_count', 'Count public index matches; not verified vulnerabilities.',
                           {'provider': {'type': 'string', 'enum': providers},
                            'query': {'type': 'string'}}, ('provider', 'query')))
    if 'yescaptcha' in grant['services']:
        specs.extend([
            _tool('plumb_captcha_create', 'Submit a captcha task for an authorized access flow.',
                  {'task': _captcha_task_schema()}, ('task',)),
            _tool('plumb_captcha_result', 'Get the result of a captcha task created by this Plumb task.',
                  {'task_id': {'type': 'string'}}, ('task_id',)),
        ])
    if grant.get('lab_observation'):
        from plumb.contracts.observation_tools import observation_specs

        return observation_specs(specs)
    return tuple(specs)


def _capability_stage_spec():
    return _tool('plumb_lab_stage_capability', 'Copy one host-authorized capability file from '
        'this Session\'s docs/scripts/ or common/scripts/ knowledge into this '
        'Session\'s private remote work directory. Supply only a relative logical '
        'knowledge path; the host derives the remote destination and returns '
        'remote_path. This bridge is only for expert-authored knowledge scripts. '
        'Target product files and configuration must still be discovered and read on '
        'the remote node with plumb_lab_inspect/read/material/run; do not broaden it '
        'into a search for expert knowledge. Never search the remote target for a KB '
        'script or upload a local absolute knowledge-mount path.',
        {'path': {'type': 'string'}}, ('path',))


def _process_spec():
    return _tool('plumb_lab_process', 'Run one fixed text-search or file-inventory action on an '
        'authorized source path. The source_path must belong to a direct material requirement '
        'declared for this work order or an exactly mounted typed input. The host supplies the JSONL output_name '
        'and the private current-Session output directory; it never runs a shell, executes target '
        'code, or exposes another Session. Use the returned output_path with plumb_lab_read to '
        'consume bounded results. This action is safe to run beside other read-side static work.',
        input_schema()['properties'], ('action', 'source_path'))


def _lab_run_spec(grant):
    description = ('Run a command on this task\'s dedicated laboratory host within '
        'TaskPack.authorization.scope. Use SSH for authorized target deployment, inspection, research '
        'and cleanup; node capability does not authorize every object or action on that node. '
        'cwd can be an existing remote product directory; upload/prepare are not required. '
        'Without cwd, use this attempt\'s private remote work directory. Read existing product '
        'material by absolute path or set cwd explicitly. Source/configuration text-search, '
        'file counts, inventories, route tokens and other bulk private intermediates must use '
        'plumb_lab_process; do not use arbitrary shell/Python here for a private index or report '
        'material. If custom generated files are unavoidable for a narrow specialized action, keep '
        'them in PLUMB_SESSION_WORK/PLUMB_SESSION_OUT and state exactly why plumb_lab_process or a '
        'fixed capability runner cannot express that action. '
        'Select exact authorized objects and minimum non-secret fields before reading output; '
        'do not dump full configuration or inventory and then filter. Dependency evidence does '
        'not grant access to another service. cwd is not an authorization boundary.')
    if lead_managed(grant):
        description += (' Confirm exact paths and the actual shell/CLI syntax before executing. '
            'Exit 0 describes command completion, not inner installer success or product readiness. '
            'Use plumb_lab_verify and its optional wait for supported runtime checks; stop shell '
            'polling on terminal service state or explicit initialization failure.')
    return _tool('plumb_lab_run', description,
                 {'command': {'type': 'string'}, 'cwd': {'type': 'string'},
                  'cleanup_paths': {**LAB_RUN_CLEANUP_PATHS_PROPERTY,
                                    'items': dict(LAB_RUN_CLEANUP_PATHS_PROPERTY['items'])}},
                 ('command',))


def _environment_tools(grant):
    if not grant.get('environment_workflow'):
        return (environment_specs(_tool)[2],) if grant.get('documentation_search') else ()
    version = (grant.get('deployment_policy') or {}).get('version', 1)
    specs = environment_specs(_tool, version=version)
    if grant.get('node'):
        from plumb.contracts.prerequisite import preparation_tool_availability

        prereq = list(prerequisite_specs(_tool, version=version))
        prep_availability = preparation_tool_availability(grant.get('configured_preparation_tools'))
        unavailable_prep = sorted(
            action for action, info in prep_availability.items()
            if info.get('status') != 'available'
        )
        suffix = (
            ' archive_extract enforces a strict 1 MiB per-file limit; use archive_extract_disk '
            '(up to 64 MiB) or read-only inspection under $PLUMB_SESSION_WORK via plumb_lab_run for larger members.'
        )
        if unavailable_prep:
            suffix += (
                f' Fixed controller preparation tools currently unavailable for this task '
                f'(do NOT request; use RestoredSourceTree or plumb_lab_run fallback): {unavailable_prep}.'
            )
        if prereq and prereq[0].get('name') == 'plumb_prerequisite_request':
            prereq[0] = {**prereq[0], 'description': prereq[0]['description'] + suffix}
        specs += tuple(prereq)
    return specs


def _captcha_task_schema():
    return {'type': 'object', 'required': ['type'], 'additionalProperties': True,
            'properties': {'type': {'type': 'string', 'description': 'Documented provider task type.'},
                           'websiteURL': {'type': 'string', 'description':
                                          'URL within this task authorized origins.'}},
            'description': 'Provider-specific fields must follow the selected task type documentation.'}


def session_read_spec():
    return _tool('plumb_session_read', 'Read or discover supplied Session files and the current expert\'s '
                 'authorized docs/common knowledge without shell commands. path="." lists available entries; '
                 'a directory plus query searches file names recursively. A file plus query finds text with '
                 'line numbers. offset/limit page results, using next_offset until complete. '
                 'path also accepts a capability.must_read doc_id exactly, optionally prefixed by capability:. '
                 'capability.documents and session_resources provide exact read_action objects. '
                 'TaskPack fields are JSON pointers: read path="taskpack.json", pointer="/capability/must_read"; '
                 'capability.must_read itself is not a path. No extension or parent path guessing. '
                 'session_resources.input_index points to inputs/_index.json: the single frozen '
                 'index of assigned IDs, paths, types, roles and provenance. '
                 'JSON replies return value; pointer selects a field (/status) or array entry (/0). '
                 'Repeated reads of the same unchanged assigned snapshot may return an earlier-read '
                 'receipt with content_omitted=true; reread=true always returns its full selected content. '
                 'Other text returns text. Arbitrary external links, other experts\' private files, '
                 'secrets and remote files remain inaccessible. Live evidence IDs returned by '
                 'plumb_observations must use that tool\'s read_action, not a guessed snapshot path.',
                 {'path': {'type': 'string'}, 'pointer': {'type': 'string'}, 'query': {'type': 'string'},
                  'offset': {'type': 'integer'}, 'limit': {'type': 'integer'},
                  'reread': {'type': 'boolean'}}, ('path',))


def _tool(name, description, properties, required):
    return {'type': 'function', 'name': name, 'description': description, 'inputSchema': {
        'type': 'object', 'properties': properties, 'required': list(required),
        'additionalProperties': False}}
