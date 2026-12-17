"""Cross-provider strict wire output-schema projection and prompt_only regression suite.

Verifies OpenAI, Gemini, Claude, GLM, and DeepSeek compatibility across every emitted
Plumb output_schema without mutating or weakening canonical host-side L0 validation.
"""

from __future__ import annotations

from copy import deepcopy
import json
import os
from pathlib import Path
import tempfile
import unittest
from unittest import mock

from plumb.contracts import SessionRequest
from plumb.contracts.delivery import DELIVERY_OUTPUT_SCHEMA
from plumb.contracts.dialogue import dialogue_schema, validate_dialogue_output
from plumb.contracts.executor import CapabilityRequest, FeatureSet
from plumb.contracts.material_requirement import material_requirements
from plumb.contracts.plan import PLAN_OUTPUT_SCHEMA
from plumb.contracts.research import RESEARCH_OUTPUT_SCHEMA
from plumb.contracts.schema_validation import schema_problems
from plumb.executor.app_server import AppServerExecutor, _Runtime
from plumb.executor.base import ExecutorError
from plumb.executor.capability_receipts import save_receipt
from plumb.executor.codex import CodexError, CodexExecutor, _prepare_prompt
from plumb.executor.native_goal_capability import receipt_problem, runtime_identity
from plumb.executor.native_goal_check_evidence import collect_checks
from plumb.executor.native_goal_probe_runtime import PROBE_SCHEMA, ProbeRuntime
from plumb.executor.native_goal_runtime import NativeGoalRuntime
from plumb.executor.output_schema import (
    OUTPUT_SCHEMA_MODE_ENV,
    project_strict_output_schema,
    provider_output_schema_mode,
    resolve_wire_output_schema,
    strict_output_schema_problems,
)
from plumb.executor.provider import CodexProvider
from plumb.executor.tool_contracts import schema_shape
from plumb.executor.tool_profiles import capability_identity, require_capability, require_ordinary_receipt
from plumb.kernel.author_patch import patch_schema
from plumb.kernel.delivery_identity import schema_for_session
from plumb.kernel.format_recovery import _allow_empty_contract_defaults
from plumb.kernel.goal_review import is_goal_review
from plumb.kernel.records import Session, WorkOrder
from plumb.kernel.wait_classification_patch import classification_schema
from plumb.provider_config import ProviderConfigError, resolve_env_updates
from plumb.runtime_config import RuntimeConfigError, apply_model_config, load_runtime_config
from plumb.workflow.conductor.lead_format import lead_schema
from plumb.workflow.conductor.lead_preservation import _same_with_empty_fields


def _work(expert_id='vuln_code_exec', *, exit_gate=None, exit_review_for='',
          work_order_id='wo-1', research_stage='', acceptance=('Verify target behavior',),
          acceptance_scope='research', artifact_contract=None):
    return WorkOrder(
        work_order_id, 'task-1', 'Test goal', acceptance, expert_id,
        expert_exit_gate=exit_gate, exit_review_for=exit_review_for,
        research_stage=research_stage, acceptance_scope=acceptance_scope,
        artifact_contract=artifact_contract or {},
    )


def _session(version=3, *, role='expert', work_order_id='wo-1',
             acceptance_items=({'id': 'c1', 'text': 'Verify target behavior'},)):
    return Session(
        'sess-1', work_order_id, 'task-1', role,
        delivery_contract_version=version,
        acceptance_items=acceptance_items,
    )


def _all_real_emitted_schemas():
    """Construct every real emitted Plumb output_schema variant."""
    exit_gate = {'id': 'eg-1', 'items': [{'id': 'i1', 'text': 'Item 1'}, {'id': 'i2', 'text': 'Item 2'}]}
    ordinary_v3 = schema_for_session(_work(), _session(3))
    ordinary_v3_with_gate = schema_for_session(_work(exit_gate=exit_gate), _session(3))
    deployment_v3 = schema_for_session(_work('deployment_engineer'), _session(3))
    exit_review_v3 = schema_for_session(
        _work('review_reanalyst', exit_gate=exit_gate, exit_review_for='wo-0'),
        _session(3),
    )
    goal_review_work = _work(
        'conductor',
        work_order_id='wo-gv',
        research_stage='host:goal_verification',
        acceptance_scope='goal_verification',
        artifact_contract={'goal_verification': 'plumb.goal-verification/v2'},
    )
    assert is_goal_review(goal_review_work)
    goal_review_v3 = schema_for_session(
        goal_review_work,
        _session(3, work_order_id='wo-gv'),
    )
    static_product_v3 = schema_for_session(
        _work('vuln_code_exec', research_stage='product:static_analysis'),
        _session(3),
    )
    ordinary_v2 = schema_for_session(_work(), _session(2))
    ordinary_v1 = schema_for_session(_work(), _session(1))
    empty_criteria_v3 = schema_for_session(_work(acceptance=()), _session(3, acceptance_items=()))

    patch_v1 = patch_schema(
        {
            'correction_fields': [
                '$.artifacts',
                '$.artifact_refs',
                '$.external_input_requests[0].criterion_ids',
                '$.goal_coverage[0].evidence_ref[0]',
            ],
            'artifact_placeholder_removals': {'$.artifacts': []},
            'artifact_reference_choices': {'$.artifact_refs': ['art-1', 'art-2']},
            'request_choices': {'$.external_input_requests[0].criterion_ids': ['c1']},
            'citation_choices': {'$.goal_coverage[0].evidence_ref[0]': ['ev-1', 'ev-2']},
            'artifact_choices': [{'artifact_refs': ['art-1', 'art-2'], 'select_count': 1}],
        },
        ordinary_v3,
    )
    patch_v1_empty_artifact_choices = patch_schema(
        {
            'correction_fields': ['$.artifact_refs'],
            'artifact_choices': [{'artifact_refs': [], 'select_count': 0}],
        },
        ordinary_v3,
    )
    patch_v2_selection = patch_schema(
        {
            'correction_fields': ['$.artifact_refs', '$.exit_gate_coverage[0].artifact_paths'],
            'artifact_selection': {
                'choices': {
                    'path:report.md': ['art-1', 'art-2'],
                    'path:inline.txt': [None],
                    'unknown:bad-ref': [],
                },
                'path_choices': {
                    '$.exit_gate_coverage[0].artifact_paths': {'available': ['report.md']},
                },
            },
        },
        ordinary_v3_with_gate,
    )
    wait_patch = classification_schema({
        'source_delivery_id': 'del-1',
        'choices': [
            {'item_index': 0, 'host_wait': {'refusal_id': 'ref-1'}},
            {'item_index': 1, 'host_wait': {'refusal_id': 'ref-1'}},
        ],
    })

    lead_choices_v5 = {
        'version': 5,
        'gaps': {'gap-1': {'consumer_work_order_id': 'wo-1', 'gap_id': 'g1'}},
        'instances': {'inst-1': {}},
        'replacements': ['wo-1'],
        'repair_candidates': [{
            'work_order_id': 'wo-1',
            'accepted_candidates': [{'repair_work_order_id': 'wo-2', 'repair_delivery_id': 'del-2'}],
        }],
    }
    lead_choices_v6 = {
        'version': 6,
        'material_mode': 'portbus',
        'gaps': {},
        'instances': {},
        'replacements': [],
        'repair_candidates': [],
    }

    return {
        'DELIVERY_OUTPUT_SCHEMA': DELIVERY_OUTPUT_SCHEMA,
        'RESEARCH_OUTPUT_SCHEMA': RESEARCH_OUTPUT_SCHEMA,
        'delivery_v1': ordinary_v1,
        'delivery_v2': ordinary_v2,
        'delivery_v3': ordinary_v3,
        'delivery_v3_exit_gate': ordinary_v3_with_gate,
        'delivery_v3_empty_criteria': empty_criteria_v3,
        'deployment_v3': deployment_v3,
        'exit_review_v3': exit_review_v3,
        'goal_review_v3': goal_review_v3,
        'static_product_v3': static_product_v3,
        'patch_v1': patch_v1,
        'patch_v1_empty_artifact_choices': patch_v1_empty_artifact_choices,
        'patch_v2_selection': patch_v2_selection,
        'wait_classification_patch': wait_patch,
        'PLAN_OUTPUT_SCHEMA': PLAN_OUTPUT_SCHEMA,
        'lead_v1': lead_schema(_session(1, role='lead', work_order_id=''), roster=['vuln_code_exec']),
        'lead_v2': lead_schema(_session(2, role='lead', work_order_id=''), roster=['vuln_code_exec']),
        'lead_v3': lead_schema(_session(3, role='lead', work_order_id=''), roster=['vuln_code_exec']),
        'lead_v4': lead_schema(
            _session(4, role='lead', work_order_id=''),
            roster=['vuln_code_exec'],
            input_ids=('in-1',),
            review_only=True,
        ),
        'lead_v5': lead_schema(
            _session(5, role='lead', work_order_id=''),
            roster=['vuln_code_exec'],
            planning_choices=lead_choices_v5,
            input_resolutions_allowed=True,
            repair_resolutions_allowed=True,
        ),
        'lead_v6_portbus': lead_schema(
            _session(6, role='lead', work_order_id=''),
            roster=['vuln_code_exec'],
            planning_choices=lead_choices_v6,
        ),
        'dialogue_schema': dialogue_schema(('msg-1', 'msg-2')),
        'PROBE_SCHEMA': PROBE_SCHEMA,
    }


class WireOutputSchemaStrictProjectionTest(unittest.TestCase):
    def test_every_emitted_plumb_schema_projects_to_zero_strict_violations_without_mutating_canonical(self):
        schemas = _all_real_emitted_schemas()
        self.assertGreaterEqual(len(schemas), 24)
        for name, canonical in schemas.items():
            with self.subTest(schema=name):
                snapshot = deepcopy(canonical)
                projected = project_strict_output_schema(canonical)
                self.assertEqual(canonical, snapshot, f'{name}: canonical schema was mutated')
                problems = strict_output_schema_problems(projected)
                self.assertEqual(problems, [], f'{name}: strict wire schema problems: {problems}')

    def test_openai_gemini_claude_specific_projection_rules(self):
        # 1. OpenAI: uniqueItems stripped on external_input_requests[].criterion_ids, hint preserved
        delivery = schema_for_session(_work(), _session(3))
        wire_delivery = project_strict_output_schema(delivery)
        crit = wire_delivery['properties']['external_input_requests']['items']['properties']['criterion_ids']
        self.assertNotIn('uniqueItems', crit)
        self.assertIn('Unique', crit['description'])
        # Canonical still retains uniqueItems and maxItems for host L0 validation
        self.assertTrue(
            delivery['properties']['external_input_requests']['items']['properties']['criterion_ids']['uniqueItems']
        )
        self.assertEqual(delivery['properties']['artifacts']['maxItems'], 0)

        # 2. OpenAI/Claude: deployment_engineer compact 4-of-13 required expands to 13-of-13 WITHOUT null widening
        deploy = schema_for_session(_work('deployment_engineer'), _session(3))
        self.assertEqual(deploy['required'], ['work_order_id', 'status', 'goal_coverage', 'artifact_refs'])
        wire_deploy = project_strict_output_schema(deploy)
        self.assertEqual(set(wire_deploy['required']), set(wire_deploy['properties']))
        self.assertEqual(wire_deploy['properties']['findings']['type'], 'array')
        self.assertNotIn('anyOf', wire_deploy['properties']['findings'])

        # 3. Gemini: non-string enums (integer/boolean/null) stripped and recorded in description
        lead_review = lead_schema(_session(4, role='lead', work_order_id=''), review_only=True)
        wire_lead = project_strict_output_schema(lead_review)
        stop_prop = wire_lead['properties']['stop_recommendation']
        self.assertEqual(stop_prop['type'], 'boolean')
        self.assertNotIn('enum', stop_prop)
        self.assertIn('Must be false.', stop_prop['description'])

        mat_index = wire_lead['properties']['materials_index']['anyOf'][1]
        version_prop = mat_index['properties']['version']
        self.assertEqual(version_prop['type'], 'integer')
        self.assertNotIn('enum', version_prop)
        self.assertIn('Must be 1.', version_prop['description'])

        wait_wire = project_strict_output_schema(classification_schema({
            'source_delivery_id': 'del-1',
            'choices': [
                {'item_index': 0, 'host_wait': {'refusal_id': 'ref-1'}},
                {'item_index': 1, 'host_wait': {'refusal_id': 'ref-1'}},
            ],
        }))
        item_props = wait_wire['properties']['classifications']['items']['properties']
        self.assertNotIn('enum', item_props['item_index'])
        self.assertIn('[0, 1]', item_props['item_index']['description'])
        self.assertEqual(item_props['host_wait_refusal_id']['enum'], ['ref-1'])  # deduplicated string enum kept

        # 4. Gemini/Claude: list-form type + nullable enum, oneOf/nested duplicate anyOf, non-string description
        synthetic = {
            'type': 'object',
            'properties': {
                'nullable_text': {'type': ['string', 'null'], 'minLength': 1, 'description': 'Optional note.'},
                'nullable_enum': {'type': ['string', 'null'], 'enum': ['a', 'b', None]},
                'fixed_tag': {'const': 'v1'},
                'fixed_code': {'const': 200},
                'non_str_desc': {'type': 'string', 'minLength': 1, 'description': 123},
                'nested_union': {
                    'oneOf': [
                        {'type': ['string', 'null']},
                        {'anyOf': [{'type': 'integer', 'minimum': 0}, {'type': 'null'}]},
                    ],
                },
            },
        }
        wire_syn = project_strict_output_schema(synthetic)
        self.assertEqual(strict_output_schema_problems(wire_syn), [])
        self.assertIn('anyOf', wire_syn['properties']['nullable_text'])
        enum_branches = wire_syn['properties']['nullable_enum']['anyOf']
        self.assertEqual(enum_branches[0]['enum'], ['a', 'b'])
        self.assertEqual(enum_branches[1], {'type': 'null'})
        self.assertEqual(wire_syn['properties']['fixed_tag'], {'type': 'string', 'enum': ['v1']})
        self.assertEqual(wire_syn['properties']['fixed_code']['type'], 'integer')
        self.assertIn('Must be 200.', wire_syn['properties']['fixed_code']['description'])
        self.assertEqual(wire_syn['properties']['non_str_desc']['description'], 'Must be a non-empty string.')
        self.assertEqual(len(wire_syn['properties']['nested_union']['anyOf']), 3)

        # 5. Goal review maxItems=0 appends explicit empty-array cue even when default text says "Otherwise []."
        gv_work = _work(
            'conductor', work_order_id='wo-gv', research_stage='host:goal_verification',
            acceptance_scope='goal_verification',
            artifact_contract={'goal_verification': 'plumb.goal-verification/v2'},
        )
        gv_wire = project_strict_output_schema(schema_for_session(gv_work, _session(3, work_order_id='wo-gv')))
        self.assertIn('Must be an empty array [].', gv_wire['properties']['external_input_requests']['description'])
        self.assertIn('Must be an empty array [].', gv_wire['properties']['evidence_produced']['description'])

    def test_validator_catches_gemini_empty_object_and_claude_excessive_anyof(self):
        empty_obj = {'type': 'object', 'additionalProperties': False, 'required': [], 'properties': {}}
        codes = {row['code'] for row in strict_output_schema_problems(empty_obj)}
        self.assertIn('empty_object_properties', codes)

        too_many_branches = {
            'type': 'object',
            'additionalProperties': False,
            'required': ['choice'],
            'properties': {
                'choice': {'anyOf': [{'type': 'string', 'enum': [f'v{i}']} for i in range(17)]},
            },
        }
        codes = {row['code'] for row in strict_output_schema_problems(too_many_branches)}
        self.assertIn('too_many_anyof_branches', codes)

    def test_host_l0_validation_still_rejects_duplicates_and_accepts_wire_valid_defaults(self):
        # Canonical host validation still rejects duplicate criterion_ids and exit_gate_item_ids
        exit_gate = {'id': 'eg-1', 'items': [{'id': 'i1', 'text': 'Item 1'}]}
        delivery_schema = schema_for_session(_work(exit_gate=exit_gate), _session(3))
        bad_delivery = {
            'work_order_id': 'wo-1',
            'status': 'blocked',
            'findings': [],
            'goal_coverage': [{'criterion_id': 'c1', 'verdict': 'unresolved', 'evidence_ref': [], 'reason': 'x'}],
            'open_items': [],
            'evidence_produced': [],
            'material_dependencies': [],
            'exit_gate_coverage': [],
            'artifacts': [],
            'artifact_refs': [],
            'external_input_requests': [{
                'criterion_ids': ['c1', 'c1'],
                'exit_gate_item_ids': ['i1', 'i1'],
                'required_input': 'token',
                'owner': 'user',
                'observed_evidence_refs': [],
                'recheck_condition': 'provide token',
            }],
            'runtime_prerequisite_gaps': [],
            'host_control_waits': [],
        }
        codes = {row['code'] for row in schema_problems(bad_delivery, delivery_schema)}
        self.assertIn('uniqueItems', codes)

        # Wire-valid deployment_engineer reply with empty arrays passes canonical schema_for_session
        deploy_schema = schema_for_session(_work('deployment_engineer'), _session(3))
        wire_valid_deploy = {
            'work_order_id': 'wo-1', 'status': 'complete', 'findings': [],
            'goal_coverage': [{'criterion_id': 'c1', 'verdict': 'met', 'evidence_ref': [], 'reason': 'ok'}],
            'open_items': [], 'evidence_produced': [], 'material_dependencies': [],
            'exit_gate_coverage': [], 'artifacts': [], 'artifact_refs': [],
            'external_input_requests': [], 'runtime_prerequisite_gaps': [], 'host_control_waits': [],
        }
        self.assertEqual(schema_problems(wire_valid_deploy, deploy_schema), [])

        # Wire-valid material_requirement with empty replaces_dependency passes canonical validation
        rows = material_requirements(
            [{
                'request_id': '',
                'source_refs': ['task-target:task-1'],
                'criterion_ids': ['Verify target behavior'],
                'source_scope': ['/app'],
                'representation': 'files',
                'coverage': [],
                'access': 'direct',
                'replaces_dependency': '',
            }],
            ('Verify target behavior',),
        )
        self.assertEqual(rows[0]['replaces_dependency'], '')

        # Wire-valid dialogue reply with explicit goal_mode passes canonical validate_dialogue_output
        dialogue_reply = {
            'reply': 'Understood.',
            'inputs': [{
                'message_id': 'msg-1',
                'intent': 'action_proposal',
                'reason': 'start task',
                'proposal': {
                    'action': 'start',
                    'goal': 'Audit target',
                    'goal_mode': False,
                    'acceptance': ['Check auth'],
                    'reason': 'requested',
                },
            }],
        }
        self.assertEqual(validate_dialogue_output(dialogue_reply, ('msg-1',)), dialogue_reply)


class MultiProviderModeAndExecutorHooksTest(unittest.TestCase):
    def test_provider_and_config_output_schema_mode_for_glm_deepseek_prompt_only(self):
        provider = CodexProvider('deepseek', 'https://api.deepseek.com/v1', 'DEEPSEEK_API_KEY',
                                 output_schema_mode='prompt_only')
        self.assertEqual(provider_output_schema_mode(provider), 'prompt_only')
        self.assertIsNone(resolve_wire_output_schema(DELIVERY_OUTPUT_SCHEMA, provider=provider))

        with self.assertRaisesRegex(ValueError, 'output_schema_mode'):
            CodexProvider('bad', 'https://example.invalid/v1', 'TEST_KEY', output_schema_mode='relaxed')

        env = {
            'PLUMB_CODEX_PROVIDER': 'glm',
            'PLUMB_CODEX_BASE_URL': 'https://open.bigmodel.cn/api/paas/v4',
            'PLUMB_CODEX_API_KEY_ENV': 'GLM_API_KEY',
            OUTPUT_SCHEMA_MODE_ENV: 'prompt_only',
        }
        loaded = CodexProvider.from_env(env)
        self.assertEqual(loaded.output_schema_mode, 'prompt_only')

        # providers.json projection and official clearing
        updates = resolve_env_updates({
            'provider': 'glm',
            'glm': {
                'base_url': 'https://open.bigmodel.cn/api/paas/v4',
                'api_key_env': 'GLM_API_KEY',
                'api_key': 'secret-placeholder',
                'model': 'glm-4.5',
                'output_schema_mode': 'prompt_only',
            },
        })
        self.assertEqual(updates[OUTPUT_SCHEMA_MODE_ENV], 'prompt_only')
        cleared = resolve_env_updates({'provider': 'official'})
        self.assertIn(OUTPUT_SCHEMA_MODE_ENV, cleared)
        self.assertIsNone(cleared[OUTPUT_SCHEMA_MODE_ENV])
        with self.assertRaises(ProviderConfigError):
            resolve_env_updates({
                'provider': 'glm',
                'glm': {
                    'base_url': 'https://open.bigmodel.cn/api/paas/v4',
                    'api_key_env': 'GLM_API_KEY',
                    'model': 'glm-4.5',
                    'output_schema_mode': 'invalid',
                },
            })

        # plumb.json validation & apply_model_config
        with tempfile.TemporaryDirectory() as directory:
            workspace = Path(directory)
            (workspace / 'plumb.json').write_text(json.dumps({
                'models': {
                    'default': 'deepseek',
                    'providers': {
                        'deepseek': {
                            'base_url': 'https://api.deepseek.com/v1',
                            'model': 'deepseek-chat',
                            'api_key_env': 'DEEPSEEK_API_KEY',
                            'api_key': {'env': 'DEEPSEEK_API_KEY'},
                            'output_schema_mode': 'prompt_only',
                        },
                    },
                },
            }), encoding='utf-8')
            target_env = {'DEEPSEEK_API_KEY': 'test-token'}
            config = load_runtime_config(workspace, environ=target_env)
            apply_model_config(config, target_env)
            self.assertEqual(target_env[OUTPUT_SCHEMA_MODE_ENV], 'prompt_only')

            (workspace / 'plumb.json').write_text(json.dumps({
                'models': {
                    'default': 'deepseek',
                    'providers': {
                        'deepseek': {
                            'base_url': 'https://api.deepseek.com/v1',
                            'model': 'deepseek-chat',
                            'output_schema_mode': 'bogus',
                        },
                    },
                },
            }), encoding='utf-8')
            with self.assertRaises(RuntimeConfigError):
                load_runtime_config(workspace, environ={})

    def test_app_server_runtime_projects_strict_schema_and_omits_in_prompt_only_mode(self):
        schema = schema_for_session(_work('deployment_engineer'), _session(3))
        with tempfile.TemporaryDirectory() as directory:
            req = SessionRequest(
                'task-1', directory, '', 'Audit.',
                output_schema=schema,
                scope='Unit test scope',
                allowed_read_roots=(directory,),
            )
            transport = mock.Mock()
            runtime_strict = _Runtime(transport, req, 'gpt-5', output_schema_mode='strict')
            runtime_strict.state.thread_id = 'thr-1'
            calls = []
            runtime_strict._call = lambda method, params: (calls.append((method, params)) or {'turn': {'id': 't-1'}})
            runtime_strict._start_turn('prompt text')
            self.assertEqual(len(calls), 1)
            sent_schema = calls[0][1]['outputSchema']
            self.assertEqual(strict_output_schema_problems(sent_schema), [])
            self.assertEqual(req.output_schema['required'],
                             ['work_order_id', 'status', 'goal_coverage', 'artifact_refs'])

            runtime_prompt_only = _Runtime(transport, req, 'deepseek-chat', output_schema_mode='prompt_only')
            runtime_prompt_only.state.thread_id = 'thr-2'
            calls.clear()
            runtime_prompt_only._call = lambda method, params: (calls.append((method, params)) or {'turn': {'id': 't-2'}})
            runtime_prompt_only._start_turn('prompt text')
            self.assertNotIn('outputSchema', calls[0][1])

    def test_native_goal_runtime_projects_strict_schema_and_omits_in_prompt_only_mode(self):
        schema = schema_for_session(_work(), _session(3))
        with tempfile.TemporaryDirectory() as directory:
            req = SessionRequest(
                'task-1', directory, '', 'Audit.',
                output_schema=schema,
                tool_profile='structured',
                capability_request=CapabilityRequest(
                    features=FeatureSet(
                        required=('native_goal',),
                        parameters=(('native_goal_objective', 'Complete audit.'),),
                    ),
                ),
            )
            transport = mock.Mock()
            rt_strict = NativeGoalRuntime(transport, req, 'gpt-5', output_schema_mode='strict')
            rt_strict.state.thread_id = 'thr-1'
            rt_strict.finalizing = True
            calls = []
            rt_strict._call = lambda method, params: (calls.append((method, params)) or {'turn': {'id': 't-1'}})
            rt_strict._submit_turn('finalize')
            self.assertEqual(strict_output_schema_problems(calls[0][1]['outputSchema']), [])

            rt_prompt_only = NativeGoalRuntime(transport, req, 'glm-4.5', output_schema_mode='prompt_only')
            rt_prompt_only.state.thread_id = 'thr-2'
            rt_prompt_only.finalizing = True
            calls.clear()
            rt_prompt_only._call = lambda method, params: (calls.append((method, params)) or {'turn': {'id': 't-2'}})
            rt_prompt_only._submit_turn('finalize')
            self.assertNotIn('outputSchema', calls[0][1])

    def test_codex_exec_projects_schema_and_keeps_canonical_prompt_directive(self):
        schema = schema_for_session(_work('deployment_engineer'), _session(3))
        with tempfile.TemporaryDirectory() as directory:
            req = SessionRequest(
                'task-1', directory, '', 'Audit.',
                output_schema=schema,
                scope='Unit test scope',
                allowed_read_roots=(directory,),
            )
            prompt = _prepare_prompt(req, wire_schema=project_strict_output_schema(schema))
            # Prompt directive still embeds canonical schema guidance (uniqueItems/maxItems)
            self.assertIn('"uniqueItems": true', prompt)
            self.assertIn('"maxItems": 0', prompt)

            # CodexExecutor in strict mode writes strict schema to .plumb_output_schema.json
            captured_args = []

            def fake_invoke(args, **kwargs):
                captured_args.append(args)
                events = [
                    json.dumps({'type': 'turn.started'}),
                    json.dumps({'type': 'item.completed', 'item': {'type': 'agent_message', 'text': '{"ok":true}'}}),
                    json.dumps({'type': 'turn.completed', 'usage': {'input_tokens': 1, 'cached_input_tokens': 0, 'output_tokens': 1}}),
                ]
                return '\n'.join(events) + '\n', None, {}

            provider_strict = CodexProvider('openai_payg', 'https://api.openai.com/v1', 'TEST_KEY')
            provider_prompt = CodexProvider('deepseek', 'https://api.deepseek.com/v1', 'TEST_KEY',
                                            output_schema_mode='prompt_only')
            with mock.patch.dict(os.environ, {'TEST_KEY': 'val'}), mock.patch(
                'plumb.executor.codex._invoke', side_effect=fake_invoke,
            ):
                CodexExecutor('codex', 'gpt-5', provider=provider_strict, _capability_probe=True).run(req)
                written = json.loads((Path(directory) / '.plumb_output_schema.json').read_text(encoding='utf-8'))
                self.assertEqual(strict_output_schema_problems(written), [])
                self.assertIn('--output-schema', captured_args[-1])

                # Stale .plumb_output_schema.json must be removed automatically when prompt_only runs
                CodexExecutor('codex', 'deepseek-chat', provider=provider_prompt, _capability_probe=True).run(req)
                self.assertFalse((Path(directory) / '.plumb_output_schema.json').exists())
                self.assertNotIn('--output-schema', captured_args[-1])

    def test_format_recovery_and_lead_preservation_accept_strict_wire_empty_defaults_only(self):
        deploy_work = _work('deployment_engineer')
        original = {'work_order_id': 'wo-1', 'status': 'complete', 'goal_coverage': [], 'artifact_refs': []}
        candidate = {
            **original,
            'findings': [], 'open_items': [], 'evidence_produced': [],
            'material_dependencies': [], 'exit_gate_coverage': [], 'artifacts': [],
            'external_input_requests': [], 'runtime_prerequisite_gaps': [], 'host_control_waits': [],
        }
        _allow_empty_contract_defaults(original, candidate, 3, work=deploy_work)
        self.assertEqual(original, candidate)

        # Non-empty fabrication must STILL be rejected
        original_nonempty = {'work_order_id': 'wo-1', 'status': 'complete', 'goal_coverage': [], 'artifact_refs': []}
        candidate_fabricated = {**candidate, 'findings': ['fabricated']}
        _allow_empty_contract_defaults(original_nonempty, candidate_fabricated, 3, work=deploy_work)
        self.assertNotIn('findings', original_nonempty)

        # Lead v5/v6 preservation allows spelling out omitted empty replaces_dependency=""
        orig_plan = {
            'next_work_orders': [{
                'goal': 'Audit', 'profile_id': 'vuln_code_exec', 'priority': 1,
                'acceptance': ['c'], 'targets': [], 'independent_reason': '',
                'depends_on': [], 'production_kind': 'analysis', 'port_bindings': [],
                'material_requirements': [{
                    'request_id': '', 'source_refs': ['task-target:t1'],
                    'criterion_indexes': [0], 'source_scope': ['/app'],
                    'representation': 'files', 'coverage': [], 'access': 'direct',
                }],
            }],
            'stop_recommendation': False,
            'progress_narrative': 'ok',
            'input_resolutions': [], 'repair_resolutions': [], 'gap_assignments': [],
            'environment_responsibilities': [], 'runtime_gap_resolutions': [],
        }
        cand_plan = deepcopy(orig_plan)
        cand_plan['next_work_orders'][0]['material_requirements'][0]['replaces_dependency'] = ''
        self.assertTrue(_same_with_empty_fields(orig_plan, cand_plan, 6))

        cand_plan_edited = deepcopy(orig_plan)
        cand_plan_edited['next_work_orders'][0]['material_requirements'][0]['replaces_dependency'] = 'wo-old'
        self.assertFalse(_same_with_empty_fields(orig_plan, cand_plan_edited, 6))

    def test_native_goal_evidence_and_probe_runtime_support_strict_and_prompt_only(self):
        work = _work()
        session = _session(2)
        canonical = schema_for_session(work, session)
        wire = project_strict_output_schema(canonical)
        events = [
            {'phase': 'native-goal-turn', 'event': 'completed', 'automatic': True,
             'stage': 'research', 'status': 'completed', 'run': 1},
            {'phase': 'native-goal-turn', 'event': 'completed', 'automatic': True,
             'stage': 'research', 'status': 'completed', 'run': 2},
            {'phase': 'native-goal-finalizing', 'reason': 'pause'},
            {'phase': 'native-goal-turn', 'event': 'completed', 'automatic': False,
             'stage': 'delivery', 'status': 'completed', 'run': 2},
            {'phase': 'spawned'},
            {'phase': 'finished', 'cleanup_confirmed': True},
            {'phase': 'native-goal', 'action': 'cleared', 'cleanup_confirmed': True},
        ]

        def run_collect(provider, request_shapes):
            fixture = mock.Mock(
                schema=canonical,
                options={'provider': provider},
                events=events,
                runs=[], tools=(), local_checks=[], evidence=mock.Mock(),
            )
            observer = mock.Mock(
                request_shapes=request_shapes, catalogs=[], errors=[], cleanup_confirmed=True,
            )
            receipt = {'checks': {}}
            with mock.patch('plumb.executor.native_goal_check_evidence._delivery_check'), mock.patch(
                'plumb.executor.native_goal_check_evidence._contexts'
            ), mock.patch('plumb.executor.native_goal_check_evidence._usage_resume'), mock.patch(
                'plumb.executor.native_goal_check_evidence._catalog'
            ):
                collect_checks(fixture, observer, receipt)
            return receipt

        strict_provider = CodexProvider('openai_payg', 'https://api.openai.com/v1', 'TEST_KEY')
        strict_receipt = run_collect(
            strict_provider,
            [{'output_format': {'type': 'json_schema', 'strict': True, 'schema': schema_shape(wire)}}],
        )
        self.assertEqual(strict_receipt['checks']['host_finalization']['status'], 'passed')
        self.assertEqual(strict_receipt['checks']['host_finalization']['output_schema_mode'], 'strict')
        self.assertTrue(strict_receipt['checks']['host_finalization']['delivery_schema_observed'])

        prompt_provider = CodexProvider('deepseek', 'https://api.deepseek.com/v1', 'TEST_KEY',
                                        output_schema_mode='prompt_only')
        prompt_ok = run_collect(prompt_provider, [{'output_format': {}}, {'output_format': {'type': 'text'}}])
        self.assertEqual(prompt_ok['checks']['host_finalization']['status'], 'passed')
        self.assertEqual(prompt_ok['checks']['host_finalization']['output_schema_mode'], 'prompt_only')
        self.assertFalse(prompt_ok['checks']['host_finalization']['delivery_schema_observed'])

        prompt_unexpected = run_collect(
            prompt_provider,
            [{'output_format': {'type': 'json_schema', 'strict': True, 'schema': schema_shape(wire)}}],
        )
        self.assertEqual(prompt_unexpected['checks']['host_finalization']['status'], 'unobserved')

        # ProbeRuntime honors prompt_only mode on start_turn
        with tempfile.TemporaryDirectory() as directory:
            probe_strict = ProbeRuntime(
                executable='codex', model='gpt-5', provider=strict_provider,
                root=directory, directory=directory, record={}, observer=mock.Mock(), protocol_timeout_s=5,
            )
            probe_strict.thread_id = 'thr-1'
            calls = []
            probe_strict.call = lambda method, params: (calls.append((method, params)) or {'turn': {'id': 't-1'}})
            probe_strict._turn = lambda tid: {'turn_id': tid}
            probe_strict.start_turn('probe')
            self.assertEqual(strict_output_schema_problems(calls[0][1]['outputSchema']), [])

            probe_prompt = ProbeRuntime(
                executable='codex', model='deepseek-chat', provider=prompt_provider,
                root=directory, directory=directory, record={}, observer=mock.Mock(), protocol_timeout_s=5,
            )
            probe_prompt.thread_id = 'thr-2'
            calls.clear()
            probe_prompt.call = lambda method, params: (calls.append((method, params)) or {'turn': {'id': 't-2'}})
            probe_prompt._turn = lambda tid: {'turn_id': tid}
            probe_prompt.start_turn('probe')
            self.assertNotIn('outputSchema', calls[0][1])

    def test_capability_receipts_and_ambient_invalid_mode_enforced(self):
        with tempfile.TemporaryDirectory() as directory:
            receipt_file = Path(directory) / 'executor-capabilities.json'
            base_row = {
                'profile': 'structured', 'transport': 'app-server', 'documentation_search': False,
                'provider_id': 'deepseek', 'provider_base_url': 'https://api.deepseek.com/v1',
                'model': 'deepseek-chat', 'provider_catalog': {'configured': False},
                'declared_tool_shapes': {}, 'network_access': False, 'lab_observation_mode': False,
                'status': 'verified', 'catalog_complete': True,
                'probe_source': 'observed_provider_request', 'probe_completed': True,
                'cleanup_confirmed': True, 'host_tools': [], 'local_checks': [],
                'policy_settings': [], 'config_identity': {}, 'binary': {'executable': 'codex'},
            }
            # Saving strict and prompt_only receipts for same provider must not collide
            save_receipt(receipt_file, {**base_row, 'output_schema_mode': 'strict'})
            save_receipt(receipt_file, {**base_row, 'output_schema_mode': 'prompt_only'})
            stored = json.loads(receipt_file.read_text(encoding='utf-8'))['profiles']
            self.assertEqual({row['output_schema_mode'] for row in stored}, {'strict', 'prompt_only'})

            # Historical receipt without output_schema_mode defaults to strict, mismatches prompt_only
            req = SessionRequest(
                'task-1', directory, '', 'Audit.',
                output_schema=DELIVERY_OUTPUT_SCHEMA,
                scope='Unit test scope', allowed_read_roots=(directory,),
                tool_profile='structured',
            )
            legacy_receipt = {**base_row}
            expected_prompt = {
                'binary': {'executable': 'codex'}, 'profile': 'structured', 'model': 'deepseek-chat',
                'provider_id': 'deepseek', 'transport': 'app-server',
                'provider_base_url': 'https://api.deepseek.com/v1',
                'provider_catalog': {'configured': False}, 'output_schema_mode': 'prompt_only',
                'documentation_search': False, 'network_access': False, 'lab_observation_mode': False,
                'config_identity': {},
            }
            with self.assertRaises(ExecutorError) as err:
                require_ordinary_receipt(
                    SessionRequest(
                        'task-1', directory, '', 'Audit.', output_schema=DELIVERY_OUTPUT_SCHEMA,
                        scope='Unit test scope', allowed_read_roots=(directory,),
                        tool_profile='structured', capability_receipt=legacy_receipt,
                    ),
                    expected_prompt,
                )
            self.assertIn('output_schema_mode', err.exception.diagnostics.get('mismatched_fields', ()))

            # Native goal runtime_identity & receipt_problem also catch mode mismatch
            strict_provider = CodexProvider('deepseek', 'https://api.deepseek.com/v1', 'TEST_KEY')
            prompt_provider = CodexProvider('deepseek', 'https://api.deepseek.com/v1', 'TEST_KEY',
                                            output_schema_mode='prompt_only')
            with mock.patch('plumb.executor.native_goal_capability.binary_identity', return_value={'exe': 'codex'}), \
                    mock.patch('plumb.executor.native_goal_capability.config_identity', return_value={'version': 1}), \
                    mock.patch('plumb.executor.native_goal_capability.config_identity_matches', return_value=True):
                id_strict = runtime_identity('codex', 'deepseek-chat', strict_provider, cwd=directory)
                id_prompt = runtime_identity('codex', 'deepseek-chat', prompt_provider, cwd=directory)
                legacy_ng_receipt = {
                    **{k: v for k, v in id_strict.items() if k != 'output_schema_mode'},
                    'status': 'verified', 'cleanup_confirmed': True,
                    'checks': {k: {'status': 'passed'} for k in (
                        'automatic_turn', 'host_finalization', 'structured_delivery',
                        'automatic_context', 'tool_catalog', 'pause_resume_nonzero_usage', 'cleanup',
                    )},
                }
                self.assertIsNone(receipt_problem(legacy_ng_receipt, id_strict))
                self.assertIn('output_schema_mode', receipt_problem(legacy_ng_receipt, id_prompt))

            # Invalid ambient PLUMB_CODEX_OUTPUT_SCHEMA_MODE raises typed errors when provider=None
            with mock.patch.dict(os.environ, {OUTPUT_SCHEMA_MODE_ENV: 'bogus'}, clear=False):
                with self.assertRaises(ExecutorError) as cap_err:
                    require_capability(req, 'codex', 'gpt-5', None, 'app-server')
                self.assertEqual(cap_err.exception.diagnostics.get('probe_failure_code'), 'invalid_provider_config')

                with self.assertRaises(ExecutorError) as id_err:
                    capability_identity(req, 'codex', 'gpt-5', None, 'app-server')
                self.assertEqual(id_err.exception.diagnostics.get('probe_failure_code'), 'invalid_provider_config')

                with self.assertRaises(CodexError):
                    CodexExecutor('codex', 'gpt-5', provider=None, _capability_probe=True).run(req)
                with self.assertRaises(CodexError):
                    AppServerExecutor('codex', 'gpt-5', provider=None, _capability_probe=True).run(req)


if __name__ == '__main__':
    unittest.main()
