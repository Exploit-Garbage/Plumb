"""Portable strict JSON Schema projection for wire-level structured outputs.

Canonical schemas in ``plumb.contracts``, ``plumb.kernel``, and ``plumb.workflow`` remain
the single source of truth for host-side fail-closed validation, format recovery, and
prompt directives.  External LLM transports and Responses-API gateways (OpenAI, Gemini,
Claude, GLM, DeepSeek, LiteLLM/OpenRouter/vLLM/SGLang) enforce a much narrower strict
JSON Schema subset on ``outputSchema`` / ``response_format``:

- OpenAI strict Structured Outputs rejects ``uniqueItems``, partial ``required`` lists,
  missing ``additionalProperties: false``, non-primitive ``enum``, and (on fine-tuned /
  stricter endpoints) ``minItems``/``maxItems``/``minLength``/``maxLength``/``minimum``.
- Gemini rejects non-string ``enum`` (integer/boolean/null), list-form ``type: [...]``,
  empty-property objects, and unsupported validation keywords.
- Claude Structured Outputs requires ``additionalProperties: false`` and rejects
  ``uniqueItems``, ``minLength``/``maxLength``, ``minItems``/``maxItems``, numeric bounds,
  ``pattern``/``format``, ``oneOf``/``allOf``/``not``, and caps ``anyOf`` branches at 16.
- Direct DeepSeek / Zhipu GLM endpoints or bridges that do not support ``json_schema`` at
  all can opt into ``output_schema_mode="prompt_only"`` so wire ``outputSchema`` is
  omitted while prompt directives and full host-side L0 validation remain unchanged.
"""

from __future__ import annotations

import json
import os

OUTPUT_SCHEMA_MODE_ENV = 'PLUMB_CODEX_OUTPUT_SCHEMA_MODE'
DEFAULT_OUTPUT_SCHEMA_MODE = 'strict'
OUTPUT_SCHEMA_MODES = ('strict', 'prompt_only')
MAX_ANY_OF_BRANCHES = 16

_SCALAR_TYPES = frozenset({'object', 'array', 'string', 'integer', 'number', 'boolean', 'null'})
_ALLOWED_WIRE_KEYS = frozenset({
    'type', 'description', 'properties', 'required', 'additionalProperties',
    'items', 'enum', 'anyOf',
})
_UNSUPPORTED_KEYWORDS = frozenset({
    'uniqueItems', 'minItems', 'maxItems', 'contains', 'minContains', 'maxContains',
    'unevaluatedItems', 'prefixItems',
    'minLength', 'maxLength', 'pattern', 'format',
    'minimum', 'maximum', 'exclusiveMinimum', 'exclusiveMaximum', 'multipleOf',
    'minProperties', 'maxProperties', 'patternProperties', 'propertyNames',
    'unevaluatedProperties',
    'default', 'const', 'oneOf', 'allOf', 'not', 'if', 'then', 'else',
    'dependentRequired', 'dependentSchemas',
    '$schema', '$id', '$comment', '$ref', '$defs', 'definitions',
    'examples', 'title', 'readOnly', 'writeOnly', 'deprecated',
})


def normalize_output_schema_mode(mode: str | None) -> str:
    if mode is None or mode == '':
        return DEFAULT_OUTPUT_SCHEMA_MODE
    if not isinstance(mode, str) or mode not in OUTPUT_SCHEMA_MODES:
        allowed = ', '.join(OUTPUT_SCHEMA_MODES)
        raise ValueError(f'Provider output_schema_mode must be one of: {allowed}.')
    return mode


def provider_output_schema_mode(provider=None, *, environ=None) -> str:
    if provider is not None:
        raw = getattr(provider, 'output_schema_mode', None)
        if raw is not None and raw != '':
            return normalize_output_schema_mode(raw)
    env = os.environ if environ is None else environ
    return normalize_output_schema_mode(env.get(OUTPUT_SCHEMA_MODE_ENV))


def resolve_wire_output_schema(schema, *, provider=None, mode: str | None = None, environ=None):
    """Return the provider-wire schema for transport submission, or None in prompt_only mode."""
    if schema is None:
        return None
    effective = (normalize_output_schema_mode(mode) if mode is not None
                 else provider_output_schema_mode(provider, environ=environ))
    if effective == 'prompt_only':
        return None
    return project_strict_output_schema(schema)


def project_strict_output_schema(schema: dict) -> dict:
    """Project a canonical Plumb JSON Schema into a cross-provider strict wire schema.

    Never mutates ``schema`` and never widens omitted object properties to ``null`` so
    that any wire-valid reply stays type-compatible with canonical host validation.
    """
    if not isinstance(schema, dict):
        raise ValueError('Output schema must be a JSON Schema object.')
    return _project_node(schema)


def strict_output_schema_problems(schema, *, path: str = '$', _is_root: bool = True) -> list[dict]:
    """Mechanically check whether a wire schema satisfies the portable 5-provider strict subset."""
    if not isinstance(schema, dict):
        return [{'path': path, 'code': 'schema_not_object'}]
    errors: list[dict] = []
    extra_keys = sorted(set(schema) - _ALLOWED_WIRE_KEYS)
    for key in extra_keys:
        errors.append({'path': path, 'code': 'unsupported_keyword', 'keyword': key})

    if 'anyOf' in schema:
        if _is_root:
            errors.append({'path': path, 'code': 'root_anyof_disallowed'})
        if any(key in schema for key in ('type', 'properties', 'required', 'additionalProperties', 'items', 'enum')):
            errors.append({'path': path, 'code': 'mixed_anyof_keywords'})
        branches = schema['anyOf']
        if not isinstance(branches, list) or len(branches) < 2:
            errors.append({'path': path, 'code': 'invalid_anyof_branches'})
        else:
            if len(branches) > MAX_ANY_OF_BRANCHES:
                errors.append({'path': path, 'code': 'too_many_anyof_branches',
                               'count': len(branches), 'limit': MAX_ANY_OF_BRANCHES})
            for index, branch in enumerate(branches):
                if isinstance(branch, dict) and 'anyOf' in branch:
                    errors.append({'path': f'{path}.anyOf[{index}]', 'code': 'nested_anyof'})
                errors.extend(strict_output_schema_problems(
                    branch, path=f'{path}.anyOf[{index}]', _is_root=False,
                ))
        return errors

    node_type = schema.get('type')
    if not isinstance(node_type, str) or node_type not in _SCALAR_TYPES:
        errors.append({'path': path, 'code': 'invalid_type', 'actual': node_type})
        return errors
    if _is_root and node_type != 'object':
        errors.append({'path': path, 'code': 'root_must_be_object', 'actual': node_type})

    if 'enum' in schema:
        raw_enum = schema['enum']
        if node_type != 'string':
            errors.append({'path': path, 'code': 'non_string_enum', 'type': node_type})
        elif (not isinstance(raw_enum, list) or not raw_enum
              or any(not isinstance(item, str) for item in raw_enum)
              or len(set(raw_enum)) != len(raw_enum)):
            errors.append({'path': path, 'code': 'invalid_string_enum'})

    if node_type == 'object':
        if schema.get('additionalProperties') is not False:
            errors.append({'path': path, 'code': 'additional_properties_must_be_false'})
        properties = schema.get('properties')
        if not isinstance(properties, dict) or not properties:
            errors.append({'path': path, 'code': 'empty_object_properties'})
        else:
            required = schema.get('required')
            if (not isinstance(required, list)
                    or any(not isinstance(name, str) for name in required)
                    or len(set(required)) != len(required)
                    or set(required) != set(properties)):
                errors.append({
                    'path': path,
                    'code': 'required_properties_mismatch',
                    'missing': sorted(set(properties) - set(required or ())),
                    'extra': sorted(set(required or ()) - set(properties)),
                })
            for name, child in properties.items():
                errors.extend(strict_output_schema_problems(
                    child, path=f'{path}.{name}', _is_root=False,
                ))
    elif node_type == 'array':
        items = schema.get('items')
        if not isinstance(items, dict):
            errors.append({'path': path, 'code': 'array_missing_items'})
        else:
            errors.extend(strict_output_schema_problems(
                items, path=f'{path}[]', _is_root=False,
            ))
    return errors


def _project_node(node: dict) -> dict:
    if not isinstance(node, dict):
        raise ValueError('Schema node must be a dict.')

    description = node.get('description') if isinstance(node.get('description'), str) else None

    # Normalize list-form types (e.g. ['string', 'null']) into portable anyOf branches.
    raw_type = node.get('type')
    if isinstance(raw_type, list):
        kinds = list(dict.fromkeys(
            kind for kind in raw_type if isinstance(kind, str) and kind in _SCALAR_TYPES
        ))
        if len(kinds) == 1:
            return _project_node({**node, 'type': kinds[0]})
        if len(kinds) > 1:
            branches = []
            for kind in kinds:
                if kind == 'null':
                    branches.append({'type': 'null'})
                else:
                    branch_input = {key: value for key, value in node.items()
                                    if key not in ('type', 'description')}
                    branch_input['type'] = kind
                    if isinstance(branch_input.get('enum'), list):
                        filtered = [item for item in branch_input['enum']
                                    if _python_value_type(item) == kind]
                        if filtered:
                            branch_input['enum'] = filtered
                        else:
                            branch_input.pop('enum', None)
                    branches.append(branch_input)
            wrapper = {'anyOf': branches}
            if description:
                wrapper['description'] = description
            return _project_node(wrapper)

    # Project anyOf / oneOf union nodes (flattening nested unions, deduping, collapsing singletons).
    union_key = 'anyOf' if 'anyOf' in node else ('oneOf' if 'oneOf' in node else None)
    if union_key is not None and isinstance(node[union_key], list):
        branches = []
        seen_branches = set()
        for raw_branch in node[union_key]:
            projected_branch = _project_node(raw_branch)
            candidates = (projected_branch['anyOf'] if 'anyOf' in projected_branch
                          else [projected_branch])
            for candidate in candidates:
                key = json.dumps(candidate, sort_keys=True, ensure_ascii=False)
                if key not in seen_branches:
                    seen_branches.add(key)
                    branches.append(candidate)
        if len(branches) == 1:
            single = dict(branches[0])
            merged = _merge_description(description, single.get('description'))
            if merged:
                single['description'] = merged
            return single
        result = {'anyOf': branches}
        if description:
            result['description'] = description
        return result

    node_type = _infer_node_type(node)
    result: dict = {}
    if node_type is not None:
        result['type'] = node_type

    hints = _constraint_hints(node, node_type, description)

    # Handle const and enum under the cross-provider rule: wire enum is strictly string-only.
    if 'const' in node:
        const_val = node['const']
        if isinstance(const_val, str) and node_type == 'string':
            result['enum'] = [const_val]
        else:
            hints.append(f'Must be {json.dumps(const_val, ensure_ascii=False)}.')
    elif 'enum' in node:
        raw_enum = node['enum']
        if (node_type == 'string' and isinstance(raw_enum, list)
                and raw_enum and all(isinstance(item, str) for item in raw_enum)):
            result['enum'] = list(dict.fromkeys(raw_enum))
        elif isinstance(raw_enum, list) and raw_enum:
            deduped = _dedupe_json_values(raw_enum)
            if len(deduped) == 1:
                hints.append(f'Must be {json.dumps(deduped[0], ensure_ascii=False)}.')
            else:
                hints.append(f'Allowed values: {json.dumps(deduped, ensure_ascii=False)}.')

    if node_type == 'object':
        raw_properties = node.get('properties')
        properties = (
            {name: _project_node(child) for name, child in raw_properties.items()}
            if isinstance(raw_properties, dict) else {}
        )
        raw_required = node.get('required') if isinstance(node.get('required'), list) else []
        required = []
        seen = set()
        for name in raw_required:
            if name in properties and name not in seen:
                required.append(name)
                seen.add(name)
        for name in properties:
            if name not in seen:
                required.append(name)
                seen.add(name)
        result['additionalProperties'] = False
        result['required'] = required
        result['properties'] = properties
    elif node_type == 'array' and isinstance(node.get('items'), dict):
        result['items'] = _project_node(node['items'])

    merged_description = description
    for hint in hints:
        merged_description = _append_hint(merged_description, hint)
    if merged_description:
        result['description'] = merged_description
    return result


def _infer_node_type(node: dict) -> str | None:
    raw = node.get('type')
    if isinstance(raw, str) and raw in _SCALAR_TYPES:
        return raw
    if 'properties' in node:
        return 'object'
    if 'items' in node:
        return 'array'
    if 'const' in node:
        return _python_value_type(node['const'])
    if isinstance(node.get('enum'), list) and node['enum']:
        inferred = {_python_value_type(item) for item in node['enum']}
        if len(inferred) == 1:
            return next(iter(inferred))
    return None


def _python_value_type(value) -> str | None:
    if value is None:
        return 'null'
    if isinstance(value, bool):
        return 'boolean'
    if isinstance(value, int):
        return 'integer'
    if isinstance(value, float):
        return 'number'
    if isinstance(value, str):
        return 'string'
    if isinstance(value, list):
        return 'array'
    if isinstance(value, dict):
        return 'object'
    return None


def _constraint_hints(node: dict, node_type: str | None, description: str | None) -> list[str]:
    hints: list[str] = []
    desc = (description or '').lower()

    if node_type == 'array':
        min_items = node.get('minItems') if type(node.get('minItems')) is int else None
        max_items = node.get('maxItems') if type(node.get('maxItems')) is int else None
        if max_items == 0:
            if not any(marker in desc for marker in (
                'must be an empty array', 'must be empty', 'return [] here', 'return [];',
            )):
                hints.append('Must be an empty array [].')
        elif min_items is not None and max_items is not None and min_items == max_items:
            hints.append(f'Must contain exactly {min_items} item(s).')
        else:
            if min_items == 1:
                if ('non-empty' not in desc and 'nonempty' not in desc
                        and 'at least one' not in desc):
                    hints.append('Must be a non-empty array.')
            elif min_items is not None and min_items > 1:
                hints.append(f'Must contain at least {min_items} items.')
            if max_items is not None and max_items > 0:
                hints.append(f'Must contain at most {max_items} items.')
        if node.get('uniqueItems') is True:
            if 'unique' not in desc and 'duplicate' not in desc:
                hints.append('Items must be unique (no duplicates).')

    if node_type == 'string':
        min_len = node.get('minLength') if type(node.get('minLength')) is int else None
        max_len = node.get('maxLength') if type(node.get('maxLength')) is int else None
        if min_len == 1:
            if 'non-empty' not in desc and 'nonempty' not in desc:
                hints.append('Must be a non-empty string.')
        elif min_len is not None and min_len > 1:
            hints.append(f'Minimum length: {min_len} characters.')
        if max_len is not None and str(max_len) not in desc:
            hints.append(f'Maximum length: {max_len} characters.')
        if isinstance(node.get('format'), str) and node['format']:
            hints.append(f"Format: {node['format']}.")
        if isinstance(node.get('pattern'), str) and node['pattern']:
            hints.append(f"Must match pattern: {node['pattern']}.")

    if node_type in ('integer', 'number'):
        if 'minimum' in node and type(node['minimum']) in (int, float):
            hints.append(f"Must be >= {node['minimum']}.")
        if 'exclusiveMinimum' in node and type(node['exclusiveMinimum']) in (int, float):
            hints.append(f"Must be > {node['exclusiveMinimum']}.")
        if 'maximum' in node and type(node['maximum']) in (int, float):
            hints.append(f"Must be <= {node['maximum']}.")
        if 'exclusiveMaximum' in node and type(node['exclusiveMaximum']) in (int, float):
            hints.append(f"Must be < {node['exclusiveMaximum']}.")
        if 'multipleOf' in node and type(node['multipleOf']) in (int, float):
            hints.append(f"Must be a multiple of {node['multipleOf']}.")

    return hints


def _dedupe_json_values(values: list) -> list:
    deduped = []
    seen = set()
    for item in values:
        key = json.dumps(item, sort_keys=True, ensure_ascii=False)
        if key not in seen:
            seen.add(key)
            deduped.append(item)
    return deduped


def _append_hint(description: str | None, hint: str) -> str:
    if not hint:
        return description or ''
    if not description:
        return hint
    if hint.lower() in description.lower():
        return description
    return description.rstrip() + ' ' + hint


def _merge_description(outer: str | None, inner: str | None) -> str | None:
    if not outer:
        return inner
    if not inner:
        return outer
    if inner.lower() in outer.lower():
        return outer
    if outer.lower() in inner.lower():
        return inner
    return outer.rstrip() + ' ' + inner
