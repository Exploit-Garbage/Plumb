"""Unwrap one complete JSON object with only parser-provable structural recovery."""

import json
import re


class OutputFormatError(ValueError):
    pass


def parse_object(message: str) -> dict:
    value, _start, _end = parse_object_with_span(message)
    return value


def parse_object_with_span(message: str) -> tuple[dict, int, int]:
    stripped_left = message.lstrip()
    lead = len(message) - len(stripped_left)
    if stripped_left.startswith('\ufeff'):
        stripped_left = stripped_left[1:]
        lead += 1
        trimmed = stripped_left.lstrip()
        lead += len(stripped_left) - len(trimmed)
    else:
        trimmed = stripped_left
    text = trimmed.rstrip()
    if not text:
        raise OutputFormatError('The final message is empty or whitespace only.')
    try:
        value = json.loads(text, object_pairs_hook=unique_object, parse_constant=reject_constant)
    except json.JSONDecodeError as error:
        # A damaged outer object must never expose an otherwise valid inner object.
        if text.startswith('{') and error.msg != 'Extra data':
            if error.msg == "Expecting ':' delimiter":
                try:
                    value = _parse_with_colon_recovery(text)
                except json.JSONDecodeError as repair_error:
                    if repair_error.msg != 'Extra data':
                        raise _syntax_error(repair_error) from repair_error
                else:
                    return _object(value), lead, lead + len(text)
            else:
                raise _syntax_error(error) from error
    else:
        return _object(value), lead, lead + len(text)
    entries = _embedded_objects_with_spans(text)
    if len(entries) == 1:
        value, start, end = entries[0]
        return _object(value), lead + start, lead + end
    value = _unique_complete_object([entry[0] for entry in entries], expected_count=len(entries))
    return _object(value), lead + entries[0][1], lead + entries[-1][2]


MAX_COLON_REPAIRS = 8


def _parse_with_colon_recovery(text, *, max_repairs=MAX_COLON_REPAIRS):
    candidate = text
    for _ in range(max_repairs + 1):
        try:
            return json.loads(
                candidate,
                object_pairs_hook=unique_object,
                parse_constant=reject_constant,
            )
        except json.JSONDecodeError as error:
            if error.msg != "Expecting ':' delimiter":
                raise
            repaired, _delta = _repair_missing_key_colon(candidate, error.pos)
            if repaired is None or repaired == candidate:
                raise
            candidate = repaired
    return json.loads(candidate, object_pairs_hook=unique_object, parse_constant=reject_constant)


def _raw_decode_with_colon_recovery(decoder, text, offset, *, max_repairs=MAX_COLON_REPAIRS):
    candidate = text[offset:]
    total_delta = 0
    for _ in range(max_repairs + 1):
        try:
            value, end = decoder.raw_decode(candidate, 0)
            return value, offset + end - total_delta
        except json.JSONDecodeError as error:
            if error.msg != "Expecting ':' delimiter":
                raise
            repaired, delta = _repair_missing_key_colon(candidate, error.pos)
            if repaired is None or repaired == candidate:
                raise
            candidate = repaired
            total_delta += delta
    value, end = decoder.raw_decode(candidate, 0)
    return value, offset + end - total_delta


def _repair_missing_key_colon(text, position):
    """Return ``(repaired_text, length_delta)`` for a single colon-only object property defect.

    The JSON decoder reports ``Expecting ':' delimiter`` only after it has closed the preceding
    property key. Inserting an omitted colon before the existing value, or replacing a comma or
    fullwidth colon written where ``:`` belonged, never creates a field or alters any value.
    The caller still parses the complete repaired document, so any other structural defect
    (such as a missing comma or duplicate key) remains fatal.
    """
    if position >= len(text) or not text[:position].rstrip().endswith('"'):
        return None, 0
    suffix = text[position:]
    stripped = suffix.lstrip()
    if not stripped:
        return None, 0
    leading_ws = suffix[:len(suffix) - len(stripped)]
    if stripped[0] in (',', '：'):
        remainder = stripped[1:]
        if not remainder.lstrip() or remainder.lstrip()[0] not in '"{[0123456789-tfn':
            return None, 0
        return text[:position] + leading_ws + ':' + remainder, 0
    if stripped[0] not in '"{[0123456789-tfn':
        return None, 0
    return text[:position] + ':' + suffix, 1


def _object_with_missing_key_colon(text, position):
    repaired, _delta = _repair_missing_key_colon(text, position)
    return repaired


def _object(value):
    if not isinstance(value, dict):
        raise OutputFormatError('The final JSON value must be an object, not an array or scalar.')
    return value


def _unique_complete_object(objects, *, expected_count):
    """Select one object only when every other object is an exact projection of it.

    A provider may stream a short retry fragment, another partial fragment, and then the complete
    wire object in one terminal message.  This is still safe only when a unique candidate contains
    every earlier field/value exactly; otherwise retrieving one object would drop or invent a
    substantive value.  Key whitespace is normalized only for this proof: the selected object
    remains byte-adjacent to its own parsed schema keys and no candidate value is created.
    """
    complete = [
        candidate for index, candidate in enumerate(objects)
        if all(_is_projection(candidate, other)
               for other_index, other in enumerate(objects)
               if other_index != index)
    ]
    if not complete:
        raise OutputFormatError(
            f'Expected one complete JSON object; found {expected_count} candidates. '
            'No single object contains every other object without changing a value.')
    if any(candidate != complete[0] for candidate in complete[1:]):
        raise OutputFormatError(
            f'Expected one complete JSON object; found {expected_count} candidates. '
            'Multiple complete objects disagree about a substantive value.')
    return complete[0]


def _is_projection(candidate, fragment):
    if not isinstance(candidate, dict) or not isinstance(fragment, dict):
        return False
    candidate_values = {}
    for key, value in candidate.items():
        try:
            normalized = str(key).strip()
        except TypeError:
            return False
        if normalized in candidate_values and candidate_values[normalized] != value:
            return False
        candidate_values[normalized] = value
    for key, value in fragment.items():
        try:
            normalized = str(key).strip()
        except TypeError:
            return False
        if normalized not in candidate_values or candidate_values[normalized] != value:
            return False
    return True


def unique_object(pairs):
    """A shared decode hook; format-only repair must not choose a duplicate's last value either."""
    value = {}
    for key, item in pairs:
        if key in value:
            raise OutputFormatError(f'Duplicate JSON field {key!r}; no value was selected.')
        value[key] = item
    return value


def reject_constant(value):
    raise OutputFormatError(f'Non-finite JSON constant {value!r} is not a valid JSON value.')


_MISSING_PREFIX_KEY = re.compile(r'(?<![A-Za-z0-9_])([A-Za-z_][A-Za-z0-9_]*)"\s*:')
_LEADING_COLON = re.compile(r'\s*:')


def _key_boundary(text, start):
    # Repair starts at a line or after a prose title, never inside an unknown key token.
    prefix = text[text.rfind('\n', 0, start) + 1:start]
    return not prefix.strip() or (prefix[-1:].isspace() and prefix.rstrip().endswith((':', '：')))


def _object_with_missing_prefix(text, opening='{"'):
    """Restore a missing opening only at a scanner-confirmed top-level key.

    The whole suffix must parse. Retrying from a later key could discard fields or
    select one value from duplicate keys, which is never a structural-only repair.
    """
    try:
        return json.loads(opening + text, object_pairs_hook=unique_object, parse_constant=reject_constant)
    except json.JSONDecodeError as error:
        raise _syntax_error(error) from error


def _syntax_error(error):
    return OutputFormatError(
        f'{error.msg} (line {error.lineno}, column {error.colno}, char {error.pos}).')


def _embedded_objects(text):
    return [entry[0] for entry in _embedded_objects_with_spans(text)]


def _embedded_objects_with_spans(text):
    entries, offset = [], 0
    decoder = json.JSONDecoder(object_pairs_hook=unique_object, parse_constant=reject_constant)
    while offset < len(text):
        char = text[offset]
        if char == '"':
            if _LEADING_COLON.match(text, offset + 1):
                raise OutputFormatError('Unmatched JSON key quote; no later field was selected.')
            end = _quoted_end(text, offset)
            if _LEADING_COLON.match(text, end):
                if not _key_boundary(text, offset):
                    raise OutputFormatError('Cannot isolate the opening JSON key; no later field was selected.')
                entries.append((_object_with_missing_prefix(text[offset:], opening='{'), offset, len(text)))
                offset = len(text)
            else:
                offset = end
        elif char == '[':
            offset = _array_end(text, offset)
        elif char == '{':
            obj_start = offset
            try:
                value, offset = decoder.raw_decode(text, offset)
            except json.JSONDecodeError as error:
                if error.msg == "Expecting ':' delimiter":
                    try:
                        value, offset = _raw_decode_with_colon_recovery(decoder, text, offset)
                    except json.JSONDecodeError as repair_error:
                        raise _syntax_error(repair_error) from repair_error
                else:
                    raise _syntax_error(error) from error
            entries.append((value, obj_start, offset))
        elif char in '}]':
            raise OutputFormatError(f'Unmatched JSON delimiter at char {offset}.')
        elif _MISSING_PREFIX_KEY.match(text, offset) and _key_boundary(text, offset):
            entries.append((_object_with_missing_prefix(text[offset:]), offset, len(text)))
            offset = len(text)
        else:
            offset += 1
    return entries


def _quoted_end(text, start):
    offset = start + 1
    while offset < len(text):
        if text[offset] == '\\':
            offset += 2
        elif text[offset] == '"':
            return offset + 1
        else:
            offset += 1
    raise OutputFormatError(f'Unterminated quoted text at char {start}; no inner object extracted.')


def _array_end(text, start):
    # Markdown labels may surround the reply. Objects inside brackets belong to an
    # array/wrapper, however, and cannot be promoted into the top-level contract.
    depth, offset = 1, start + 1
    while offset < len(text):
        char = text[offset]
        if char == '"':
            offset = _quoted_end(text, offset)
            continue
        if char == '{':
            raise OutputFormatError('An object inside an array cannot be extracted as the reply.')
        if char == '[':
            depth += 1
        if char == ']':
            depth -= 1
            if depth == 0:
                return offset + 1
        offset += 1
    raise OutputFormatError(f'Unterminated bracketed text at char {start}; no inner object extracted.')
