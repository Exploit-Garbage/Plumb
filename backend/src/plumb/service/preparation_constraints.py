"""Expose existing capture bounds and reject only sizes proved by cited host metadata."""

from plumb.adapters.lab_material import ARCHIVE_BYTES, CAPTURE_BYTES
from plumb.adapters.preparation_runner import (
    MAX_DISK_FILE, MAX_FILE, MAX_TOTAL, member_capture_limit_message,
)


def preparation_limits():
    return {'archive_inspection_read_bytes': ARCHIVE_BYTES,
            'archive_inspection_text_bytes': CAPTURE_BYTES,
            'archive_extract_file_bytes': MAX_FILE, 'archive_extract_total_bytes': MAX_TOTAL}


def archive_limit_issue(spec, snapshot):
    if spec['action_kind'] not in ('archive_extract', 'archive_extract_disk'):
        return None
    parameters = spec['parameters']
    sizes, references = _member_sizes(parameters['path'], spec['source_refs'], snapshot)
    disk = spec['action_kind'] == 'archive_extract_disk'
    names = [parameters['member']] if disk else parameters['members']
    limit = MAX_DISK_FILE if disk else MAX_FILE
    selected = [name for name in names if name in sizes]
    for name in selected:
        if sizes[name] > limit:
            return {'code': 'member_disk_limit' if disk else 'member_capture_limit',
                    'member': name, 'bytes': sizes[name],
                    'limit_bytes': limit, 'evidence_ids': references[name],
                    'message': member_capture_limit_message(
                        name, sizes[name], limit, disk=disk, at_least=True)}
    total = sum(sizes[name] for name in selected)
    if not disk and total > MAX_TOTAL:
        return {'code': 'total_capture_limit', 'members': selected, 'known_total_bytes': total,
                'limit_bytes': MAX_TOTAL,
                'evidence_ids': list(dict.fromkeys(ref for name in selected for ref in references[name])),
                'message': f'Selected members total at least {total} bytes; the fixed batch capture limit '
                           f'is {MAX_TOTAL} bytes. Split the selection into smaller batches and explicitly '
                           f'replace this request; every member must still fit {MAX_FILE} bytes.'}
    return None


def _member_sizes(path, refs, snapshot):
    sizes, references = {}, {}
    for ref, source in zip(sorted(refs), snapshot):
        material = source.get('observed', {}).get('material') or {}
        if (source.get('name') != 'plumb_lab_material' or source.get('arguments', {}).get('path') != path
                or material.get('path') != path):
            continue
        rows = [*material.get('entries', [])]
        if material.get('member'):
            rows.append(material['member'])
        for row in rows:
            name, size = row.get('name'), row.get('bytes')
            if not name or type(size) is not int or size < 0:
                continue
            # Repeated pages are not additional files; contradictory observations prove only a lower bound.
            sizes[name] = min(sizes.get(name, size), size)
            references.setdefault(name, []).append(ref)
    return sizes, {name: list(dict.fromkeys(values)) for name, values in references.items()}
