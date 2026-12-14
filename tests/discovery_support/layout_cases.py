"""Synthetic layout controls. Only the selected wheel supplies package bytes."""
from pathlib import Path
from stage_io import parse, pinned, require, sha
from stage_runtime_format import relpath
from stage_materialize import MAX

FULL = 'integrated_layout_full'
EMPTY = 'integrated_layout_empty'
OVER = 'integrated_layout_bound'
PREFIX = 'integrated_layout_'
NEGATIVES = {'negative': 'RUNTIME_FILE_SCHEMA', 'boolean': 'RUNTIME_FILE_SCHEMA',
             'oversize': 'RUNTIME_FILE_SCHEMA', 'digest': 'RUNTIME_EMPTY_DIGEST', 'changed': 'PIN_OBJECT',
             'hardlink': 'RUNTIME_FILE_OBJECT'}
CASES = {FULL: (True, 0, 3, None), EMPTY: (True, 0, 3, None),
         OVER: (False, 1, 0, 'RUNTIME_DESCRIPTOR_BOUND')}
CASES.update({PREFIX + k: (False, 1, 0, reason) for k, reason in NEGATIVES.items()})
FAMILIES = {'layout_full': [FULL], 'layout_empty': [EMPTY], 'layout_bound': [OVER],
            'layout_negatives': [PREFIX + k for k in NEGATIVES]}

def read_layout(reference):
    require(0 < reference['size'] <= 131072, 'LAYOUT_FIXTURE_BOUND')
    data = parse(pinned(reference, []))
    require(set(data) == {'files', 'empty', 'wheel', 'template'}, 'LAYOUT_FIXTURE_FIELDS')
    paths, empty = data['files'], data['empty']
    require(type(paths) is list and len(paths) == 689 and all(
        relpath(p).startswith('python/lib/python3.12/') for p in paths
    ) and paths == sorted(set(paths)), 'LAYOUT_FIXTURE_PATHS')
    require(type(empty) is list and len(empty) == 3 and empty == sorted(set(empty))
            and set(empty) <= set(paths), 'LAYOUT_FIXTURE_EMPTY')
    wheel = data['wheel']
    require(set(wheel) == {'path', 'size', 'sha256'} and wheel['path'].endswith('.whl')
            and type(wheel['size']) is int and 0 < wheel['size'] <= MAX['wheel_bytes'],
            'LAYOUT_FIXTURE_WHEEL')
    template = data['template']
    require(set(template) == {'path', 'size', 'sha256'} and type(template['size']) is int
            and 0 < template['size'] <= 65536, 'LAYOUT_FIXTURE_TEMPLATE')
    pinned(template, [])
    return data

def add_files(runtime, files, mode, layout):
    import os
    for rel in layout['files'] if mode in (FULL, OVER) else layout['empty']:
        empty = rel in layout['empty']
        if mode == OVER:
            # Separate oversize control with genuinely long leaf names.
            parent, leaf = rel.rsplit('/', 1)
            rel = parent + '/' + 'x' * 72 + leaf
        path = runtime / rel
        path.parent.mkdir(parents=True, exist_ok=True)
        payload = b'' if empty else ('Manufactured: ' + rel).encode()
        with path.open('xb') as out:
            out.write(payload)
        path.chmod(0o644)
        row = {'path': rel, 'size': len(payload), 'sha256': sha(payload), 'mode': 0o644}
        if rel == layout['empty'][0]:
            key = mode[len(PREFIX):]
            if key in ('negative', 'boolean', 'oversize'):
                row['size'] = {'negative': -1, 'boolean': False, 'oversize': MAX['member_bytes'] + 1}[key]
            elif key == 'digest':
                row['sha256'] = sha(b'different')
            elif key == 'changed':
                path.write_bytes(b'x')
            elif key == 'hardlink':
                os.link(path, runtime.parent / 'other-link')
        files.append(row)
