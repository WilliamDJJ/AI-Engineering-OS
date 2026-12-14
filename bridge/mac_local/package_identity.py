"""Verify the exact executing package, independently of deployment location."""
from functools import lru_cache
from pathlib import Path
import hashlib
import json
import os
import stat
import sys

MANIFEST = 'package-files.json'


def digest(value):
    return hashlib.sha256((json.dumps(value, sort_keys=True, separators=(',', ':')) + '\n').encode()).hexdigest()


def package_root():
    return Path(__file__).resolve().parent.parent


@lru_cache(maxsize=256)
def _member_path(directory, parent_components, name):
    """Construct a lexical path; classification and contents are always read afresh."""
    path = directory / name
    components = parent_components + (name,)
    return path, str(path), components, '/'.join(components)


def file_map(root=None, *, acquisition=None, role="package"):
    from . import verification_acquisition as A
    root = package_root() if root is None else Path(root)
    from .health import deadline_poll, hash_file
    deadline_poll()
    entries = []
    if acquisition is None:
        pending = [(root, ())]
        while pending:
            directory, parent_components = pending.pop()
            deadline_poll()
            # Names and traversal classification are fresh for this call.
            # No DirEntry metadata supplies the later hashing authority.
            fd = os.open(directory, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
            primary = None
            children = None
            close_errors = [None, None]
            close_count = 0
            try:
                children = os.scandir(fd)
                for child in children:
                    deadline_poll()
                    if child.name in ('tests', '__pycache__', 'vendor'):
                        continue
                    p, spelling, components, rel = _member_path(directory, parent_components, child.name)
                    # Carry the relative POSIX sort key while enumerating. Every
                    # directory still participates in fresh final classification.
                    entries.append((components, p, spelling, rel))
                    mode = os.lstat(spelling).st_mode
                    if stat.S_ISLNK(mode):
                        raise ValueError('Unsafe package object: ' + '/'.join(components))
                    if stat.S_ISDIR(mode):
                        pending.append((p, components))
            except BaseException as error:
                primary = error
                raise
            finally:
                if children is not None:
                    try:
                        children.close()
                    except BaseException as error:
                        close_errors[close_count] = error; close_count += 1
                try:
                    os.close(fd)
                except BaseException as error:
                    close_errors[close_count] = error; close_count += 1
                if close_count:
                    from .fs_identity import retain_errors
                    target = primary if primary is not None else close_errors[0]
                    retain_errors(target, close_errors, close_count,
                                  'package_close_errors', 'Package directory close: ')
                    if primary is None:
                        raise target
    else:
        for directory,subdirs,names in A.bounded_walk(root,excluded=('tests','__pycache__','vendor')):
            for name in names:
                acquisition.pulse();entries.append(directory/name)
                if len(entries)>A.Acquisition.MAX_MEMBERS:raise ValueError('Package inventory bound')
    # Sorting relative components preserves the Path ordering below one root.
    if acquisition is None:
        ordered = sorted(entries)
    else:
        ordered = ((None, p, None, None) for p in sorted(entries))
    result = {}
    for components, p, spelling, rel in ordered:
        deadline_poll()
        if components is None:
            components = p.relative_to(root).parts
            if any(part in ('tests', '__pycache__', 'vendor') for part in components):
                continue
            rel = '/'.join(components)
        if acquisition is None:
            observed = os.lstat(spelling)
            if stat.S_ISLNK(observed.st_mode):
                raise ValueError('Unsafe package object: ' + str(rel))
            if stat.S_ISDIR(observed.st_mode):
                continue
            if not stat.S_ISREG(observed.st_mode) or observed.st_nlink != 1:
                raise ValueError('Unsafe package object: ' + str(rel))
            if p.name != MANIFEST:
                result[str(rel)] = hash_file(p)
        elif p.is_file() and p.name != MANIFEST:
            if p.is_symlink() or p.stat().st_nlink != 1:
                raise ValueError('Unsafe package object: ' + str(rel))
            result[str(rel)] = A.read(acquisition,p,role)
    deadline_poll()
    return result


def source_identity():
    return digest(file_map())


def verify_artifact(root, expected=None, *, installed=False, acquisition=None, role="package"):
    """Fresh inventory of an explicit artifact; never verifies import origins."""
    root = Path(root)
    if not root.is_absolute() or root.is_symlink() or root.resolve() != root:
        raise ValueError('Canonical package artifact root required')
    from . import verification_acquisition as A
    actual = file_map(root,acquisition=acquisition,role=role)
    if installed and any((root/"mac_local"/n).exists() for n in ("vendor","tests")):
        raise ValueError("Unexpected executable package subtree")
    manifest = root / 'mac_local' / MANIFEST
    raw=manifest.read_bytes() if acquisition is None else A.read(acquisition,manifest,role+'-manifest',raw=True)
    if not manifest.is_file() or json.loads(raw) != actual:
        raise ValueError('Package closure missing, extra or changed')
    if expected is not None and digest(actual) != expected:
        raise ValueError('Executing package differs from accepted source')
    return {'source_sha256': digest(actual), 'manifest_sha256': hashlib.sha256(manifest.read_bytes() if acquisition is None else A.read(acquisition,manifest,role+'-manifest',raw=True)).hexdigest(),
            'package_root': str(root), 'files': len(actual)}


def verify(expected=None, *, installed=False, acquisition=None, role="package"):
    root = package_root()
    observed = verify_artifact(root, expected, installed=installed, acquisition=acquisition, role=role)
    import bridge
    if Path(bridge.__file__).resolve() != root / '__init__.py' or list(bridge.__path__) != [str(root)]:
        raise ValueError('Package namespace shadowed')
    for name, module in tuple(sys.modules.items()):
        if name == 'bridge' or name.startswith('bridge.mac_local'):
            origin = getattr(module, '__file__', None)
            if origin and not Path(origin).resolve().is_relative_to(root):
                raise ValueError('Imported core origin differs')
    if installed and (sys.prefix == sys.base_prefix or not root.is_relative_to(Path(sys.prefix))):
        raise ValueError('A copied, non-editable installed environment is required')
    return observed


def acquisition_requests(root, *, role='package'):
    """Finite manifest-derived package plan; inventory remains a separate predicate."""
    from . import verification_acquisition as A
    from .domain import OwnedTree
    root=Path(root);manifest=root/'mac_local'/MANIFEST
    declared=json.loads(OwnedTree(manifest.parent).read(manifest.name))
    if not isinstance(declared,dict) or not 1<=len(declared)<=4096:raise ValueError('Package member bound')
    requests=[]
    for rel in sorted(Path(name) for name in declared):
        name=str(rel)
        if rel.is_absolute() or '..' in rel.parts or str(rel)!=name:raise ValueError('Package member grammar')
        requests.append(A.request(root/rel,role))
    requests.extend([A.request(manifest,role+'-manifest',raw=True)]*2)
    return requests
