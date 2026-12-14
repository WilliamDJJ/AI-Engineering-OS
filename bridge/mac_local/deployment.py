"""Explicit immutable deployment inputs; a configuration is not an approval."""
from dataclasses import dataclass
from pathlib import Path
from types import MappingProxyType
import hashlib
import json
import os
import stat
import uuid


@dataclass(frozen=True)
class Deployment:
    encoded: bytes

    def __post_init__(self):
        from .local import strict_json, Rejected, canonical_uuid
        value = strict_json(self.encoded)
        if value.get('schema') != 1 or value.get('mode') not in ('TEST_ONLY', 'NATIVE_MAC', 'NATIVE_LINUX'):
            raise Rejected('Explicit supported deployment required')
        paths = {}
        for key in ('system', 'scratch', 'state', 'evidence_root', 'operation_root',
                    'config_root', 'legacy_config_root', 'native_evidence_root', 'desktop', 'incubator'):
            p = Path(value[key])
            if not p.is_absolute() or '..' in p.parts or p.is_symlink():
                raise Rejected('Deployment paths must be absolute and unaliased')
            paths[key] = p
        required = {'workspace', 'squad', 'lead', 'architect', 'builder', 'reviewer',
                    'runtime', 'daemon', 'human', 'coordination_project',
                    'coordination_issue', 'coordination_resource'}
        if set(value['bindings']) != required:
            raise Rejected('Complete role and exclusion bindings required')
        for v in value['bindings'].values():
            canonical_uuid(v)
        if len(set(value['bindings'].values())) != len(required):
            raise Rejected('Deployment identities must be distinct')
        if type(self.encoded) is bytes:
            object.__setattr__(self, '_paths', MappingProxyType(paths))
            object.__setattr__(self, '_mode', value['mode'])
            object.__setattr__(self, '_bindings', MappingProxyType(value['bindings']))
        if value['mode'] == 'TEST_ONLY' and (value['endpoint'] is not None or value['profile'] is not None):
            raise Rejected('Mock deployment cannot select an account or endpoint')
        if value['mode'] in ('NATIVE_MAC','NATIVE_LINUX') and not value['endpoint'].startswith('https://'):
            raise Rejected('Explicit HTTPS endpoint required')

    @property
    def value(self):
        return json.loads(self.encoded)

    @property
    def sha(self):
        return hashlib.sha256(self.encoded).hexdigest()

    @property
    def mode(self):
        return self._mode if type(self.encoded) is bytes else self.value['mode']

    @property
    def test(self):
        return self.mode == 'TEST_ONLY'

    def path(self, key):
        if type(self.encoded) is bytes and key in self._paths:
            return self._paths[key]
        return Path(self.value[key])

    def binding(self, key):
        bindings = self._bindings if type(self.encoded) is bytes else self.value['bindings']
        return bindings[key]

    def authority(self, key):
        from .domain import OwnedTree
        return self._read_authority(key, OwnedTree)

    def _read_authority(self, key, tree_for):
        from .local import Rejected
        ref = self.value['authorities'][key]
        p = Path(ref['path'])
        if hashlib.sha256(tree_for(p.parent).read(p.name)).hexdigest() != ref['sha256']:
            raise Rejected('Authority source changed: ' + key)
        return ref

    def identity(self, path):
        if not self.test:
            import sys
            if sys.platform!=('linux' if self.mode=='NATIVE_LINUX' else 'darwin'):raise ValueError('Deployment platform differs from executing host')
            from .fs_identity import persistent
            return persistent(Path(path))
        # Portable fixtures are explicitly non-native and never become enrollment.
        from .fs_identity import opened
        with opened(Path(path)) as fd:
            s = os.fstat(fd)
            return {'kind': 'TEST_ONLY_OBJECT', 'path': str(path), 'device': s.st_dev,
                    'inode': s.st_ino, 'uid': s.st_uid,
                    'type': 'directory' if stat.S_ISDIR(s.st_mode) else 'file'}

    @classmethod
    def load(cls, path):
        from .domain import OwnedTree
        p = Path(path)
        return cls(OwnedTree(p.parent).read(p.name))

    @classmethod
    def from_config(cls, config, supplied=None):
        from .local import Rejected
        ref = config.get('deployment')
        if ref:
            result = cls.load(ref['path'])
            if result.sha != ref['sha256'] or (supplied and supplied != result):
                raise Rejected('Deployment binding differs')
            if not result.test:
                for name in result.value['authorities']:result.authority(name)
            return result
        if not isinstance(supplied, cls):
            raise Rejected('Historical configuration needs an explicit compatibility deployment')
        return supplied

    @classmethod
    def mock(cls, root):
        root = Path(root)
        names = ('workspace', 'squad', 'lead', 'architect', 'builder', 'reviewer',
                 'runtime', 'daemon', 'human', 'coordination_project', 'coordination_issue', 'coordination_resource')
        value = {'schema': 1, 'mode': 'TEST_ONLY', 'system': str(root), 'scratch': str(root),
                 'state': str(root / 'domain'), 'evidence_root': str(root / 'evidence'),
                 'operation_root': str(root), 'config_root': str(root / 'configs'),
                 'legacy_config_root': str(root / 'configs'), 'native_evidence_root': str(root / 'evidence'),
                 'desktop': str(root / 'Desktop'), 'incubator': str(root / 'Desktop/Idea-Incubator'),
                 'bindings': {n: str(uuid.uuid5(uuid.NAMESPACE_URL, str(root) + '/' + n)) for n in names},
                 'endpoint': None, 'profile': None, 'authorities': {}, 'fixture_policy': {}, 'service_paths': {}}
        return cls((json.dumps(value, sort_keys=True, separators=(',', ':')) + '\n').encode())
