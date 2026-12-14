"""New-domain ownership. Live activation requires independent admission evidence.

The cooperative current-user model excludes a malicious process changing code or
SQLite behind the owner. Paths, identities and accidental alias/replacement are
checked at every boundary; no claim of a hostile-user filesystem sandbox is made.
"""
from __future__ import annotations
import fcntl
import os
import stat
import unicodedata
import uuid
from functools import lru_cache
from pathlib import Path, PosixPath
from .local import Tree, Rejected, canonical_uuid, strict_json, has_name_alias, resolution_matches
from .protocol.rendering import canonical_json_bytes, content_sha256

class GateClosed(Rejected):
    pass


def remote_id(value, deployment):
    canonical_uuid(value)
    if value in {deployment.binding(k) for k in ('coordination_project','coordination_issue','coordination_resource')} or value.startswith('10000000-0000-4000-8000-'):
        raise Rejected('Coordination or offline synthetic ID is not a business object')
    return value


def identity(path):
    from .fs_identity import persistent
    return persistent(Path(path))


def path_key(path):
    return unicodedata.normalize('NFC', str(path)).casefold()


@lru_cache(maxsize=256)
def _component_paths(path):
    """Split an absolute path lexically. No filesystem observation is retained."""
    if not path.is_absolute() or '\\' in str(path) or '..' in path.parts or ':' in str(path):
        raise Rejected('Canonical absolute POSIX path required')
    parent = Path(path.anchor)
    result = []
    for name in path.parts[1:]:
        child = parent / name
        key = path_key(name)
        result.append((str(parent), name, key, child))
        parent = child
    return tuple(result)


@lru_cache(maxsize=256)
def _owned_ascii_components(path):
    # Only lexical operands are retained. The filesystem encoding of ASCII
    # is identical on supported hosts, including for an absent target.
    return tuple((os.fsencode(parent), os.fsencode(name), key, os.fsencode(child))
                 for parent, name, key, child in _component_paths(path))


def checked_path(path, *, exists=True):
    if type(path) is not PosixPath:
        path = Path(path)
    return _check_components(path, _component_paths(path), exists, Path.lstat, path)


def _check_components(path, components, exists, inspect, leaf):
    parent_was_present = True
    for parent, part, key, current in components:
        try:
            siblings = os.listdir(parent)
        except FileNotFoundError:
            if parent_was_present:
                raise Rejected('Path ancestor disappeared during validation')
            siblings = ()
        if has_name_alias(siblings, part, key):
            raise Rejected('Case/Unicode path alias')
        try:
            component = inspect(current)
        except FileNotFoundError:
            component = None
        parent_was_present = component is not None
        if component is not None and not stat.S_ISDIR(component.st_mode):
            if stat.S_ISLNK(component.st_mode):
                raise Rejected('Symlink ancestor')
            if current != leaf:
                raise Rejected('Non-directory ancestor')
    if exists and not path.exists():
        raise Rejected('Required path missing')
    if not resolution_matches(path):
        raise Rejected('Path alias')
    return path


class OwnedTree(Tree):
    def __init__(self, root):
        super().__init__(checked_path(root))
        if root.stat().st_uid != os.getuid():
            raise Rejected('Foreign root')

    def path(self, relative):
        path = super().path(relative)
        if type(path) is PosixPath and str(path).isascii():
            _check_components(path, _owned_ascii_components(path), False, os.lstat, os.fsencode(path))
        else:
            checked_path(path, exists=False)
        if self.root.stat().st_uid != os.getuid():
            raise Rejected('Foreign root')
        return path


def runtime_source_paths():
    from .package_identity import file_map, package_root
    return tuple(package_root()/p for p in file_map())


def source_identity():
    from .package_identity import source_identity as executing_identity
    return executing_identity()


def candidate_source_identity():
    # Tests and documentation are bound separately by the release manifest.
    return source_identity()


class Domain:
    """One held descriptor owns all state and any inherited provider child.

    There is intentionally no public switch that turns test evidence into live
    acceptance. Lead must first supply real U1/U2 and independent review; the
    dormant activation consumer cannot replace that independent evidence.
    """
    def __init__(self, root, domain_id, generation, *, admission=None, deployment=None, read_only=False):
        from .deployment import Deployment
        self.deployment = admission.deployment if admission else deployment
        if not isinstance(self.deployment, Deployment):raise GateClosed("Explicit deployment required")
        if admission and getattr(admission,"consumer_binding",None) is not None and not read_only:
            raise GateClosed("Predecessor interpretation cannot own a writer")
        self.read_only = read_only
        self.admission = admission
        self.enrollment_witnesses={}
        self.tree = OwnedTree(Path(root))
        self._source_reader = None
        self._validation_roots = {self.tree.root: self.tree}
        self.fd = None
        self.stopping = False
        self.closed = True
        self.domain_id = canonical_uuid(domain_id)
        if type(generation) is not int or generation < 1:
            raise Rejected('Positive generation required')
        self.generation = generation
        self.document = strict_json(self.tree.read('domain.json'))
        expected = {'schema': 1, 'mode': ('LIVE_REVIEWED' if admission and not admission.test else 'TEST_ONLY'), 'domain_id': domain_id,
                    'generation': generation, 'root': str(self.tree.root),
                    'root_identity': self.deployment.identity(self.tree.root), 'workspace_id': self.deployment.binding("workspace"),
                    'squad_id': self.deployment.binding("squad"), 'runtime_id': self.deployment.binding("runtime"), 'daemon_id': self.deployment.binding("daemon"),
                    'authority_sha256': self.deployment.value["authorities"].get("original", {}).get("sha256", "TEST_ONLY"), 'source_sha256': source_identity()}
        if admission:
            from .admission import Admission
            if type(admission) is not Admission or str(self.tree.root)!=admission.config['root']:
                raise GateClosed('Invalid admission/root')
            expected['admission_sha256']=admission.sha
            expected.update(admission.applicability)
            if admission.native:
                import datetime as dt
                dt.datetime.fromisoformat(self.document['created_at'].replace('Z','+00:00'))
                expected['created_at']=self.document['created_at']
            if admission.evolved and not admission.fresh:
                from .evolution import read
                genesis=read(admission.config['genesis']['path'])
                expected['admission_sha256']=genesis['admission_sha256']
                expected['source_sha256']=genesis['source_sha256']
                if content_sha256(self.tree.read('domain.json'))!=admission.config['genesis']['sha256']:raise GateClosed('Immutable genesis changed')
        if admission and admission.config.get('identity_contract'):
            from .identity_upgrade import require_enrolled
            from .fs_identity import retained
            self.enrollment_witnesses=require_enrolled(admission.config,deployment=self.deployment)
            self.enrollment_witnesses.update(admission.identity_witnesses)
            expected['root_identity']=retained(self.tree.root,self.document['root_identity'],admission.config['identity_contract'])
        if self.document != expected or (admission is None and not self.tree.root.is_relative_to(self.deployment.path("scratch"))):
            raise GateClosed('Inactive, copied, foreign or changed domain')
        self.digest = content_sha256(canonical_json_bytes(self.document))
        lock = self.tree.path('runner.lock')
        # Existing domains never recreate a missing lock or store.
        fd = os.open(lock, (os.O_RDONLY if read_only else os.O_RDWR) | os.O_NOFOLLOW)
        try:
            st = os.fstat(fd)
            if not stat.S_ISREG(st.st_mode) or st.st_nlink != 1 or st.st_uid != os.getuid():
                raise Rejected('Unsafe lock')
            if not read_only:fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
            if admission and admission.config.get('identity_contract'):
                from .fs_identity import persistent_fd
                if persistent_fd(fd,lock)!=admission.config['identity_contract']['objects'][str(lock)]['persistent']:
                    raise Rejected('Persistent writer lock changed')
            self.root_persistent=self.deployment.identity(self.tree.root)
            self.lock_persistent=self.deployment.identity(lock)
            from .fs_identity import runtime
            paths=admission.config['identity_contract']['objects'] if admission and admission.config.get('identity_contract') else (str(self.tree.root),str(lock))
            paths=set(paths)
            if admission and admission.config.get('installation'):paths.update(admission.config['installation']['objects'])
            self.object_runtime={name:runtime(Path(name)) for name in paths}
        except BaseException as error:
            try:os.close(fd)
            except BaseException as cleanup:error.add_note('Writer FD cleanup also failed: '+repr(cleanup))
            raise
        self.fd, self.lock_identity, self.closed = fd, [st.st_dev, st.st_ino], False
        self.store = None

    @classmethod
    def create_test(cls, root, *, deployment):
        root = checked_path(Path(root), exists=False)
        if not root.is_relative_to(deployment.path("scratch")) or root == deployment.path("scratch") or root.exists():
            raise Rejected('New owned scratch domain required')
        root.mkdir(mode=0o700)
        tree = OwnedTree(root)
        domain_id = str(uuid.uuid4())
        document = {'schema': 1, 'mode': 'TEST_ONLY', 'domain_id': domain_id,
                    'generation': 1, 'root': str(root), 'root_identity': deployment.identity(root),
                    'workspace_id': deployment.binding("workspace"), 'squad_id': deployment.binding("squad"), 'runtime_id': deployment.binding("runtime"),
                    'daemon_id': deployment.binding("daemon"), 'authority_sha256': deployment.value["authorities"].get("original", {}).get("sha256", "TEST_ONLY"), 'source_sha256': source_identity()}
        tree.write('domain.json', canonical_json_bytes(document))
        tree.write('runner.lock', b'')
        instance = cls(root, domain_id, 1, deployment=deployment)
        from .store import Store
        try:
            instance.store = Store(instance, create=True)
            tree.write('test-store-identity.json',canonical_json_bytes(deployment.identity(tree.path('state.sqlite3'))))
        except BaseException:
            instance.close();raise
        return instance

    @classmethod
    def open_test(cls, root, domain_id, generation, *, deployment):
        instance = cls(root, domain_id, generation, deployment=deployment)
        from .store import Store
        try:
            if deployment.identity(instance.tree.path('state.sqlite3'))!=strict_json(instance.tree.read('test-store-identity.json')):
                raise Rejected('Original mock store object changed')
            instance.store = Store(instance)
        except BaseException:
            instance.close()
            raise
        return instance

    @classmethod
    def open_live(cls, config_path, *, create=False):
        from .admission import load_admission
        try:
            permit=load_admission(config_path)
        except (Rejected,OSError,KeyError,TypeError) as error:
            raise GateClosed('Operational admission evidence/configuration unavailable') from error
        return permit.open(create=create)

    @classmethod
    def from_admission(cls, permit, *, create=False, read_only=False):
        if create and read_only:raise GateClosed("Read view cannot initialize state")
        deployment=permit.deployment
        from .admission import Admission
        if type(permit) is not Admission or permit.historical:
            raise GateClosed('Validated admission required')
        permit.recheck()
        root=checked_path(Path(permit.config['root']),exists=not create)
        if create:
            if permit.evolved and not permit.fresh:raise GateClosed('Successor cannot initialize or replace a domain')
            if os.path.lexists(root):raise Rejected('Domain creation is create-only')
            root.mkdir(mode=0o700)
            tree=OwnedTree(root)
            document={'schema':1,'mode':'TEST_ONLY' if permit.test else 'LIVE_REVIEWED',
                'domain_id':permit.config['domain_id'],'generation':permit.config['generation'],
                'root':str(root),'root_identity':deployment.identity(root),'workspace_id':deployment.binding("workspace"),
                'squad_id':deployment.binding("squad"),'runtime_id':deployment.binding("runtime"),'daemon_id':deployment.binding("daemon"),
                'authority_sha256':deployment.value["authorities"].get("original", {}).get("sha256", "TEST_ONLY"),'source_sha256':source_identity(),
                'admission_sha256':permit.sha}
            document.update(permit.applicability)
            if permit.native:
                from .local import now
                document['created_at']=now()
            tree.write('domain.json',canonical_json_bytes(document))
            tree.write('runner.lock',b'')
        instance=cls(root,permit.config['domain_id'],permit.config['generation'],admission=permit,read_only=read_only)
        from .store import Store
        try:
            instance.store=Store(instance,create=create)
            if create and permit.fresh:
                from .fresh import complete_creation
                complete_creation(instance)
            permit.bind_store(instance.store)
        except BaseException:
            instance.close()
            raise
        return instance

    def _validation_tree(self, root):
        """Retain a directory identity for this open domain. Each read rechecks its path and bytes."""
        tree = self._validation_roots.get(root)
        if tree is None:
            tree = OwnedTree(root)
            self._validation_roots[root] = tree
        return tree

    def require_writer(self):
        if self.read_only:raise GateClosed("Read view has no writer or effect authority")
        self.check()

    def _check_owner(self):
        from .fs_identity import runtime
        for path,observed in self.object_runtime.items():
            if runtime(Path(path))!=observed:raise Rejected('Runtime registered object/mount changed')
        if runtime(self.tree.path('runner.lock')) != self.lock_identity or [os.fstat(self.fd).st_dev,os.fstat(self.fd).st_ino]!=self.lock_identity:
            raise Rejected('Lock pathname replaced')
        if self.deployment.identity(self.tree.root)!=self.root_persistent or self.deployment.identity(self.tree.path('runner.lock'))!=self.lock_persistent:raise Rejected('Runtime persistent volume/object changed')
        if not self.deployment.test:
            self.deployment._read_authority('original', self._validation_tree)

    def _check_owner_and_source(self):
        # The executing package is independent of deployment inputs. Both
        # lanes observe their own physical files anew inside this check. The
        # caller consumes both proofs before reading a witness, SQLite or an
        # effect. The original owner checks run on their owning thread.
        from concurrent.futures import ThreadPoolExecutor
        from contextvars import copy_context
        from .health import deadline_poll
        deadline_poll()
        if self._source_reader is None:
            self._source_reader = ThreadPoolExecutor(max_workers=1, thread_name_prefix='package-read')
        source = self._source_reader.submit(copy_context().run, source_identity)
        try:
            self._check_owner()
        except BaseException as primary:
            try:
                source.result()
            except BaseException as secondary:
                from .fs_identity import retain_errors
                retain_errors(primary, [secondary], 1, 'package_read_errors', 'Package read: ')
            raise
        observed = source.result()
        deadline_poll()
        expected = (self.admission.config['source_sha256'] if self.admission and self.admission.evolved
                    else self.document['source_sha256'])
        if observed != expected:
            raise Rejected('Implementation changed under domain owner')

    def check(self, envelope=None):
        if self.closed or self.fd is None:
            raise Rejected('Domain owner is closed')
        binding = getattr(self.admission, 'consumer_binding', None)
        if binding is None:
            self._check_owner_and_source()
        else:
            self._check_owner()
            binding.verify(self.admission.config)
        for path,sha in self.enrollment_witnesses.items():
            if content_sha256(self.tree.read(path))!=sha:raise Rejected('Enrollment completion evidence changed during runtime')
        if content_sha256(self.tree.read('domain.json')) != self.digest:
            raise Rejected('Domain identity changed')
        if envelope is not None and envelope != self.envelope:
            raise Rejected('Absent, unknown generation or cross-domain envelope')
        if self.admission is not None:
            if self.admission.config.get('schema_version')==4:
                from .deployment import Deployment
                Deployment.from_config(self.admission.config,self.deployment)
            from .admission import digest
            if digest(self.admission.config)!=self.admission.sha:
                raise GateClosed('Admission configuration changed')
            if self.admission.evolved and self.store is not None:
                from .evolution import _read_chain
                _read_chain(self.tree.root,self.admission.config,self.store.db,binding,self._validation_tree)
            from .scope import _read_applicability
            if _read_applicability(self.admission.config,self.admission.test,self.deployment,self._validation_tree)!=self.admission.applicability:
                raise GateClosed('Deployment applicability changed')
            for ref in self.admission.config['scope_evidence'].values():
                path=Path(ref['path'])
                if content_sha256(self._validation_tree(path.parent).read(path.name))!=ref['sha256']:
                    raise GateClosed('Scope witness changed')
        if self.store is not None:
            self.store.check_identity()
            if self.read_only:self.store.check_read_admission()

    def matches(self,path,expected):
        from .fs_identity import matches,runtime
        current=runtime(Path(path));key=str(path)
        if key in self.object_runtime and self.object_runtime[key]!=current:raise Rejected('Runtime registered object/mount changed')
        accepted=(self.deployment.identity(path)==expected if self.deployment.test else matches(path,expected,self.admission.config.get('identity_contract') if self.admission else None))
        if accepted:self.object_runtime.setdefault(key,current)
        return accepted

    @property
    def mode(self):
        return 'LIVE_REVIEWED' if self.admission and not self.admission.test else 'TEST_ONLY'

    @property
    def envelope(self):
        return {'domain_id': self.domain_id, 'generation': self.generation}

    def close(self):
        if self._source_reader is not None:
            self._source_reader.shutdown(wait=True)
            self._source_reader = None
        store,fd=self.store,self.fd
        self.store,self.fd,self.closed=None,None,True
        primary=None
        try:
            if store is not None:store.close()
        except BaseException as error:primary=error
        try:
            # No LOCK_UN: inherited children retain their own description.
            if fd is not None:os.close(fd)
        except BaseException as error:
            if primary is None:primary=error
            else:
                primary.add_note('Domain descriptor close failed: '+repr(error))
                primary.descriptor_close_error=error
        if primary is not None:raise primary

    def __enter__(self):
        return self

    def __exit__(self, *_):
        self.close()
