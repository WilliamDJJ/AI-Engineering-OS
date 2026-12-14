"""Bounded provisional namespace, extracted from the reviewed private reader.

Only an invocation-local context guard is global; no observation survives exit.
"""
from pathlib import Path
from contextlib import contextmanager
from contextvars import ContextVar
from functools import lru_cache
import math,os,stat,threading
from .health import deadline_poll
from . import fs_identity as F
from .health import CURRENT, Budget as _NamespaceBudget
from .local import Tree as InstalledTree, Rejected
from .domain import path_key
InstalledIdentity=F
_NAMESPACE_POLL=_NamespaceBudget.poll
_PACKAGE_ACQUISITION=ContextVar('file_acquisition_owner',default=None)
def reject(reason):raise Rejected(reason)
_name_key=lru_cache(maxsize=8192)(path_key)
class _PathProbe(str):
    """An immutable lexical prefix using the installed Path query semantics.

    Reuse the actual interpreter's predicates (including errno/ValueError
    handling), stat and lstat. Their only required protocol is a path-like
    argument to os.stat. A str subclass supplies it without reparsing parents.
    Every invocation still performs the original syscall at the original site.
    Canonical resolution and the returned object remain actual pathlib Paths.
    """
    __slots__ = ()
    stat = Path.stat
    lstat = Path.lstat
    exists = Path.exists
    is_dir = Path.is_dir
    is_symlink = Path.is_symlink


@lru_cache(maxsize=1024)
def _lexical_prefixes(parts):
    """Bounded immutable strings only, never queried/resolved filesystem data.

    pathlib supplies the original normalized POSIX parts. Reusing their exact
    lexical joins avoids rebuilding the same prefixes inside every fresh query.
    Every consumer still executes each original predicate and enumeration.
    """
    parent = _PathProbe(parts[0])
    result = []
    for part in parts[1:]:
        child = _PathProbe(parent + ('' if parent.endswith('/') else '/') + part)
        result.append((parent, part, child))
        parent = child
    return tuple(result)


class _FreshNamespace:
    """Provisional namespace observations for one synchronous local aggregate.

    No member authorizes anything. Initial complete inventories may be consulted
    only behind unchanged named/open stamps; final complete inventories, APFS
    identities, unique leaves and every close precede the aggregate's return.
    The caller supplies its ORIGINAL identity backend. No result survives exit.
    """
    MAX_DIRECTORIES = 64
    MAX_MEMBERS = 4096
    MAX_NAMES = 65536
    MAX_NAME_BYTES = 2 * 1024 * 1024
    MAX_STORAGE = 32 * 1024 * 1024

    @staticmethod
    def stamp(value):
        return (value.st_dev, value.st_ino, value.st_mode, value.st_uid,
                value.st_nlink, value.st_size, value.st_mtime_ns,
                value.st_ctime_ns, getattr(value, 'st_birthtime', None))

    @staticmethod
    def supported():
        b = CURRENT.get()
        return (type(b) is _NamespaceBudget and b.session is None
                and _NamespaceBudget.poll is _NAMESPACE_POLL
                and 'poll' not in b.__dict__
                and getattr(b.poll, '__self__', None) is b
                and getattr(b.poll, '__func__', None) is _NAMESPACE_POLL
                and type(b.deadline) in (int, float) and math.isfinite(b.deadline))

    def __init__(self, root=None, *, identity=None):
        self.budget = CURRENT.get()
        self.original_end = self.budget.deadline if self.supported() else None
        self.pid, self.thread = os.getpid(), threading.get_ident()
        self.root = self.absolute(root) if root is not None else None
        self.identity_backend = F if identity is None else identity
        if not callable(getattr(self.identity_backend,'persistent_fd',None)):reject('NAMESPACE_IDENTITY_BACKEND')
        self.directories = {}; self.leaves = {}; self.roots = {}; self.pending_enrollment_polls = set()
        self.name_bytes = self.names_count = self.storage = self.members = 0
        self.closed = self.busy = False; self.token = None; self.tree = None
        # Install ownership immediately after open, before any fallible work.
        self.owned = [None] * self.MAX_DIRECTORIES
        self.close_errors = [None] * self.MAX_DIRECTORIES
        self.owned_count = self.close_count = 0
        self.acquiring = False; self.backend_origin = self.identity_backend

    @staticmethod
    def absolute(value):
        raw = os.fspath(value)
        if (not isinstance(raw, str) or not raw.startswith('/') or len(raw) > 4096
                or '\\' in raw or ':' in raw or '\x00' in raw
                or (raw != '/' and any(x in ('', '.', '..') for x in raw[1:].split('/')))):
            reject('NAMESPACE_ABSOLUTE_GRAMMAR')
        return Path(raw)

    def owner(self):
        deadline_poll()
        if (self.closed or os.getpid() != self.pid or threading.get_ident() != self.thread
                or CURRENT.get() is not self.budget or not self.supported()
                or self.budget.deadline > self.original_end
                or _PACKAGE_ACQUISITION.get() is not self
                or self.identity_backend is not self.backend_origin
                or (not self.acquiring and len(self.directories) != self.owned_count)):
            reject('NAMESPACE_OWNER_CHANGED')

    def pulse(self):
        self.owner(); self.budget.poll(); self.owner()

    def inventory(self, fd):
        # Per-name accounting includes both Unicode strings/keys, tuple/list/
        # dict overhead and spare capacity on pinned CPython. Reserve twice the
        # transient charge as well as all retained inventories, including final
        # scans. Bounded name count precedes insertion; no partial success.
        self.owner()
        if os.scandir not in os.supports_fd:reject('NAMESPACE_SCANDIR_UNSUPPORTED')
        iterator = os.scandir(fd); names = {}; charge = 0; primary = None
        try:
            for entry in iterator:
                self.owner()
                name = entry.name; key = _name_key(name)
                charge += 512 + 8 * (len(name) + len(key))
                if (self.names_count + len(names) + 1 > self.MAX_NAMES
                        or self.storage + 2 * charge > self.MAX_STORAGE):
                    reject('NAMESPACE_NAME_BOUND')
                names[name] = key
            return names, charge
        except BaseException as error:
            primary = error; raise
        finally:
            try:iterator.close()
            except BaseException as secondary:
                if primary is None:raise
                try:primary.add_note('Namespace iterator close: ' + repr(secondary))
                except BaseException as diagnostic:raise primary from diagnostic

    def directory(self, path, *, during_path=False):
        old = self.directories.get(path)
        if old is not None:
            if not during_path and path in self.pending_enrollment_polls:
                self.pulse(); self.pending_enrollment_polls.remove(path)
            return old
        self.pulse()  # original enrollment poll, before descriptor acquisition
        if self.owned_count >= self.MAX_DIRECTORIES:reject('NAMESPACE_DIRECTORY_BOUND')
        fd = os.open(path, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_NONBLOCK)
        self.owned[self.owned_count] = fd; self.owned_count += 1; self.acquiring = True
        before = os.fstat(fd); stamp = self.stamp(before)
        identity = self.identity_backend.persistent_fd(fd, path)
        if (not stat.S_ISDIR(before.st_mode) or self.stamp(path.lstat()) != stamp
                or self.stamp(os.fstat(fd)) != stamp):reject('NAMESPACE_DIRECTORY_CHANGED')
        names, charge = self.inventory(fd)
        aliases = {}
        for name, key in names.items():aliases.setdefault(key, []).append(name)
        if self.stamp(os.fstat(fd)) != stamp or self.stamp(path.lstat()) != stamp:
            reject('NAMESPACE_LIST_CHANGED')
        self.names_count += len(names); self.storage += charge
        item = (fd, stamp, identity, names, aliases)
        self.directories[path] = item
        self.acquiring = False
        if during_path:self.pending_enrollment_polls.add(path)
        return item

    def current_directory(self, path, *, during_path=False):
        item = self.directory(path, during_path=during_path); fd, stamp = item[:2]
        if fd not in self.owned:reject('NAMESPACE_DESCRIPTOR_OWNER')
        if self.stamp(os.fstat(fd)) != stamp or self.stamp(path.lstat()) != stamp:
            reject('NAMESPACE_CHANGED')
        return item

    def checked(self, path, *, exists=True):
        self.owner(); path = self.absolute(path); text = str(path)
        if len(path.parts) > self.MAX_DIRECTORIES:reject('NAMESPACE_DEPTH_BOUND')
        for parent, part, child in _lexical_prefixes(path.parts):
            # Original predicates stay fresh, at the original path-use edge.
            if parent.exists():
                aliases = self.current_directory(Path(parent), during_path=True)[4]
                if any(n != part for n in aliases.get(_name_key(part), ())):
                    reject('Case/Unicode path alias')
            if child.is_symlink():reject('Symlink ancestor')
            if child.exists() and not child.is_dir() and child != text:
                reject('Non-directory ancestor')
        if exists and not path.exists():reject('Required path missing')
        if path.resolve() != path:reject('Path alias')
        self.owner(); return path

    def root_tree(self, root):
        root = self.checked(root)
        if not root.is_dir() or root.resolve() != root:
            reject('Root must exist and have no symlink aliases')
        identity = (root.stat().st_dev, root.stat().st_ino)
        prior = self.roots.get(root)
        if prior is not None and prior != identity:reject('Root identity changed')
        self.roots[root] = identity
        tree = InstalledTree.__new__(InstalledTree); tree.root = root; tree.identity = identity
        self.checked(InstalledTree.path(tree, '.'), exists=False)
        if root.stat().st_uid != os.getuid():reject('Foreign root')
        return tree

    def current(self, *, final=False):
        # These are the TWO original polls at each current() site. Interior
        # scans change; neither poll moves after a member read or consumer.
        self.pulse()
        for path, item in self.directories.items():
            fd, stamp, identity, names, _ = self.current_directory(path)
            if final:
                observed, _ = self.inventory(fd)
                if (observed != names or self.stamp(os.fstat(fd)) != stamp
                        or self.stamp(path.lstat()) != stamp
                        or self.identity_backend.persistent_fd(fd, path) != identity):
                    reject('NAMESPACE_FINAL_CLOSURE')
                del observed  # no previous transient inventory overlaps the next scan
        if final:
            for path, stamp in self.leaves.items():
                if self.stamp(path.lstat()) != stamp:reject('NAMESPACE_MEMBER_CHANGED')
        self.pulse()

    def __enter__(self):
        if not self.supported():reject('NAMESPACE_UNSUPPORTED_OWNER')
        if _PACKAGE_ACQUISITION.get() is not None or self.token is not None or self.closed:
            reject('NAMESPACE_REENTRY')
        self.token = _PACKAGE_ACQUISITION.set(self)
        try:
            self.pulse()
            if self.root is not None:
                if len(self.root.parts) > self.MAX_DIRECTORIES:reject('NAMESPACE_ROOT_BOUND')
                for path in (*reversed(self.root.parents), self.root):self.directory(path)
                self.tree = self.root_tree(self.root)
            self.current()  # original entry-current pair after root observations
            return self
        except BaseException as primary:self.close(primary); raise

    @contextmanager
    def member(self, value, *, absolute=False):
        self.owner()
        if self.busy:reject('NAMESPACE_REENTRY')
        self.busy = True
        try:
            self.current()  # original before-member current, BOTH polls
            if self.members >= self.MAX_MEMBERS:reject('NAMESPACE_MEMBER_BOUND')
            self.members += 1
            if absolute:
                path = self.absolute(value)
                tree = self.root_tree(path.parent)
                path = InstalledTree.path(tree, path.name)
            else:
                if not isinstance(value, str) or len(value) > 4096:reject('NAMESPACE_MEMBER_BOUND')
                # Actual installed grammar before Path normalization.
                path = InstalledTree.path(self.tree, value)
                tree = self.tree
            path = self.checked(path, exists=False)
            if tree.root.stat().st_uid != os.getuid():reject('Foreign root')
            # A new index needed during path validation has an extra conservative
            # pre-open poll. Retain the original enrollment poll here as well,
            # after the original path/ownership predicates and before hashing.
            for parent in reversed(path.parents):self.directory(parent)
            before = self.stamp(path.lstat())
            if path in self.leaves:
                if self.leaves[path] != before:reject('NAMESPACE_DUPLICATE_CHANGED')
            else:
                size = len(str(path).encode('utf-8'))
                if self.name_bytes + size > self.MAX_NAME_BYTES:reject('NAMESPACE_PATH_BOUND')
                self.leaves[path] = before; self.name_bytes += size
            yield path
            self.owner()
            if self.stamp(path.lstat()) != before:reject('NAMESPACE_MEMBER_CHANGED')
            self.current()  # original after-member current, BOTH polls
        finally:self.busy = False

    def close(self, primary=None):
        if self.closed:return
        if os.getpid() != self.pid or threading.get_ident() != self.thread:
            reject('NAMESPACE_CLEANUP_OWNER_CHANGED')
        self.closed = True
        index = self.owned_count - 1
        while index >= 0:
            fd = self.owned[index]; self.owned[index] = None; index -= 1
            try:os.close(fd)
            except BaseException as error:
                self.close_errors[self.close_count] = error; self.close_count += 1
        self.directories.clear(); self.leaves.clear(); self.roots.clear(); self.pending_enrollment_polls.clear(); self.tree = None
        if self.token is not None:
            _PACKAGE_ACQUISITION.reset(self.token); self.token = None
        if self.close_count:
            target = primary if primary is not None else self.close_errors[0]
            F.retain_errors(target,self.close_errors,self.close_count,'namespace_close_errors','Namespace close: ')
            if primary is None:raise target

    def __exit__(self, kind, primary, tb):
        if primary is not None:self.close(primary); return False
        try:self.current(final=True)
        except BaseException as error:self.close(error); raise
        self.close(); return False

