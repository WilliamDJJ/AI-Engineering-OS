"""Explicit invocation-owned file inputs; never a verified-authority cache.

Values remain provisional until the enclosing context exits. Callers must close
before any wait, hook, write or independently entered operation. Only the exact
session-less Budget poll is supported. A new segment starts empty.
"""
from dataclasses import dataclass, replace
from types import MappingProxyType
from pathlib import Path
from collections import Counter
from concurrent.futures import CancelledError
import hashlib, os, resource, stat, time, threading, math
from . import fs_identity as F
from .health import CURRENT
from .local import Rejected
from .verification_namespace import _FreshNamespace


def synchronous_hash_error(error):
    # Control-flow, cancellation and allocation uncertainty are never deferred.
    return isinstance(error,Exception) and not isinstance(error,(Rejected,MemoryError,CancelledError,InterruptedError))


@dataclass(frozen=True)
class Request:
    path: str
    role: str
    position: str
    raw: bool = False
    limit: int = 64 * 1024 * 1024
    expected_digest: str | None = None
    expected_object: object = None
    deferred_hash: bool = False
    seconds: float | None = None


class Acquisition(_FreshNamespace):
    """A finite ordered request plan, with up to 32 shared held leaf objects.

    Nonshared leaves close after their physical read. Repeated paths hold their
    leaf through aggregate exit; a different root is always a different read.
    All leaves retain named metadata for aggregate exit, including uncached ones.
    """
    MAX_DIRECTORIES = 256
    MAX_SHARED = 32
    MAX_RAW = 1024 * 1024
    MAX_TOTAL_BYTES = 512 * 1024 * 1024
    MAX_RAW_TOTAL = 16 * 1024 * 1024

    def __init__(self, requests, *, attempt, budget, end=None):
        if not self.supported() or budget is not CURRENT.get():
            raise Rejected('ACQUISITION_BUDGET_REQUIRED')
        if type(attempt) is not str or not 1 <= len(attempt) <= 256:
            raise Rejected('ACQUISITION_ATTEMPT_REQUIRED')
        super().__init__(identity=F)
        self.attempt = attempt
        self.attempt_origin = attempt
        if end is not None and (type(end) not in (int,float) or not math.isfinite(end)):
            raise Rejected('ACQUISITION_FINITE_END_REQUIRED')
        self.end = min(budget.deadline, end if end is not None else budget.deadline)
        if self.end != budget.deadline:
            raise Rejected('ACQUISITION_USE_ACTUAL_SHORTER_BUDGET')
        if type(requests) not in (list,tuple) or not 1<=len(requests)<=self.MAX_MEMBERS:
            raise Rejected('ACQUISITION_MEMBER_BOUND')
        self.plan = tuple(replace(r,expected_object=MappingProxyType(dict(r.expected_object))) if type(r) is Request and isinstance(r.expected_object,dict) else r for r in requests)
        self.plan_origin=self.plan
        if not 1 <= len(self.plan) <= self.MAX_MEMBERS:
            raise Rejected('ACQUISITION_MEMBER_BOUND')
        self.cursor = 0
        self.member_end = None
        self.records = {}
        self.leaf_fds = {}
        # One slot per possible shared leaf plus the transient streaming leaf.
        self.leaf_owned = [None]*(self.MAX_SHARED+1)
        self.leaf_paths = [None]*(self.MAX_SHARED+1)
        self.leaf_close_errors = [None]*(self.MAX_SHARED+2)
        self.leaf_close_count = 0
        self.hash_errors = []
        self.metrics = {'physical_reads':0,'bytes':0,'logical_consumes':0,'shared_reads':0,'leaf_close_attempts':0}
        self.paths = []
        sizes = {}; directories = set(); raw_paths = set()
        for r in self.plan:
            if (type(r) is not Request or type(r.raw) is not bool or type(r.role) is not str or
                    not 1<=len(r.role)<=256 or type(r.position) is not str or not 1<=len(r.position)<=8192):
                raise Rejected('ACQUISITION_REQUEST_REQUIRED')
            if r.seconds is not None and (type(r.seconds) not in (int,float) or not math.isfinite(r.seconds) or r.seconds<=0):raise Rejected('ACQUISITION_LOCAL_END')
            p = self.absolute(r.path)
            if type(r.limit) is not int or not 0 <= r.limit <= 64*1024*1024 or r.raw and r.limit > self.MAX_RAW:
                raise Rejected('ACQUISITION_FILE_BOUND')
            if r.expected_digest is not None and (type(r.expected_digest) is not str or len(r.expected_digest)!=64 or set(r.expected_digest)-set('0123456789abcdef')):
                raise Rejected('ACQUISITION_DIGEST_SHAPE')
            # Planning observes sizes only. No bytes or authority are moved out
            # of the invocation; each open rechecks these exact limits/stamps.
            st=p.lstat()
            if not stat.S_ISREG(st.st_mode) or F.unsafe(st) or not 0 <= st.st_size <= r.limit:
                raise Rejected('ACQUISITION_PLANNED_FILE_BOUND')
            sizes[p]=st.st_size
            directories.update(p.parents)
            self.paths.append(p)
            if r.raw:raw_paths.add(p)
        self.counts = Counter(self.paths)
        self.raw_paths = raw_paths
        self.planned_bytes = sum(sizes[p] for p in self.paths)
        self.planned_sizes = sizes
        self.shared_paths=set([p for p,n in self.counts.items() if n>1][:self.MAX_SHARED])
        shared=len(self.shared_paths)
        if (len(directories)>self.MAX_DIRECTORIES or shared>self.MAX_SHARED or
                self.planned_bytes>self.MAX_TOTAL_BYTES or sum(sizes[p] for p in raw_paths)>self.MAX_RAW_TOTAL):
            raise Rejected('ACQUISITION_RESOURCE_BOUND')
        # Reserve the exact plan's maximum simultaneous owned descriptors,
        # including one transient leaf and scandir, before the first open.
        self.required_fds = len(directories)+shared+2
        soft,_=resource.getrlimit(resource.RLIMIT_NOFILE)
        used=0
        with os.scandir('/dev/fd') as descriptors:
            for _ in descriptors:
                used+=1
                if used>4096:raise Rejected('ACQUISITION_FD_INVENTORY_BOUND')
        if soft!=resource.RLIM_INFINITY and used+self.required_fds+32>soft:
            raise Rejected('ACQUISITION_FD_RESERVE')

    def owner(self):
        super().owner()
        if self.member_end is not None and time.monotonic()>=self.member_end:raise Rejected('OBJECT_HASH_DEADLINE')
        if self.attempt!=self.attempt_origin or self.budget.deadline>self.end or self.plan is not self.plan_origin:
            raise Rejected('ACQUISITION_ATTEMPT_OR_END_CHANGED')

    def _check_leaf(self,path,fd,stamp,identity):
        self.pulse()
        if (self.stamp(os.fstat(fd))!=stamp or self.stamp(path.lstat())!=stamp or
                F.persistent_fd(fd,path)!=identity):
            raise Rejected('ACQUISITION_HELD_OBJECT_CHANGED')
        self.pulse()

    def _physical(self,path,r):
        parent=self.current_directory(path.parent)[0]
        slot=self.leaf_owned.index(None)
        fd=os.open(path.name,os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK,dir_fd=parent)
        self.leaf_owned[slot]=fd;self.leaf_paths[slot]=path
        self.leaf_fds[path]=fd  # slot owns the fd before fallible dict/observation
        before=os.fstat(fd);stamp=self.stamp(before)
        if not stat.S_ISREG(before.st_mode) or F.unsafe(before) or before.st_size!=self.planned_sizes[path]:
            raise Rejected('ACQUISITION_OPEN_CHANGED')
        identity=F.persistent_fd(fd,path)
        self._check_leaf(path,fd,stamp,identity)
        chunks=[] if path in self.raw_paths else None
        error=None;hasher=None;size=0
        try:hasher=hashlib.sha256()
        except BaseException as e:
            if not r.deferred_hash or not synchronous_hash_error(e):raise
            error=e;self.hash_errors.append(e)
        while True:
            self.pulse();block=os.read(fd,min(262144,r.limit+1-size));self.pulse()
            if not block:break
            size+=len(block)
            if size>r.limit:raise Rejected('ACQUISITION_READ_BOUND')
            if chunks is not None:chunks.append(block)
            if error is None:
                try:hasher.update(block)
                except BaseException as e:
                    if not r.deferred_hash or not synchronous_hash_error(e):raise
                    error=e;self.hash_errors.append(e)
        if size!=before.st_size:raise Rejected('ACQUISITION_SIZE_CHANGED')
        self._check_leaf(path,fd,stamp,identity)
        value={'raw':b''.join(chunks) if chunks is not None else None,
               'identity':identity,'stamp':stamp,'digest':None,'hash_error':error}
        if error is None:
            try:value['digest']=hasher.hexdigest()
            except BaseException as e:
                if not r.deferred_hash or not synchronous_hash_error(e):raise
                value['hash_error']=e;self.hash_errors.append(e)
        self.metrics['physical_reads']+=1;self.metrics['bytes']+=size
        if path in self.shared_paths:self.records[path]=value
        else:self._close_leaf(path)
        return value

    def _close_leaf(self,path):
        slot=self.leaf_paths.index(path);fd=self.leaf_owned[slot]
        self.leaf_owned[slot]=None;self.leaf_paths[slot]=None
        self.leaf_fds.pop(path,None)
        self.metrics['leaf_close_attempts']+=1
        os.close(fd)  # ambiguous close is never retried

    def consume(self, *, role, position):
        self.owner()
        if self.cursor>=len(self.plan):raise Rejected('ACQUISITION_UNPLANNED_CONSUME')
        r=self.plan[self.cursor];path=self.paths[self.cursor]
        if (r.role,r.position)!=(role,position):raise Rejected('ACQUISITION_ROLE_ORDER')
        self.member_end=None if r.seconds is None else min(self.budget.deadline,time.monotonic()+r.seconds)
        with self.member(path,absolute=True):
            value=self.records.get(path)
            if value is None:value=self._physical(path,r)
            else:
                self._check_leaf(path,self.leaf_fds[path],value['stamp'],value['identity'])
                self.metrics['shared_reads']+=1
            if r.expected_object is not None and value['identity']!=r.expected_object:
                raise Rejected('ACQUISITION_ROLE_OBJECT')
            if value['hash_error'] is None and r.expected_digest is not None and value['digest']!=r.expected_digest:
                raise Rejected('ACQUISITION_ROLE_DIGEST')
            result=(value['raw'] if r.raw else value['digest'],value['identity'])
            self.pulse()
        self.member_end=None
        self.cursor+=1;self.metrics['logical_consumes']+=1
        return result

    def current(self, *, final=False):
        super().current(final=final)
        if final:
            if self.cursor!=len(self.plan):raise Rejected('ACQUISITION_INCOMPLETE_PLAN')
            for path,value in self.records.items():
                self._check_leaf(path,self.leaf_fds[path],value['stamp'],value['identity'])

    def close(self, primary=None):
        if self.closed:return
        if (os.getpid(),threading.get_ident())!=(self.pid,self.thread):raise Rejected('ACQUISITION_CLEANUP_OWNER')
        error=primary
        # No formatting, error attachment or dynamic ownership snapshot here.
        # The finite preallocated slots drive every attempt exactly once.
        for index in range(len(self.leaf_owned)):
            if self.leaf_owned[index] is None:continue
            path=self.leaf_paths[index]
            try:self._close_leaf(path)
            except BaseException as secondary:
                self.leaf_close_errors[self.leaf_close_count]=secondary;self.leaf_close_count+=1
                if error is None:error=secondary
            finally:
                # An injected/ambiguous close must never be retried as ownership.
                self.leaf_owned[index]=None;self.leaf_paths[index]=None
        try:
            super().close(error)
        except BaseException as secondary:
            if error is None:error=secondary
            elif secondary is not error:
                self.leaf_close_errors[self.leaf_close_count]=secondary;self.leaf_close_count+=1
        finally:
            self.leaf_fds.clear();self.records.clear()
        if self.leaf_close_count:
            F.retain_errors(error,self.leaf_close_errors,self.leaf_close_count,
                            'acquisition_close_errors','Acquisition close: ')
        if primary is None and error is not None:raise error

    def __exit__(self,kind,primary,tb):
        try:
            result=super().__exit__(kind,primary,tb)
            if primary is None:
                if CURRENT.get() is not self.budget or self.budget.deadline>self.end:
                    raise Rejected('ACQUISITION_RETURN_OWNER')
                self.budget.poll()
                if self.hash_errors:raise self.hash_errors[0]
            elif self.hash_errors:
                F.retain_errors(primary,self.hash_errors,len(self.hash_errors),
                                'acquisition_hash_errors','Deferred hash: ')
            return result
        except BaseException as error:
            if self.hash_errors:
                F.retain_errors(error,self.hash_errors,len(self.hash_errors),
                                'acquisition_hash_errors','Deferred hash: ')
            raise


def request(path, role, *, raw=False, limit=None, expected_digest=None, expected_object=None, deferred_hash=False, seconds=None):
    return Request(str(path),role,role+':'+str(path),raw,
                   (Acquisition.MAX_RAW if raw else 64*1024*1024) if limit is None else limit,
                   expected_digest,expected_object,deferred_hash,seconds)


def read(acquisition,path,role,*,raw=False):
    """Consume the next declared role without reducing it to a path-only lookup."""
    if type(acquisition) is not Acquisition:raise Rejected('ACQUISITION_FOREIGN_CAPABILITY')
    r=acquisition.plan[acquisition.cursor] if acquisition.cursor<len(acquisition.plan) else None
    if r is None or (r.path,r.raw)!=(str(path),raw):raise Rejected('ACQUISITION_FORM_OR_PATH')
    return acquisition.consume(role=role,position=role+':'+str(path))[0]


def segment(requests, *, attempt):
    return Acquisition(requests,attempt=attempt,budget=CURRENT.get())


def bounded_walk(root, *, excluded=()):
    """Finite planning/inventory only; never returns verified file bytes."""
    from .health import deadline_poll
    root=F.canonical(root);stack=[root];directories=entries=storage=0
    while stack:
        deadline_poll();path=stack.pop();directories+=1
        if directories>Acquisition.MAX_DIRECTORIES:raise Rejected('ACQUISITION_WALK_DIRECTORIES')
        before=_FreshNamespace.stamp(path.lstat());subdirs=[];names=[]
        with os.scandir(path) as iterator:
            for entry in iterator:
                deadline_poll();entries+=1;storage+=512+16*len(entry.name)
                if entries>_FreshNamespace.MAX_NAMES or storage>_FreshNamespace.MAX_STORAGE:
                    raise Rejected('ACQUISITION_WALK_NAMES')
                if entry.is_dir(follow_symlinks=False):
                    if entry.name not in excluded:subdirs.append(entry.name)
                else:names.append(entry.name)
        if _FreshNamespace.stamp(path.lstat())!=before:raise Rejected('ACQUISITION_WALK_CHANGED')
        subdirs.sort();names.sort()
        yield path,subdirs,names
        stack.extend(path/name for name in reversed(subdirs))
