"""SQLite journal for the new domain; no import, scan or automatic reset path."""
from __future__ import annotations
import os
import sqlite3
import stat
import time
from contextlib import closing
from .local import Rejected, now, strict_json
from .domain import remote_id
from .fs_identity import runtime as identity,persistent,opened
from .protocol.rendering import canonical_json_bytes, content_sha256
from .protocol.state_machine import Action, RequestState, assert_transition

SCHEMA = '''
CREATE TABLE meta(key TEXT PRIMARY KEY,value TEXT NOT NULL);
CREATE TABLE projects(key TEXT PRIMARY KEY, data TEXT NOT NULL, project_id TEXT UNIQUE, resource_id TEXT UNIQUE);
CREATE TABLE requests(id TEXT PRIMARY KEY, data TEXT NOT NULL, phase TEXT NOT NULL, issue_id TEXT UNIQUE, receipt TEXT, handoff TEXT);
CREATE TABLE effects(key TEXT PRIMARY KEY, kind TEXT NOT NULL, target TEXT NOT NULL, disposition TEXT NOT NULL, response TEXT);
CREATE TABLE events(seq INTEGER PRIMARY KEY, at TEXT NOT NULL, kind TEXT NOT NULL, key TEXT NOT NULL, data TEXT NOT NULL);
'''

def encode(data):
    return canonical_json_bytes(data).decode('utf-8')


def decode(data):
    return strict_json(data.encode('utf-8'))


def _verify_effect_snapshot(path, state_fd, file_identity, domain_digest, end):
    """Check one committed cut while the active store retains its original descriptor."""
    from .health import deadline_poll

    def observe():
        held = os.fstat(state_fd)
        named = path.lstat()
        if (held.st_dev, held.st_ino) != (named.st_dev, named.st_ino) or [held.st_dev, held.st_ino] != file_identity:
            raise Rejected('Store replaced before effect')
        try:
            os.lstat(str(path) + '-journal')
        except FileNotFoundError:
            pass
        else:
            raise Rejected('Rollback journal requires reconciliation before an effect')
        stamps = []
        for suffix in ('', '-wal', '-shm'):
            try:
                entry = named if not suffix else os.lstat(str(path) + suffix)
            except FileNotFoundError:
                stamps.append(None)
                continue
            if not stat.S_ISREG(entry.st_mode) or entry.st_nlink != 1 or entry.st_uid != os.getuid() or entry.st_mode & 0o077:
                raise Rejected('Unsafe store object before effect')
            stamp = (entry.st_dev, entry.st_ino, entry.st_mode)
            # SQLite owns the shared index and its transient reader slots.
            if suffix != '-shm':
                stamp += (entry.st_size, entry.st_mtime_ns, entry.st_ctime_ns)
            stamps.append(stamp)
        return stamps

    before = observe()
    header = os.pread(state_fd, 20, 0)
    if len(header) != 20 or header[:16] != b'SQLite format 3\0':
        raise Rejected('Invalid database header before effect')
    if (before[1] is None) != (before[2] is None):
        raise Rejected('Incomplete WAL observation before effect')
    rollback_format, wal_format = b'\x01\x01', b'\x02\x02'
    journal_format = header[18:20]
    if journal_format not in (rollback_format, wal_format) or (journal_format == rollback_format and before[1] is not None):
        raise Rejected('Database header and journal state disagree')
    uri = path.as_uri() + '?mode=ro&cache=private'
    if journal_format == wal_format and before[1] is None:
        # Fully checkpointed WAL databases retain format 2 after close.
        # There are no WAL frames or shared index to read. Use a new pager
        # for this cut only, then recheck the exact main file and sidecars.
        # This branch cannot create files or ignore an observed WAL.
        uri += '&immutable=1'
    with closing(sqlite3.connect(uri, uri=True, timeout=0)) as live:
        live.set_progress_handler(lambda: int(time.monotonic() >= end), 100)
        with closing(live.cursor()) as cursor:
            cursor.execute('PRAGMA query_only=ON')
            cursor.execute('BEGIN')
            if cursor.execute('PRAGMA integrity_check(1)').fetchall() != [('ok',)]:
                raise Rejected('Corrupt database before effect')
            metadata = cursor.execute('SELECT key,value FROM meta ORDER BY key LIMIT 3').fetchall()
            if metadata != [('domain_digest', domain_digest), ('schema','1')]:
                raise Rejected('Store metadata changed before effect')
    if observe() != before:
        raise Rejected('Store changed during effect admission')
    deadline_poll()
    if time.monotonic() >= end:
        raise Rejected('Store integrity check deadline exceeded')


class Store:
    def __init__(self, domain, *, create=False):
        self.domain = domain
        read_only = domain.read_only
        if create and read_only:raise Rejected("Read view cannot create state")
        path = domain.tree.path('state.sqlite3')
        if create:
            fd = os.open(path, os.O_CREAT | os.O_EXCL | os.O_WRONLY | os.O_NOFOLLOW, 0o600)
            os.close(fd)
        self.db=None
        self._state_fd=None
        try:
            with opened(path) as pinned:
                self.file_identity=[os.fstat(pinned).st_dev,os.fstat(pinned).st_ino]
                self.persistent_identity=domain.deployment.identity(path)
                if domain.admission and domain.admission.config.get('identity_contract'):
                    expected=domain.admission.config['identity_contract']['objects'][str(path)]['persistent']
                    if self.persistent_identity!=expected:raise Rejected('Persistent store replaced')
                self.check_identity()
                self.db = sqlite3.connect(path.as_uri() + ('?mode=ro' if read_only else '?mode=rw'), uri=True, timeout=2 if read_only else 5)
                self.check_identity()
                self._state_fd = os.dup(pinned)
        except BaseException:
            self.close()
            raise
        try:
            self.db.row_factory = sqlite3.Row
            if read_only:
                deadline=time.monotonic()+20
                self.db.set_progress_handler(lambda:int(time.monotonic()>deadline),1000)
                self.db.execute("PRAGMA query_only=ON")
                self.db.execute("BEGIN")
                # Snapshot only under a bounded SQLite read transaction. A live
                # DELETE-journal reader must not span provider/member waits.
                # This private memory image is a view, never an effect owner.
                live=self.db;snapshot=None
                try:
                    with closing(live.cursor()) as cursor:
                        size=cursor.execute('PRAGMA page_count').fetchone()[0]*cursor.execute('PRAGMA page_size').fetchone()[0]
                    if size>64*1024*1024:raise Rejected('Read snapshot exceeds 64 MiB bound')
                    snapshot=sqlite3.connect(':memory:')
                    def progress(status,remaining,total):
                        if time.monotonic()>deadline:raise Rejected('Read snapshot deadline exceeded')
                    live.backup(snapshot,pages=64,progress=progress,sleep=0.01)
                    self.check_identity()
                    snapshot.row_factory=sqlite3.Row
                    snapshot.execute('PRAGMA query_only=ON')
                    snapshot.set_progress_handler(lambda:int(time.monotonic()>deadline),1000)
                except BaseException:
                    if snapshot is not None:snapshot.close()
                    raise
                finally:
                    live.close()
                self.db=snapshot
                self.snapshot_at=now()
            with closing(self.db.cursor()) as cursor:
                cursor.execute('PRAGMA foreign_keys=ON')
                if create:cursor.execute('PRAGMA journal_mode=DELETE')
                if not read_only:cursor.execute('PRAGMA synchronous=FULL')
                if create:
                    cursor.executescript(SCHEMA)
                    with self.db:
                        cursor.executemany('INSERT INTO meta VALUES (?,?)',
                                           [('schema','1'), ('domain_digest', domain.digest)])
                    domain.tree.sync_dir(path.parent)
                if cursor.execute('PRAGMA integrity_check').fetchone()[0] != 'ok':
                    raise Rejected('Store integrity failure')
                if dict(cursor.execute('SELECT key,value FROM meta')) != {'schema':'1','domain_digest':domain.digest}:
                    raise Rejected('Store metadata mismatch')
        except BaseException:
            self.close()
            raise

    def check_identity(self):
        tree = self.domain.tree
        if identity(tree.path('state.sqlite3')) != self.file_identity or self.domain.deployment.identity(tree.path('state.sqlite3'))!=self.persistent_identity:
            raise Rejected('Store replaced')
        # SQLite owns legal journal/WAL/SHM lifecycle. Reject unsafe present objects.
        for suffix in ('', '-journal', '-wal', '-shm'):
            path = tree.path('state.sqlite3' + suffix)
            if path.exists():
                st = path.stat()
                if st.st_nlink != 1 or st.st_uid != os.getuid() or st.st_mode & 0o077:
                    raise Rejected('Unsafe store permissions/links')


    def check_effect_database(self):
        """Read the current committed database with a new private SQLite pager."""
        from .health import CURRENT, deadline_poll
        deadline_poll()
        end = time.monotonic() + 2
        active = CURRENT.get()
        if active is not None:
            end = min(end, active.deadline)
        if self._state_fd is None or (not self.domain.read_only and self.db.in_transaction):
            raise Rejected('Effect requires an open, committed store')
        path = self.domain.tree.root / 'state.sqlite3'

        _verify_effect_snapshot(path, self._state_fd, self.file_identity, self.domain.digest, end)

    def close(self):
        state_fd, self._state_fd = self._state_fd, None
        try:
            if self.db is not None:
                self.db.close()
        finally:
            if state_fd is not None:
                os.close(state_fd)

    def check_read_admission(self):
        # Snapshot rows describe one observed cut. They must never hide a newer
        # committed admission while an external read was in flight. This short
        # independent query closes before returning to any external caller.
        if not self.domain.read_only:return
        path=self.domain.tree.path('state.sqlite3')
        with closing(sqlite3.connect(path.as_uri()+'?mode=ro',uri=True,timeout=2)) as live:
            live.execute('PRAGMA query_only=ON')
            deadline=time.monotonic()+2
            live.set_progress_handler(lambda:int(time.monotonic()>deadline),1000)
            def rows(db):
                with closing(db.cursor()) as cur:
                    if getattr(self.domain.admission,'consumer_binding',None) is not None:
                        tables={'meta':'key','projects':'key','requests':'id','effects':'key',
                                'events':'seq','admission_revisions':'revision'}
                        present={r[0] for r in cur.execute("SELECT name FROM sqlite_master WHERE type='table'")}
                        if present!=set(tables):raise Rejected('Predecessor read table schema changed')
                        result={}
                        for table,order in tables.items():
                            values=[tuple(r) for r in cur.execute('SELECT * FROM '+table+' ORDER BY '+order+' LIMIT 10001')]
                            if len(values)>10000:raise Rejected('Predecessor live read bound exceeded')
                            result[table]=values
                        return result
                    if not cur.execute("SELECT 1 FROM sqlite_master WHERE name='admission_revisions'").fetchone():return None
                    return [tuple(r) for r in cur.execute('SELECT * FROM admission_revisions ORDER BY revision LIMIT 10001')]
            current=rows(live);observed=rows(self.db)
            if current!=observed or (current is not None and len(current)>10000):raise Rejected('Admission changed during read view')
        self.check_identity()

    def event(self, kind, key, data):
        self.domain.require_writer()
        self.db.execute('INSERT INTO events(at,kind,key,data) VALUES (?,?,?,?)',
                        (now(), kind, key, encode(data)))

    def blob(self, raw):
        self.domain.require_writer()
        digest = content_sha256(raw)
        self.domain.tree.write('artifacts/' + digest, raw)
        self.read_blob(digest)
        return digest

    def read_blob(self, digest):
        if not isinstance(digest, str) or len(digest) != 64 or any(c not in '0123456789abcdef' for c in digest):
            raise Rejected('Invalid blob identity')
        raw = self.domain.tree.read('artifacts/' + digest)
        if content_sha256(raw) != digest:
            raise Rejected('Committed bytes changed')
        return raw

    def reserve_project(self, key, data):
        if self.domain.read_only:self.domain.require_writer()
        self.domain.check()
        if self.domain.admission:
            self.domain.admission.check_project(key,data)
        existing = self.project(key, required=False)
        if existing:
            if existing['data'] != data:
                raise Rejected('Project reservation changed')
            return existing
        # Root collision keys are normalized at the admission boundary.
        for row in self.db.execute('SELECT data FROM projects'):
            if decode(row[0])['destination_key'] == data['destination_key']:
                raise Rejected('Destination already reserved')
        with self.db:
            self.db.execute('INSERT INTO projects(key,data) VALUES (?,?)', (key, encode(data)))
            self.event('PROJECT_RESERVED', key, data)
        return self.project(key)

    def project(self, key, *, required=True):
        row = self.db.execute('SELECT * FROM projects WHERE key=?',(key,)).fetchone()
        if not row:
            if required:
                raise Rejected('Unregistered project')
            return None
        result = dict(row)
        result['data'] = decode(result['data'])
        return result

    def bind_project(self, key, *, project_id=None, resource_id=None):
        if self.domain.read_only:self.domain.require_writer()
        self.domain.check()
        row = self.project(key)
        for field, value in [('project_id',project_id), ('resource_id',resource_id)]:
            if value is None:
                continue
            remote_id(value,self.domain.deployment)
            if self.domain.admission:
                self.domain.admission.check_binding(self,key,field,value)
            if row[field] not in (None,value):
                raise Rejected('Remote binding changed')
            with self.db:
                self.db.execute(f'UPDATE projects SET {field}=? WHERE key=?',(value,key))
                self.event('BIND_' + field.upper(), key, {'id':value})

    def admit_request(self, key, data):
        if self.domain.read_only:self.domain.require_writer()
        self.domain.check()
        if self.domain.admission:
            self.domain.admission.check_request(self,key,data)
        row = self.request(key, required=False)
        if row:
            if row['data'] != data:
                raise Rejected('Request identity reused with changed bytes/authority')
            return row
        with self.db:
            self.db.execute('INSERT INTO requests(id,data,phase) VALUES (?,?,?)',
                            (key,encode(data),'DISCOVERED'))
            self.event('REQUEST_ADMITTED',key,data)
        return self.request(key)

    def request(self, key, *, required=True):
        row = self.db.execute('SELECT * FROM requests WHERE id=?',(key,)).fetchone()
        if row is None:
            if required:
                raise Rejected('Unregistered request')
            return None
        result = dict(row)
        for field in ('data','receipt','handoff'):
            if result[field] is not None:
                result[field] = decode(result[field])
        return result

    def transition(self, key, target):
        if self.domain.read_only:self.domain.require_writer()
        self.domain.check()
        row = self.request(key)
        assert_transition(Action.PUBLISH_TO_PLANNING,RequestState(row['phase']),RequestState(target))
        with self.db:
            self.db.execute('UPDATE requests SET phase=? WHERE id=?',(target,key))
            self.event('TRANSITION',key,{'from':row['phase'],'to':target})

    def bind_issue(self, key, issue_id):
        if self.domain.read_only:self.domain.require_writer()
        self.domain.check()
        remote_id(issue_id,self.domain.deployment)
        row = self.request(key)
        if row['issue_id'] not in (None,issue_id):
            raise Rejected('Issue identity changed')
        with self.db:
            self.db.execute('UPDATE requests SET issue_id=? WHERE id=?',(issue_id,key))
            self.event('ISSUE_BOUND',key,{'id':issue_id})

    def effect(self, key):
        row = self.db.execute('SELECT * FROM effects WHERE key=?',(key,)).fetchone()
        if row is None:
            return None
        result = dict(row)
        result['target'] = decode(result['target'])
        if result['response'] is not None:
            result['response'] = decode(result['response'])
        return result

    def intent(self, key, kind, target):
        if self.domain.read_only:self.domain.require_writer()
        self.domain.check()
        row = self.effect(key)
        if row:
            if row['kind'] != kind or row['target'] != target:
                raise Rejected('Operation key reused')
            return False
        with self.db:
            # Intent is uncertain even if death occurs immediately before spawn.
            self.db.execute('INSERT INTO effects VALUES (?,?,?,?,NULL)',
                            (key,kind,encode(target),'OUTCOME_UNKNOWN'))
            self.event('INTENT',key,{'kind':kind,'target':target})
        return True

    def response(self, key, response):
        if self.domain.read_only:self.domain.require_writer()
        self.domain.check()
        row = self.effect(key)
        if not row or row['disposition'] == 'QUARANTINED':
            raise Rejected('Missing or quarantined intent')
        if row['response'] is not None and row['response'] != response:
            raise Rejected('Conflicting saved response')
        # Persist before any fallible semantic validation.
        with self.db:
            self.db.execute('UPDATE effects SET response=? WHERE key=?',(encode(response),key))
            self.event('RESPONSE',key,response)

    def disposition(self, key, disposition, evidence):
        if self.domain.read_only:self.domain.require_writer()
        self.domain.check()
        if disposition not in ('COMMITTED','QUARANTINED','OUTCOME_UNKNOWN') or not self.effect(key):
            raise Rejected('Invalid disposition')
        with self.db:
            self.db.execute('UPDATE effects SET disposition=? WHERE key=?',(disposition,key))
            self.event(disposition,key,evidence)

    def commit_projection(self, request_id, kind, value):
        if self.domain.read_only:self.domain.require_writer()
        self.domain.check()
        if kind not in ('receipt','handoff'):
            raise Rejected('Invalid projection')
        self.read_blob(value['sha256'])
        with self.db:
            if kind == 'receipt':
                # A crash can leave the receipt committed while its request is
                # still at LOCAL_COMMIT_INTENT. Only the first binding is an event.
                with closing(self.db.execute(
                    'UPDATE requests SET receipt=? WHERE id=? AND receipt IS NULL',
                    (encode(value), request_id),
                )) as cursor:
                    bound = cursor.rowcount
                if bound == 0:
                    if self.request(request_id)['receipt'] != value:
                        raise Rejected('Publication receipt already bound to different content')
                    return
            else:
                self.db.execute('UPDATE requests SET handoff=? WHERE id=?', (encode(value), request_id))
            self.event('COMMIT_' + kind.upper(), request_id, value)
