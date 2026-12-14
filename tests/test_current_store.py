"""Effect admission checks current committed SQLite bytes in an isolated mock workspace."""
import contextlib
import os
from pathlib import Path
import sqlite3
import shutil
import time
import tempfile
import unittest
from unittest.mock import patch

from bridge.mac_local.store import _verify_effect_snapshot
from bridge.mac_local.health import Budget, CURRENT, HealthFailure
from bridge.mac_local.local import Rejected
from bridge.mac_local.mock import MockWorkspace


class CurrentStore(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        root = Path(temp.name).resolve() / 'business'
        MockWorkspace.create(root)
        self.workspace = MockWorkspace(root)
        self.addCleanup(self.workspace.close)
        self.store = self.workspace.domain.store
        self.path = root / 'domain' / 'state.sqlite3'

    def damage(self, offset, octets):
        identity = self.path.stat()
        with self.path.open('r+b') as stream:
            stream.seek(offset)
            stream.write(octets)
            stream.flush()
            os.fsync(stream.fileno())
        self.assertEqual(self.path.stat().st_ino, identity.st_ino)
        return self.path.read_bytes()

    def assert_blocked(self, operation, damaged):
        before = self.workspace.transport.read()
        calls = len(self.workspace.transport.calls)
        with self.assertRaises((Rejected, sqlite3.DatabaseError)):
            operation()
        self.assertEqual(self.path.read_bytes(), damaged)
        self.assertEqual(self.workspace.transport.read(), before)
        self.assertEqual(len(self.workspace.transport.calls), calls)

    def test_workflow_refuses_header_damage_under_an_open_writer(self):
        self.assert_blocked(self.workspace.workflow.before_effect, self.damage(0, b'BROKEN_SQLITE_DB!'))

    def test_provider_read_refuses_header_damage_before_transport(self):
        self.assert_blocked(lambda: self.workspace.provider._call(['project','list']),
                            self.damage(0, b'BROKEN_SQLITE_DB!'))

    def test_provider_mutation_refuses_a_damaged_table_page_before_claim(self):
        page = self.store.db.execute("SELECT rootpage FROM sqlite_master WHERE name='events'").fetchone()[0]
        size = self.store.db.execute('PRAGMA page_size').fetchone()[0]
        self.assertGreater(page, 1)
        damaged = self.damage((page - 1) * size, b'\x01')
        self.assertEqual(damaged[:16], b'SQLite format 3\0')
        with patch('bridge.mac_local.conversation.provider_scope', side_effect=AssertionError('claim reached')):
            self.assert_blocked(lambda: self.workspace.provider._call(['issue','create']), damaged)

    def test_wal_observes_latest_committed_metadata_without_checkpointing(self):
        db = self.store.db
        self.assertEqual(db.execute('PRAGMA journal_mode=WAL').fetchone()[0], 'wal')
        db.execute('PRAGMA wal_autocheckpoint=0').close()
        with db:
            db.execute("INSERT INTO events(at,kind,key,data) VALUES ('t','t','t','{}')")
        wal = Path(str(self.path) + '-wal')
        main = self.path.read_bytes()
        first_wal = wal.read_bytes()
        self.workspace.workflow.before_effect()
        self.assertEqual(wal.read_bytes(), first_wal)
        with db:
            db.execute("UPDATE meta SET value='foreign' WHERE key='domain_digest'")
        second_wal = wal.read_bytes()
        self.assertNotEqual(first_wal, second_wal)
        self.assertEqual(self.path.read_bytes(), main)
        self.assert_blocked(lambda: self.workspace.provider._call(['project','list']), main)
        self.assertEqual(wal.read_bytes(), second_wal)

    def test_complete_checkpointed_wal_without_sidecars_remains_readable(self):
        # Apple SQLite may retain empty sidecars after its last writer closes.
        # Build a complete backup, flush every WAL frame, and copy only the
        # closed, checkpointed main image into an empty fixture directory.
        work = self.path.parent.parent
        seed = work / 'checkpoint-source.sqlite3'
        with contextlib.closing(sqlite3.connect(seed)) as writer:
            self.store.db.backup(writer)
            self.assertEqual(writer.execute('PRAGMA journal_mode=WAL').fetchone()[0], 'wal')
            with writer:
                writer.execute("INSERT INTO events(at,kind,key,data) VALUES ('t','checkpointed','t','{}')")
            self.assertEqual(writer.execute('PRAGMA wal_checkpoint(TRUNCATE)').fetchone(), (0,0,0))
            self.assertEqual(writer.execute('PRAGMA integrity_check').fetchall(), [('ok',)])
        seed_wal = Path(str(seed) + '-wal')
        self.assertTrue(not seed_wal.exists() or seed_wal.stat().st_size == 0)
        bare = work / 'closed-checkpoint'
        bare.mkdir(mode=0o700)
        main = bare / 'state.sqlite3'
        shutil.copyfile(seed, main)
        main.chmod(0o600)
        before = main.read_bytes()
        self.assertEqual(before, seed.read_bytes())
        self.assertEqual(before[18:20], bytes((2,2)))
        with contextlib.closing(sqlite3.connect(main.as_uri() + '?mode=ro&immutable=1', uri=True)) as audit:
            self.assertEqual(audit.execute("SELECT count(*) FROM events WHERE kind='checkpointed'").fetchone(), (1,))
        self.assertEqual(set(bare.iterdir()), {main})
        with main.open('rb') as pinned:
            st = os.fstat(pinned.fileno())
            _verify_effect_snapshot(main, pinned.fileno(), [st.st_dev,st.st_ino],
                                    self.workspace.domain.digest, time.monotonic()+2)
        self.assertEqual(main.read_bytes(), before)
        self.assertEqual(set(bare.iterdir()), {main})

    def test_changed_store_from_effect_guard_rejected_at_last_workflow_gate(self):
        self.workspace.domain.effect_guard = lambda: self.damage(0, b'BROKEN_SQLITE_DB!')
        with self.assertRaisesRegex(Rejected, 'database header'):
            self.workspace.workflow.before_effect()
        self.assertEqual(self.workspace.transport.calls, [])

    def test_provider_dispatch_guard_precedes_database_and_invocation_claim(self):
        @contextlib.contextmanager
        def dispatch():
            self.damage(0, b'BROKEN_SQLITE_DB!')
            yield
        self.workspace.domain.control_dispatch = dispatch
        with patch('bridge.mac_local.conversation.provider_scope', side_effect=AssertionError('claim reached')):
            with self.assertRaisesRegex(Rejected, 'database header'):
                self.workspace.provider._call(['issue','create'])
        self.assertEqual(self.workspace.transport.calls, [])

    def test_journal_observation_error_fails_closed_before_sqlite_open(self):
        lstat = os.lstat
        def inaccessible(path, *args, **kwargs):
            if str(path) == str(self.path) + '-journal':
                raise PermissionError('isolated journal access')
            return lstat(path, *args, **kwargs)
        with patch.object(os, 'lstat', side_effect=inaccessible), patch.object(sqlite3, 'connect', side_effect=AssertionError('opened database')):
            with self.assertRaises(PermissionError):
                self.store.check_effect_database()

    def test_uncommitted_transaction_remains_owned_and_is_never_recovered(self):
        db = self.store.db
        db.execute("INSERT INTO events(at,kind,key,data) VALUES ('t','uncommitted','t','{}')")
        try:
            self.assert_blocked(self.workspace.workflow.before_effect, self.path.read_bytes())
            self.assertTrue(db.in_transaction)
        finally:
            db.rollback()
        self.workspace.workflow.before_effect()

    def test_failed_fresh_pager_closes_cursor_and_connection_and_preserves_deadline(self):
        connections, cursors = [], []
        class Cursor(sqlite3.Cursor):
            def execute(self, sql, *parameters):
                if 'integrity_check' in sql:
                    raise sqlite3.DatabaseError('isolated verification error')
                return super().execute(sql, *parameters)

        class Reader(sqlite3.Connection):
            def cursor(self):
                result = super().cursor(factory=Cursor)
                cursors.append(result)
                return result

        connect = sqlite3.connect
        def fresh(*args, **kwargs):
            connection = connect(*args, **kwargs, factory=Reader)
            connections.append(connection)
            return connection

        with patch.object(sqlite3, 'connect', side_effect=fresh):
            self.assert_blocked(self.workspace.workflow.before_effect, self.path.read_bytes())
        self.assertEqual((len(connections), len(cursors)), (1, 1))
        for resource in (cursors[0], connections[0]):
            with self.assertRaises(sqlite3.ProgrammingError):
                resource.execute('SELECT 1')
        budget = Budget(seconds=0)
        token = CURRENT.set(budget)
        try:
            with self.assertRaises(HealthFailure):
                self.store.check_effect_database()
        finally:
            CURRENT.reset(token)
        self.workspace.workflow.before_effect()
