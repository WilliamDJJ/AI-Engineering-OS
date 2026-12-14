"""Installed stdlib lexical equivalence; real I/O, finite adverse seams.

The baseline function body is the frozen pre-change implementation. No runtime
module is replaced: temporary observation/fault seams restore exact functions.
"""
from pathlib import Path
import hashlib, json, os, tempfile, time, unittest
from unittest.mock import patch
from bridge.mac_local import installation as I, health as H
from bridge.mac_local.domain import checked_path
from bridge.mac_local.local import Rejected
from bridge.mac_local.protocol.rendering import canonical_json_bytes, content_sha256


def baseline(root):
    from bridge.mac_local.health import deadline_poll,hash_file
    deadline_poll()
    root=checked_path(Path(root));values={}
    for directory,subdirs,names in os.walk(root):
        deadline_poll()
        subdirs[:]=sorted(x for x in subdirs if x not in ('site-packages','__pycache__'))
        for name in sorted(names):
            deadline_poll()
            p=Path(directory)/name;rel=p.relative_to(root)
            if p.suffix not in ('.py','.so','.dylib'):continue
            if p.is_symlink():raise Rejected('Unexpected standard library alias')
            values[str(rel)]=hash_file(p)
    deadline_poll()
    if not values:raise Rejected('Base standard library unavailable')
    return content_sha256(canonical_json_bytes(values))


class StdlibLexical(unittest.TestCase):
    def setUp(self):
        self.tmp=tempfile.TemporaryDirectory(prefix='stdlib-',dir=os.environ['AIEB_TEST_ROOT'])
        self.root=Path(self.tmp.name);self.addCleanup(self.tmp.cleanup)
    def write(self,name,data=b'content\x00\xff'):
        p=self.root/name;p.parent.mkdir(parents=True,exist_ok=True);p.write_bytes(data);return p
    def observe(self,fn,*,fault=None):
        events=[];real_poll=H.deadline_poll;real_hash=H.hash_file;real_open=Path.open
        class Reader:
            def __init__(this,p,*a,**kw):this.p=p;this.f=real_open(p,*a,**kw)
            def __enter__(this):this.f.__enter__();return this
            def __exit__(this,*a):
                try:return this.f.__exit__(*a)
                finally:events.append(['close',str(this.p.relative_to(self.root))])
            def read(this,n):
                v=this.f.read(n);events.append(['read',len(v),hashlib.sha256(v).hexdigest()]);return v
        def poll():
            events.append(['poll'])
            if fault:fault(events)
            real_poll()
        def full_hash(p):
            events.append(['hash',str(p.relative_to(self.root))]);return real_hash(p)
        before=sorted(os.listdir('/dev/fd'))
        try:
            with patch.object(H,'deadline_poll',poll),patch.object(H,'hash_file',full_hash),patch.object(Path,'open',lambda p,*a,**kw:Reader(p,*a,**kw)):
                try:out=['return',fn(self.root)]
                except BaseException as e:out=['error',type(e).__name__,str(e),getattr(e,'__notes__',[])]
        finally:self.assertEqual(before,sorted(os.listdir('/dev/fd')))
        return out,events
    def equal(self):
        a=self.observe(baseline);b=self.observe(I.stdlib_identity);self.assertEqual(a,b);return b
    def test_ordered_unicode_suffixes_exclusions_deep_empty(self):
        for name in ['z.py','α/a.py','space dir/.hidden.py','.py','trailing.','x.so','x.dylib','A.TXT','nested/x/y/z.py','__pycache__/bad.py','site-packages/bad.py']:
            self.write(name)
        (self.root/'empty').mkdir();out,events=self.equal()
        expected=['x.dylib','x.so','z.py','nested/x/y/z.py','space dir/.hidden.py','α/a.py']
        self.assertEqual([x[1] for x in events if x[0]=='hash'],expected)
        self.assertEqual(out[0],'return')
    def test_full_multichunk_bytes_eof_and_close(self):
        self.write('large.py',bytes(range(256))*10000);out,events=self.equal()
        self.assertEqual([x[1] for x in events if x[0]=='read'],[1048576,1048576,462848,0]);self.assertEqual(len([x for x in events if x[0]=='close']),1)
    def test_empty_and_only_skipped_reject(self):
        self.assertEqual(self.equal()[0][:2],['error','Rejected']);self.write('skip.txt');self.equal()
    def test_fresh_content_membership_and_same_byte_replacement(self):
        p=self.write('one.py');a=I.stdlib_identity(self.root);p.write_bytes(b'changed');b=I.stdlib_identity(self.root);self.assertNotEqual(a,b)
        p.unlink();self.write('one.py',b'changed');self.assertEqual(I.stdlib_identity(self.root),b)
        self.write('two.py');self.assertNotEqual(I.stdlib_identity(self.root),b);self.equal()
    def test_symlink_leaf_reject_and_directory_not_followed(self):
        p=self.write('one.py');(self.root/'alias.py').symlink_to(p)
        self.assertEqual(self.equal()[0][0],'error');(self.root/'alias.py').unlink()
        (self.root/'alias-dir').symlink_to(self.root,target_is_directory=True);self.equal()
    def test_root_alias_and_missing_root(self):
        self.write('one.py');alias=self.root/'alias';alias.symlink_to(self.root,target_is_directory=True)
        for root in [alias,self.root/'missing']:
            outcomes=[]
            for fn in [baseline,I.stdlib_identity]:
                try:outcomes.append(('return',fn(root)))
                except Exception as e:outcomes.append((type(e).__name__,str(e)))
            self.assertEqual(*outcomes)
    def test_hardlink_and_access_keep_original_contract(self):
        p=self.write('one.py');os.link(p,self.root/'two.py');self.equal()
        p.chmod(0o600);self.equal() # original stdlib does not promise hardlink rejection
    def test_each_original_poll_rejection_no_success(self):
        self.write('one.py',b'x'*1048580);(self.root/'nested').mkdir();self.write('nested/skip.txt')
        _,events=self.observe(baseline);polls=sum(x[0]=='poll' for x in events)
        for at in range(1,polls+1):
            def fault(events):
                if sum(x[0]=='poll' for x in events)==at:raise H.HealthFailure('CONTROL_EXPIRED')
            self.assertEqual(self.observe(baseline,fault=fault),self.observe(I.stdlib_identity,fault=fault))
    def test_real_expiry_inside_original_read(self):
        self.write('one.py');real=H.hash_file
        def late(p):time.sleep(.012);return real(p)
        for fn in [baseline,I.stdlib_identity]:
            with self.assertRaises(H.HealthFailure):
                with H.tighten_deadline(time.monotonic()+.006),patch.object(H,'hash_file',late):fn(self.root)
    def test_mutation_at_original_hash_entrance(self):
        p=self.write('one.py');real=H.hash_file
        def mutate(p):p.write_bytes(b'current');return real(p)
        with patch.object(H,'hash_file',mutate):self.equal()
    def test_enumeration_failure_and_partial_yield(self):
        self.write('one.py');real=os.walk
        def failed(root):
            yield next(real(root));raise OSError('walk-primary')
        with patch.object(os,'walk',failed):self.assertEqual(self.equal()[0][1],'OSError')
    def test_hash_read_close_and_primary_secondary(self):
        self.write('one.py');real=Path.open
        for read_error,close_error in [(True,False),(False,True),(True,True)]:
            outcomes=[]
            class Broken:
                def __init__(this,p,*a,**kw):this.f=real(p,*a,**kw)
                def __enter__(this):return this
                def read(this,n):
                    if read_error:raise OSError('read-primary')
                    return this.f.read(n)
                def __exit__(this,*a):
                    this.f.close()
                    if close_error:raise OSError('close-secondary')
            before=sorted(os.listdir('/dev/fd'))
            for fn in [baseline,I.stdlib_identity]:
                with patch.object(Path,'open',lambda p,*a,**kw:Broken(p,*a,**kw)):
                    try:fn(self.root);self.fail('Expected failure')
                    except OSError as e:outcomes.append((str(e),str(e.__context__) if e.__context__ else None))
            self.assertEqual(*outcomes);self.assertEqual(before,sorted(os.listdir('/dev/fd')))
    def test_memory_failure_at_hash_no_fallback(self):
        self.write('one.py');calls=[]
        def fail(p):calls.append(str(p));raise MemoryError('allocation')
        with patch.object(H,'hash_file',fail):
            for fn in [baseline,I.stdlib_identity]:
                with self.assertRaises(MemoryError):fn(self.root)
        self.assertEqual(len(calls),2)
    def test_actual_installation_entry_and_current_stdlib(self):
        I.require_entry();record=I.native_record();self.assertIn('descriptor',record)
        import sysconfig
        self.assertEqual(baseline(sysconfig.get_path('stdlib')),I.stdlib_identity(sysconfig.get_path('stdlib')))

if __name__=='__main__':unittest.main()
