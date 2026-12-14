from comment_fixture import comment, response
"""GUI-DECISION-001: actual installed MemberClient/file/reader/public consumers.

Only transport _read and configured authentication policy are isolated: no profile
is loaded, no environment is stripped, and no live decision/provider is called.
Real APFS admission, serialization, content-file writes, inventory, GET, operation
and approval consumers remain connected. The server removes one terminal LF,
matching retained native observation; mismatches are never normalized on read.
"""
import contextlib,io,json,sys,unittest,uuid
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch
from bridge.mac_local import desktop_decisions as C,desktop_workflow as D,lifecycle as L,__main__ as public
from bridge.mac_local.admission import NativeEvidenceReader
from bridge.mac_local.local import Rejected,save_draft
from bridge.mac_local.fixtures import discussion
from bridge.mac_local.protocol.rendering import canonical_json_bytes as encode,content_sha256 as sha
from native_fixture import Fixture,NativeCLI

@unittest.skipUnless(sys.platform=='darwin','Actual isolated APFS admission required')
class DecisionConnection(unittest.TestCase):
    def setUp(self):
        self.f=Fixture();self.addCleanup(self.f.close);self.f.apply();self.f.reopen()
        self.root=Path(self.f.config['lanes'][0]['root']);self.posts=[];self.calls=[];self.rows={};self.hidden=False;self.loss=False;self.transform=lambda b:b[:-1] if b.endswith(b'\n') else b;self.get_transform=lambda r:r
        cwd=self.f.base/'member-transport';cwd.mkdir();cli=cwd/'multica';cli.write_text('# synthetic executable; _read never launches this file\n');cli.chmod(0o700)
        dep=SimpleNamespace(test=False,value={'profile':'synthetic.approved','endpoint':'https://synthetic.invalid'},binding=self.f.deployment.binding)
        permit=SimpleNamespace(test=False,config={'service':{'cli':str(cli),'cli_sha256':sha(cli.read_bytes()),'cwd':str(cwd),'profile':'synthetic.approved'}},deployment=dep)
        def profile_args(profile,*,deployment):
            self.assertIs(deployment,dep);self.assertEqual(profile,'synthetic.approved');return ['--profile',profile]
        for p in (patch.object(C,'task_context',return_value=False),patch('bridge.mac_local.scope.task_context',return_value=False),patch('bridge.mac_local.scope.service_profile_args',side_effect=profile_args),patch.object(NativeEvidenceReader,'_read',side_effect=self.transport)):
            p.start();self.addCleanup(p.stop)
        self.client=C.MemberClient(permit)  # Real constructor + serialization + native reader.
        old=self.f.reader.comment
        def comment(ref):return self.client.reader.comment(ref) if ref['comment_id'] in self.rows else old(ref)
        self.f.reader.comment=comment;self.f.reader.decision_inventory=self.client.inventory
        self.baseline=self.f.fake.read();self.events=[tuple(x) for x in self.f.domain.store.db.execute('SELECT * FROM events')]
    def transport(self,args,limit):
        self.calls.append(args);self.assertEqual(args[1:3],['--profile','synthetic.approved']);self.assertIn('https://synthetic.invalid',args)
        if 'user' in args:return 0,encode({'id':self.f.deployment.binding('human')}),b''
        self.assertEqual(args[7:10],['issue','comment',args[9]])
        if 'add' in args:
            p=Path(args[args.index('--content-file')+1]);body=p.read_bytes();self.posts.append(body);self.assertEqual(p.name,'desktop-decision-'+sha(body)+'.md')
            cid=str(uuid.uuid4());self.rows[cid]=comment({'id':cid,'issue_id':self.f.deployment.binding('coordination_issue'),'author_id':self.f.deployment.binding('human'),'author_type':'member','content':self.transform(body).decode()})
            if self.loss:raise TimeoutError('isolated lost submission response')
            return 0,encode(self.rows[cid]),b''
        if '--thread' in args:
            cid=args[args.index('--thread')+1];return response(args,[self.get_transform(dict(self.rows[cid]))])
        return response(args,[] if self.hidden else self.rows.values())
    def view(self):
        rid=save_draft(self.root,discussion())['request_id'];return rid,D.prepare(self.f.domain,self.f.workflow,self.root,rid,'publish')
    def confirm(self,v,action='publish',**kw):return C.confirm(self.f.domain,action,v['binding'],v['binding_sha256'],client=self.client,**kw)
    def unchanged(self):
        self.assertEqual(self.f.fake.read(),self.baseline);self.assertEqual(self.events,[tuple(x) for x in self.f.domain.store.db.execute('SELECT * FROM events')])
    def public_entry(self,root,action,binding,extra):
        real=L.open_runtime;cls=C.MemberClient
        def opened(path,**kw):return real(path,reader=self.f.reader,layout=self.f.layout,transport_factory=NativeCLI,deployment=self.f.deployment,**kw)
        # TEST_ONLY admission explicitly injects the real MemberClient above,
        # whose constructor/transport/file/inventory/GET are exercised, not a fake client.
        out,err=io.StringIO(),io.StringIO()
        with patch.object(L,'open_runtime',side_effect=opened),patch.object(C,'MemberClient',return_value=self.client),patch.object(sys,'argv',['ai-engineering-os','desktop-native','decide','--config',str(self.f.path),'--root',str(root),'--action',action,'--confirm-binding-sha256',binding,'--config-sha256',sha(self.f.path.read_bytes()),*extra]),contextlib.redirect_stdout(out),contextlib.redirect_stderr(err):
            try:public.main();rc=0
            except SystemExit as e:rc=e.code
        self.assertEqual(rc,0,err.getvalue());return json.loads(out.getvalue())
    def test_all_four_actual_public_entries_loss_replay_and_exact_authoritative_hash(self):
        rid,v=self.view();cases=[(self.root,'publish',v,['--request-id',rid])]
        row=next(self.f.domain.store.request(x['id']) for x in self.f.domain.store.db.execute('SELECT id FROM requests') if self.f.domain.store.request(x['id'])['data']['project_key']==self.f.config['lanes'][0]['key'])
        # Fixture.apply leaves its published synthetic issue In Review; this
        # execution-decision neighbor explicitly needs Backlog with zero runs.
        data=self.f.fake.read();data['issues'][row['issue_id']]['status']='backlog';self.f.fake.save(data)
        v=D.prepare(self.f.domain,self.f.workflow,self.root,row['id'],'bind-execution');cases.append((self.root,'bind-execution',v,['--request-id',row['id']]))
        from bridge.mac_local.desktop import Plans
        idea=self.f.layout.incubator/'Decision-Idea';idea.mkdir();plans=Plans(idea);p=plans.create(discussion());plans.operate('approve',p['plan_id'],1,expected_sha256=p['spec_sha256'])
        kw={'plan_id':p['plan_id'],'revision':1,'spec_sha256':p['spec_sha256'],'folder':'Decision-Project'};v=D.registration(self.f.domain,self.f.workflow,idea,**kw)
        cases.append((idea,'promote',v,['--plan-id',p['plan_id'],'--revision','1','--spec-sha256',p['spec_sha256'],'--folder','Decision-Project']))
        root=self.f.layout.desktop/'Decision-Existing';root.mkdir();pid=str(uuid.uuid4());res=str(uuid.uuid4());data=self.f.fake.read();data['projects'][pid]={'id':pid,'workspace_id':self.f.deployment.binding('workspace'),'title':'synthetic selected project','description':'','status':'active'};self.f.fake.save(data);self.baseline=self.f.fake.read()
        original=NativeCLI.call
        def call(cli,args):
            if args==['project','resource','list',pid]:return [{'id':res,'project_id':pid,'workspace_id':self.f.deployment.binding('workspace'),'type':'local_directory','resource_ref':{'local_path':str(root),'daemon_id':self.f.deployment.binding('daemon'),'execution_mode':'in_place'}}],''
            return original(cli,args)
        with patch.object(NativeCLI,'call',call):
            v=D.registration(self.f.domain,self.f.workflow,root,project_id=pid);cases.append((root,'register',v,['--project-id',pid]));self.loss=True
            for root,action,v,extra in cases:
                with self.subTest(action=action):
                    a=self.public_entry(root,action,v['binding_sha256'],extra);b=self.public_entry(root,action,v['binding_sha256'],extra);self.assertEqual(a,b);self.assertEqual(a['disposition'],'CONFIRMED');ref=a['decision'];raw=self.rows[ref['comment_id']]['content'].encode();self.assertEqual(ref['sha256'],sha(raw));self.assertFalse(raw.endswith(b'\n'))
        self.assertEqual(len(self.posts),4);self.unchanged();self.assertFalse((self.f.layout.desktop/'Decision-Project').exists())
    def test_real_publication_authority_consumer_accepts_exact_returned_hash(self):
        rid,v=self.view();out=D.decide(self.f.domain,self.f.workflow,self.root,'publish',rid,v['binding_sha256'],client=self.client);self.unchanged()
        from bridge.mac_local.native import execute_operation
        a=execute_operation(self.f.domain,self.f.workflow,out['operation'],expected_project_root=self.root);self.assertEqual(a,execute_operation(self.f.domain,self.f.workflow,out['operation'],expected_project_root=self.root));self.assertEqual(len(self.f.fake.read()['issues']),len(self.baseline['issues'])+1);self.assertEqual(self.f.provider.runs(rid),[])
    def seed_legacy(self,v,action='publish'):
        prefix='AIEB-PROJECT-APPROVAL-V1' if action in ('register','promote') else 'AIEB-APPROVAL-V1';key=str(uuid.uuid5(uuid.UUID(self.f.domain.domain_id),prefix+v['binding_sha256']));body=(prefix+' '+json.dumps({'action':action,'binding':v['binding']},sort_keys=True,separators=(',',':'))+'\nAIEB-DESKTOP-INTENT-V1 '+key+'\n').encode()
        tree,base=C.operation_tree(self.f.domain);rel=base+'desktop-decisions/'+key;intent={'schema':1,'key':key,'domain':self.f.domain.envelope,'revision':self.f.domain.admission.config.get('revision',0),'config_sha256':self.f.domain.admission.sha,'body_sha256':sha(body),'actor':self.client.actor(),'issue_id':self.f.deployment.binding('coordination_issue')}
        tree.write(rel+'/intent.json',encode(intent));tree.write(rel+'/body.md',body);return tree,rel,body
    def test_legacy_same_operation_all_families_exact_or_one_lf_only_no_repost(self):
        for action in ('publish','execute','register','promote'):
            for terminal in (True,False):
                with self.subTest(action=action,terminal=terminal):
                    binding={'synthetic_distinct_contract':str(uuid.uuid4())};v={'binding':binding,'binding_sha256':sha(encode({'action':action,'binding':binding}))};tree,rel,body=self.seed_legacy(v,action);old=tree.read(rel+'/intent.json');self.client.post(self.f.deployment.binding('coordination_issue'),body);cid=list(self.rows)[-1]
                    if terminal:self.rows[cid]['content']=body.decode()
                    posts=len(self.posts);out=self.confirm(v,action);self.assertEqual(out,self.confirm(v,action));self.assertEqual(out['reconciliation'],'LEGACY_SAME_OPERATION_RECONCILED');self.assertEqual(out['decision']['sha256'],sha(self.rows[cid]['content'].encode()));self.assertEqual(len(self.posts),posts);self.assertEqual(tree.read(rel+'/intent.json'),old);self.assertEqual(tree.read(rel+'/body.md'),body);self.assertFalse(json.loads(tree.read(rel+'/reconciliation.json'))['reposted'])
        self.unchanged()
    def test_legacy_absent_incomplete_and_changed_admission_never_reposts(self):
        _,v=self.view();tree,rel,body=self.seed_legacy(v);a=self.confirm(v);self.assertEqual(a['reconciliation'],'LEGACY_SAME_OPERATION_READBACK');self.assertEqual(a['disposition'],'OUTCOME_UNKNOWN');tree.path(rel+'/body.md').unlink();self.assertEqual(self.confirm(v)['reconciliation'],'INCOMPLETE_DURABLE_BODY');tree.write(rel+'/body.md',body)
        saved=json.loads(tree.read(rel+'/intent.json'));saved['config_sha256']='0'*64;tree.write(rel+'/intent.json',encode(saved),replace=True)
        with self.assertRaises(Rejected):self.confirm(v)
        self.assertEqual(self.posts,[]);self.unchanged()
    def test_unknown_hidden_lost_response_same_operation_later_get(self):
        _,v=self.view();self.hidden=True;self.loss=True;out=self.confirm(v);self.assertEqual(out['disposition'],'OUTCOME_UNKNOWN');self.assertEqual(out['retry_policy'],'READBACK_ONLY');self.assertEqual(self.confirm(v)['disposition'],'OUTCOME_UNKNOWN');self.hidden=False;self.assertEqual(self.confirm(v)['disposition'],'CONFIRMED');self.assertEqual(len(self.posts),1);self.unchanged()
    def test_each_durable_write_interruption_is_readback_only_and_recoverable(self):
        from bridge.mac_local.domain import OwnedTree
        write=OwnedTree.write
        for suffix in ('intent.json','body.md','receipt.json'):
            with self.subTest(suffix=suffix):
                _,v=self.view();n=len(self.posts)
                def cut(tree,rel,data,**kw):
                    result=write(tree,rel,data,**kw)
                    if '/desktop-decisions/' in '/'+rel and rel.endswith('/'+suffix):raise InterruptedError(suffix)
                    return result
                with patch.object(OwnedTree,'write',cut),self.assertRaises(InterruptedError):self.confirm(v)
                out=self.confirm(v);self.assertEqual(out['disposition'],'CONFIRMED' if suffix=='receipt.json' else 'OUTCOME_UNKNOWN');self.assertEqual(len(self.posts)-n,1 if suffix=='receipt.json' else 0)
        self.unchanged()
    def test_legacy_reconciliation_interruption_preserves_original_bytes(self):
        from bridge.mac_local.domain import OwnedTree
        _,v=self.view();tree,rel,body=self.seed_legacy(v);old=tree.read(rel+'/intent.json');self.client.post(self.f.deployment.binding('coordination_issue'),body);write=OwnedTree.write
        def cut(t,r,d,**kw):
            result=write(t,r,d,**kw)
            if r.endswith('/reconciliation.json'):raise InterruptedError('reconciled')
            return result
        with patch.object(OwnedTree,'write',cut),self.assertRaises(InterruptedError):self.confirm(v)
        self.assertEqual(self.confirm(v)['disposition'],'CONFIRMED');self.assertEqual(tree.read(rel+'/intent.json'),old);self.assertEqual(tree.read(rel+'/body.md'),body);self.assertEqual(len(self.posts),1)
    def test_duplicate_foreign_changed_body_and_wrong_get_rejected_no_repost(self):
        for mutation in ('duplicate','foreign-author','foreign-type','foreign-issue','changed-body','extra-newline','leading-space','wrong-get'):
            with self.subTest(mutation=mutation):
                self.rows={};_,v=self.view();out=self.confirm(v);cid=out['decision']['comment_id'];row=self.rows[cid];n=len(self.posts)
                if mutation=='duplicate':other=str(uuid.uuid4());self.rows[other]=dict(row,id=other)
                elif mutation=='foreign-author':row['author_id']=str(uuid.uuid4())
                elif mutation=='foreign-type':row['author_type']='agent'
                elif mutation=='foreign-issue':row['issue_id']=str(uuid.uuid4())
                elif mutation=='changed-body':row['content']=row['content'].replace('AIEB-APPROVAL','OTHER-APPROVAL')
                elif mutation=='extra-newline':row['content']+='\n'
                elif mutation=='leading-space':row['content']=' '+row['content']
                else:self.get_transform=lambda r:dict(r,content=r['content']+'\n')
                with self.assertRaises(Rejected):self.confirm(v)
                self.assertEqual(len(self.posts),n);self.get_transform=lambda r:r
        self.unchanged()
    def test_legacy_extra_whitespace_and_receipt_contradiction_rejected(self):
        for value in ('two-lf','space','receipt'):
            self.rows={};_,v=self.view();tree,rel,body=self.seed_legacy(v);self.client.post(self.f.deployment.binding('coordination_issue'),body);row=self.rows[list(self.rows)[-1]]
            if value=='two-lf':row['content']=body.decode()+'\n'
            elif value=='space':row['content']=body.decode()+' '
            else:tree.write(rel+'/receipt.json',encode({'contradiction':True}))
            with self.assertRaises(Rejected):self.confirm(v)
        self.unchanged()
    def test_task_context_denied_before_transport_and_changed_display_binding_denied(self):
        _,v=self.view();n=len(self.calls)
        with patch.object(C,'task_context',return_value=True):
            with self.assertRaises(Rejected):C.MemberClient(self.f.domain.admission)
            with self.assertRaises(Rejected):self.client.actor()
        self.assertEqual(len(self.calls),n)
        with self.assertRaises(Rejected):C.confirm(self.f.domain,'publish',v['binding'],'0'*64,client=self.client)
        self.assertEqual(self.posts,[])

if __name__=='__main__':unittest.main()
