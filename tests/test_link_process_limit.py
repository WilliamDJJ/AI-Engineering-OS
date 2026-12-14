"""Inert receipt and proposal controls. The ordinary Mac family performs the real limit change."""
import base64
import copy
import json
import os
from pathlib import Path
import sys
import unittest
from unittest.mock import patch

sys.path.insert(0,str(Path(__file__).resolve().parents[1]/'tools'))

@unittest.skipUnless(sys.platform=='darwin' and os.getuid()>0,'unprivileged Darwin contract')
class LinkProcessLimit(unittest.TestCase):
    def setUp(self):
        import stage_link_limit as limits
        from stage_confinement import ENV_KEYS
        from stage_io import sha
        self.limits=limits
        self.end='12345.25'
        ends={'work_wall_ms':1000.,'outer_wall_ms':2000.,'batch_wall_ms':3000.,'end':None}
        declaration=limits.declaration(ends)
        uid=os.getuid()
        wrapper={'path':'/usr/bin/sandbox-exec'}
        image={'path':'/usr/bin/true'}
        argv=[image['path']]
        b={'schema':limits.BOUNDARY,'role':'link','child_umask':0o077,'common':{'wrapper':wrapper},
           'physical_argv':[wrapper['path'],'-p','test policy',*argv],'logical_argv':argv,'policy_sha256':'a'*64}
        contract={'declaration':declaration,'invocation':'ordinary-metadata-only','inputs_sha256':'b'*64,
                  'gate':{'path':str(Path(limits.__file__).with_name('stage_exec.py'))},'wrapper':wrapper,'linker':image}
        b['process_limit']=contract
        self.job={'confinement':b,'argv':argv}
        ident={'pid':20,'ppid':19,'pgid':20,'uid':uid,'start_sec':1,'start_usec':2}
        self.raw={'pid':20,'acquired':ident,'streams':{},'parent_process_limit':{'pid':19,'before':[100,200],'after':[100,200]}}
        wire=lambda a:sha(json.dumps(a,separators=(',',':')).encode())
        self.proof={'kind':'PUBLIC_CONFINEMENT_HANDOFF','pid':20,'physical_sha256':wire(b['physical_argv']),
                    'logical_sha256':wire(argv),'policy_sha256':b['policy_sha256'],'environment_keys':sorted(ENV_KEYS),
                    'child_umask':0o077,'inherited_end':self.end,
                    'process_limit':{'schema':limits.OBSERVATION,'contract_sha256':limits.digest(contract),
                        'invocation':contract['invocation'],'identity':dict(ident),'real_uid':uid,'effective_uid':uid,
                        'resource':'RLIMIT_NPROC','resource_id':limits.resource_id(),'before':[100,200],'after':[0,0],
                        'request_ends':dict(ends),'inherited_end':self.end}}

    def observe(self,proof,raw=None,repeat=1):
        raw=copy.deepcopy(self.raw if raw is None else raw)
        line=json.dumps(proof,separators=(',',':')).encode()+bytes([10])
        raw['streams']['stderr']=base64.b64encode(line*repeat).decode()
        return self.limits.collected(raw,self.job,self.end)

    def test_exact_inert_receipt(self):
        obs=self.observe(self.proof)
        self.assertEqual(obs['parent'],self.raw['parent_process_limit'])
        self.assertEqual(obs['after'],[0,0])

    def test_observation_disagrees_with_selected_job(self):
        for name,value in [('schema','older'),('after',[0,1]),('after',[False,False]),('before',[1,2]),
                           ('resource_id',-1),('real_uid',0),('effective_uid',0),('contract_sha256','f'*64),
                           ('invocation','stale'),('inherited_end','99999.0'),('request_ends',{})]:
            with self.subTest(name=name,value=value):
                proof=copy.deepcopy(self.proof)
                proof['process_limit'][name]=value
                with self.assertRaisesRegex(ValueError,'LINK_PROCESS_LIMIT_READBACK'):
                    self.observe(proof)

    def test_child_and_parent_identities_are_bound(self):
        for name in ('pid','ppid','pgid','uid','start_sec','start_usec'):
            proof=copy.deepcopy(self.proof)
            proof['process_limit']['identity'][name]+=1
            with self.subTest(name=name),self.assertRaisesRegex(ValueError,'LINK_PROCESS_LIMIT_READBACK'):
                self.observe(proof)
        for key,value in [('pid',20),('after',[0,0])]:
            raw=copy.deepcopy(self.raw)
            raw['parent_process_limit'][key]=value
            with self.subTest(key=key),self.assertRaisesRegex(ValueError,'LINK_PARENT_LIMIT_CHANGED'):
                self.observe(self.proof,raw)

    def test_gate_end_argv_policy_and_occurrence(self):
        for name in ('logical_sha256','physical_sha256','policy_sha256','inherited_end','environment_keys'):
            proof=dict(self.proof)
            proof[name]='wrong'
            with self.subTest(name=name),self.assertRaisesRegex(ValueError,'LINK_LIMIT_HANDOFF_BINDING'):
                self.observe(proof)
        for n in (0,2):
            with self.subTest(n=n),self.assertRaisesRegex(ValueError,'LINK_LIMIT_HANDOFF_COUNT'):
                self.observe(self.proof,repeat=n)
        proof=dict(self.proof)
        del proof['process_limit']
        with self.assertRaisesRegex(ValueError,'LINK_LIMIT_HANDOFF_BINDING'):
            self.observe(proof)

    def test_refuse_unknown_resource_uid_and_deadline(self):
        d=self.job['confinement']['process_limit']['declaration']
        for k,v,reason in [('real_uid',0,'NONPRIVILEGED_UID'),('effective_uid',0,'NONPRIVILEGED_UID'),
                           ('resource','other','LIMIT_DECLARATION'),('soft',True,'LIMIT_DECLARATION'),
                           ('hard',1,'LIMIT_DECLARATION'),('request_ends',{},'REVIEWED_ENDS')]:
            with self.subTest(k=k),self.assertRaisesRegex(ValueError,reason):
                self.limits.validate_declaration({**d,k:v})
        with patch.object(self.limits.resource,'RLIMIT_NPROC',None),self.assertRaisesRegex(ValueError,'LIMIT_UNAVAILABLE'):
            self.limits.validate_declaration(d)

    def test_capture_rejects_fields_from_another_version(self):
        from stage_capture import contract
        from stage_integrated import PURPOSE,SCHEMA,SIGNED_SCHEMA,LIMITED_SCHEMA
        for version in (SCHEMA,SIGNED_SCHEMA,LIMITED_SCHEMA):
            config={'purpose':PURPOSE,'input_schema':version}
            if version!=SCHEMA:config['link_review_sha256']='a'*64
            if version==LIMITED_SCHEMA:config['link_limit_sha256']='b'*64
            self.assertEqual(contract(config)[0],version)
            if 'link_limit_sha256' in config:del config['link_limit_sha256']
            else:config['link_limit_sha256']='b'*64
            with self.subTest(version=version),self.assertRaisesRegex(ValueError,'CAPTURE_PURPOSE_CORRELATION'):
                contract(config)
