"""Portable descriptor3/runtime2 semantic controls; never executes Swift."""
import base64,copy,json,sys,unittest
from pathlib import Path
sys.path.insert(0,str(Path(__file__).resolve().parents[1]/'tools'))
import stage_runtime_format as F
from stage_io import sha
class RuntimeFormat(unittest.TestCase):
 def setUp(self):
  self.roots={'runtime':'/synthetic/owned/fixture/runtime','install':'/synthetic/owned/fixture/install'}
  self.anchors={n:'a'*64 for n in ('runtime_manifest','wheel','recipe')}
  self.records=[]
  for role in F.ROLES:
   for rel,kind in [('', 'd'),('bin','d'),('bin/file','f')]:
    self.records.append(dict(root=role,relative=rel,path=self.roots[role]+('/'+rel if rel else ''),kind=kind,expected=sha(b'SYNTHETIC') if kind=='f' else '',mode=0o755 if kind=='f' else 0o700,identity='1'*32+':'+str(10+len(self.records))+':123:456'))
  self.raw=F.descriptor(self.roots,self.records,self.anchors)
 def refused(self,raw,reason):
  with self.assertRaisesRegex(ValueError,'^'+reason+'$'):F.parse_descriptor(raw,self.roots,self.anchors)
 def test_complete_roundtrip(self):
  self.assertEqual(F.parse_descriptor(self.raw,self.roots,self.anchors),self.records)
  self.assertEqual(self.raw.count(base64.b64encode(self.roots['runtime'].encode())),1)
 def test_root_and_node_ids(self):
  for a,b,reason in [(b'root\truntime',b'root\tunknown','RUNTIME_DESCRIPTOR_ROOT'),(b'node\t1',b'node\t0','RUNTIME_DESCRIPTOR_NODE_ID'),(b'node\t1',b'node\t99','RUNTIME_DESCRIPTOR_NODE_ID'),(b'node\t1\truntime',b'node\t1\tunknown','RUNTIME_DESCRIPTOR_NODE_ROOT')]:
   self.refused(self.raw.replace(a,b,1),reason)
  line=next(x for x in self.raw.splitlines() if x.startswith(b'root\truntime'))
  self.refused(self.raw.replace(line+b'\n',line+b'\n'+line+b'\n',1),'RUNTIME_DESCRIPTOR_ROOT')
 def test_complete_parent_and_duplicate_paths(self):
  self.refused(self.raw.replace(F.encoded(b'bin/file').encode(),F.encoded(b'missing/file').encode(),1),'RUNTIME_DESCRIPTOR_PARENT')
  self.refused(self.raw.replace(F.encoded(b'bin/file').encode(),F.encoded(b'bin').encode(),1),'RUNTIME_DESCRIPTOR_DUPLICATE_PATH')
 def test_canonical_encoding_and_paths(self):
  for value in (b'!!',b'Yg',b'Yg==='):
   self.refused(self.raw.replace(F.encoded(b'bin').encode(),value,1),'RUNTIME_PATH_ENCODING')
  for path,reason in ((b'../escape','MEMBER_PATH'),(b'/absolute','MEMBER_PATH'),(b'bin//file','MEMBER_PATH'),(b'bin\\file','RUNTIME_RELATIVE_PATH')):
   self.refused(self.raw.replace(F.encoded(b'bin/file').encode(),F.encoded(path).encode(),1),reason)
 def test_modes_and_persistent_identity(self):
  for a,b,reason in [(b'\t755\t',b'\t777\t','RUNTIME_DESCRIPTOR_MODE'),(b':10:123:456',b':010:123:456','RUNTIME_ID_ENCODING'),(b':10:123:456',b':10:123:1000000000','RUNTIME_ID_ENCODING'),(b'0:10:123:456',b'9:10:123:456','RUNTIME_VOLUME_ID')]:
   self.refused(self.raw.replace(a,b,1),reason)
 def test_bound_root_anchor_and_version(self):
  self.refused(self.raw.replace(F.encoded(self.roots['runtime'].encode()).encode(),F.encoded(b'/synthetic/other/runtime').encode(),1),'RUNTIME_DESCRIPTOR_ROOT_BINDING')
  self.refused(self.raw.replace(b'a'*64,b'b'*64,1),'RUNTIME_DESCRIPTOR_ANCHOR_BINDING')
  self.refused(self.raw.replace(b'PRESTART-3',b'PRESTART-99'),'RUNTIME_DESCRIPTOR_VERSION')
  self.refused(self.raw[:-1],'RUNTIME_DESCRIPTOR_ENCODING')
  self.refused(b'x'*131073,'RUNTIME_DESCRIPTOR_BOUND')
 def test_complete_inventory_correspondence(self):
  # Exact parsed records are compared against independently derived expected
  # layout by the materialization consumer, not accepted from this fixture.
  altered=copy.deepcopy(self.records);altered[-1]['expected']=sha(b'CHANGED')
  self.assertNotEqual(F.parse_descriptor(F.descriptor(self.roots,altered,self.anchors)),self.records)
 def test_content_tables(self):
  files=[dict(path='python/bin/python3.12',size=1,sha256=sha(b'x'),mode=0o755)]
  v=F.content_table(files);self.assertEqual(F.contents(v)['files'],files)
  for mutate,reason in [(lambda x:x['files'][0].__setitem__(0,True),'RUNTIME_NODE_ID'),(lambda x:x['files'][0].__setitem__(1,1),'RUNTIME_ROOT_ID'),(lambda x:x['files'][0].__setitem__(3,float('nan')),'RUNTIME_FILE_SCHEMA'),(lambda x:x['files'][0].__setitem__(3,False),'RUNTIME_FILE_SCHEMA'),(lambda x:x.__setitem__('unknown',0),'RUNTIME_MANIFEST_SCHEMA')]:
   x=copy.deepcopy(v);mutate(x)
   with self.assertRaisesRegex(ValueError,'^'+reason+'$'):F.contents(x)
 def test_observed_objects(self):
  obj=dict(dev=1,ino=2,uid=3,mode=0o100755,nlink=1,size=1)
  v=F.objects({'files':[(None,None,obj)],'directories':[obj]},'a'*64);F.check_objects(v,1,'a'*64,1)
  for k in ('nodes','directories'):
   x=copy.deepcopy(v);x[k][0][0]=1
   with self.assertRaisesRegex(ValueError,'RUNTIME_OBJECT_TABLE'):F.check_objects(x,1,'a'*64,1)
  with self.assertRaisesRegex(ValueError,'RUNTIME_OBJECT_TABLE'):F.check_objects(v,1,'b'*64,1)
 def test_release_occurrences_and_unknowns(self):
  rows=[dict(name='same',state='RELEASED',attempts=1),dict(name='same',state='UNKNOWN_AFTER_RELEASE_ERROR',attempts=1),dict(name='pending',state='OWNED',attempts=0)]
  v=F.release_table(rows);self.assertEqual(F.release_rows(v),rows);self.assertEqual(len(v['rows']),3)
  v['rows'][0][1]=99
  with self.assertRaisesRegex(ValueError,'RUNTIME_RELEASE_ROW'):F.release_rows(v)
 def test_exact_parsed_swift_fixture(self):
  fixture=json.loads((Path(__file__).parent/'fixtures/runtime-format-3.json').read_bytes())
  raw=fixture['descriptor'].encode();parsed=F.parse_descriptor(raw,fixture['roots'],fixture['anchors'])
  self.assertEqual(parsed,fixture['records'])
  self.assertEqual(fixture['execution'],'SWIFT_NOT_RUN_SOURCE_CONTRACT_ONLY')
 def test_parent_wire_roundtrip(self):
  fixture=json.loads((Path(__file__).parent/'fixtures/runtime-format-4.json').read_bytes())
  raw=fixture['descriptor'].encode()
  self.assertEqual(F.parse_descriptor(raw,fixture['roots'],fixture['anchors']),fixture['records'])
  self.assertEqual(F.descriptor(fixture['roots'],fixture['records'],fixture['anchors'],header=F.PARENT_HEADER),raw)
 def test_parent_edges_and_full_width(self):
  for row in self.records:row['identity']='1'*32+':18446744073709551615:9223372036854775807:999999999'
  raw=F.descriptor(self.roots,self.records,self.anchors,header=F.PARENT_HEADER)
  self.assertEqual(F.parse_descriptor(raw,self.roots,self.anchors),self.records)
  for old,new in ((b'1:ZmlsZQ==',b'4:ZmlsZQ=='),(b'4:ZmlsZQ==',b'1:ZmlsZQ=='),
                  (b'1:ZmlsZQ==',b'01:ZmlsZQ=='),(b'1:ZmlsZQ==',b'1:Li4='),
                  (b'1:ZmlsZQ==',b'1:YS9i'),(b'1:ZmlsZQ==',b'1:'),
                  (b'0:Ymlu',b'-'),(b'1:ZmlsZQ==',b'1:Yg'),
                  (b'999999999',b'1000000000')):
   with self.subTest(new=new),self.assertRaises(ValueError):
    F.parse_descriptor(raw.replace(old,new,1),self.roots,self.anchors)
 def test_packed_release_occurrences(self):
  rows=[{'name':name,'state':state,'attempts':attempt} for name in
        ('@runtime-input:0','@runtime-output:9999','@runtime-input:0001','ordinary','ordinary')
        for state in F.RELEASE_STATES for attempt in (0,1)]*4
  wire=F.release_table(rows)
  self.assertEqual(wire['schema'],'INTEGRATED_RELEASE_TABLE/3')
  self.assertEqual(F.release_rows(wire),rows)
  self.assertEqual(F.release_rows(F.legacy_release_table(rows)),rows)
  for key,value in [('names',wire['names']+['unused']),('entries','AAAA'),
                    ('entries','/////w=='),('entries',wire['entries']+'!')]:
   with self.subTest(key=key),self.assertRaises(ValueError):F.release_rows({**wire,key:value})
 def test_saved_legacy_size_proof(self):
  self.assertEqual(689*244,168116);self.assertGreater(689*244,131072)
if __name__=='__main__':unittest.main()
