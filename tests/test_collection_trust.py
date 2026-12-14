import copy,json,time
from test_maintenance_local import M
import test_maintenance_local as storage
class Trust(storage.LocalJournal):
 def test_altered_collection_status(self):
  self.commit(self.prepare());self.j.effect_pending(self.scope,'synthetic boot')
  path=self.root/'fault-control.json';initial=json.loads(path.read_text());receipt=(self.root/M.RECEIPT).read_bytes()
  before=self.cli('status');self.assertFalse(before.get('upgrade_succeeded',False));rows=[]
  proofs=[('empty',{}),('incomplete',{'stages':{}})]
  base={k:{'invented':True} for k in ('stages','final_review','successor_config_sha256','plan_sha256','evolution','admission','preserved_obligations')}
  proofs += [('arbitrary-all-keys',base)]
  for k in ('stages','successor_config_sha256','plan_sha256','final_review','admission','evolution'):
   proofs.append(('wrong-'+k,{**base,k:{'wrong_genesis_or_stage':'foreign'}}))
  for name,proof in proofs:
   v=copy.deepcopy(initial);r=v[M.KEY]
   r['collection']={'kind':'VERIFIED_SUCCESSOR_COLLECTION','operation_id':self.id,'inputs_sha256':self.scope['input_sha256'],'admission_sha256':r['receipt']['sha256'],'proof':proof,'observed_wall':time.time(),'observed_mono':time.monotonic(),'observed_boot':'new synthetic boot','upgrade_succeeded':True}
   path.write_text(json.dumps(v));status=self.cli('status');again=self.cli('status')
   rows.append({'case':name,'proof':proof,'status':status,'reopened_status':again,'receipt_unchanged':(self.root/M.RECEIPT).read_bytes()==receipt})
   self.assertEqual(status,again);self.assertFalse(status['authority']);self.assertTrue(status['pending_reconciliation']);self.assertFalse(status['application_control_success'])
  (storage.O/'trust-status-observations.json').write_text(json.dumps({'root':str(self.root),'initial_status':before,'cases':rows,'scope':'Real installed public status on storage-only synthetic admission; not authentic native admission acceptance','stops':0},indent=2)+'\n')
  for row in rows:
   with self.subTest(case=row['case']):self.assertFalse(row['status']['upgrade_succeeded'],'Unverified proof must not report an upgrade')
