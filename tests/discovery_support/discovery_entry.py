"""Exact public capture callable by a separately selected bounded data observation.

This adapter adds no command options, acquisition, permit or follow-on operation.
The caller must bind its input and current tool return through the required gate.
"""
import hashlib,json,os,sys,time
from pathlib import Path
W=Path(__file__).resolve().parent
sys.path.insert(0,str(W.parents[1]/'tools'))
from stage_io import pinned,parse,require,sha
import stage_native
from public_capture import capture
from stage_capture import Publication,contract

def execute(c,ends):
 require(c['scope'] in ('inert_source_fixture','native_data_observation'),'DISCOVERY_CAPTURE_SCOPE')
 profile='source' if c['scope']=='inert_source_fixture' else 'native15'
 contract(c)
 from stage_jobs import SINGLE_SCHEMA,SINGLE_PURPOSE
 purpose=SINGLE_PURPOSE if c.get('input_schema')==SINGLE_SCHEMA else c.get('purpose','dependency-discovery')
 args=['--purpose',purpose,'--execution-profile',profile,'--output',c['output'],'--admission',c['admission']['path'],'--admission-sha256',c['admission']['sha256'],'--invocation',c['invocation'],'--protected-pid',str(c['protected_pid']),'--work-end-ms',str(ends['work']),'--outer-end-ms',str(ends['outer']),'--batch-end-ms',str(ends['batch'])]
 if 'link_review_sha256' in c:args.extend(['--link-review-sha256',c['link_review_sha256']])
 request={'work_wall_ms':float(ends['work']),'outer_wall_ms':float(ends['outer']),'batch_wall_ms':float(ends['batch']),'end':None}
 publication=Publication(c,request);owner=[]
 def preserve(record):
  try:owner.append(publication.save('owner',record))
  except BaseException:
   # A publication error must never cause a second write. If the exact index is
   # already durable, retain it as evidence; the capture error still forbids PASS.
   from stage_io import object_id
   q=publication.root/'owner.json'
   if q.is_file() and not q.is_symlink():
    size=q.stat(follow_symlinks=False).st_size;require(0<size<=131072,'CAPTURE_INDEX_BOUND')
    from stage_io import file_io
    raw=file_io(q,'rb',lambda f:f.read(size+1),publication.rows);require(len(raw)==size,'CAPTURE_INDEX_BOUND');owner.append({'schema':'DISCOVERY_CAPTURE_REFERENCE/1','reference':{'path':str(q),'size':len(raw),'sha256':sha(raw)},'object':object_id(q.stat(follow_symlinks=False))})
   raise
 result=capture(stage_native,args,preserve)
 require(len(owner)==1,'CAPTURE_OWNER_NOT_PUBLISHED')
 return {'schema':contract(c)[1],'result':result,'owner_reference':owner[0],'owner_sha256':sha(json.dumps(result['record'],separators=(',',':'),allow_nan=False).encode()),'request_ends':{'work_wall_ms':float(ends['work']),'outer_wall_ms':float(ends['outer']),'batch_wall_ms':float(ends['batch']),'end':None},'finished_wall_ms':time.time()*1000,'execution_scope':c['scope']},publication

def main():
 ref=parse(sys.argv[1]);require(0<ref['size']<=131072,'CAPTURE_INPUT_BOUND');rows=[];c=parse(pinned(ref,rows));ends=parse(sys.argv[2]);value=execute(c,ends)
 value,publication=value
 from accepted.host_collection import notify
 notify(value['result']['record'])
 print(json.dumps(publication.save('observed',value),separators=(',',':')))
if __name__=='__main__':main()
