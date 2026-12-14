"""Purpose-specific data acceptance, with no test expectation or following action."""
import json,os,runpy,sys
from pathlib import Path
W=Path(__file__).resolve().parent;sys.path.insert(0,str(W.parents[1]/'tools'))
from stage_io import pinned,parse,sha,require,publish_manifest
from stage_discovery import CHECKS
from stage_discovery_assessment import assess_reference,checks_for,publish_saved_assessment
from stage_capture import observed as read_capture
RC=runpy.run_path(str(W/'accepted/bound_imports.py'))['module']('receipt_contract')
out=Path(sys.argv[1]);out.mkdir();raw=sys.argv[2].encode();packet=parse(raw);meta=parse(sys.argv[3]);rows=[]
with (out/'raw.json').open('xb') as f:require(f.write(raw)==len(raw),'RAW_WRITE');f.flush();os.fsync(f.fileno())
require((out/'raw.json').read_bytes()==raw,'RAW_READBACK')
c=packet['config'];registration=Path(c['registration']).read_bytes();require(sha(registration)==meta['registration'],'REGISTRATION_BINDING');reg=parse(registration)
require(reg['route_checks']==[*checks_for(c),'true_tool_terminal'] and reg['assessor']['path']==str(Path(__file__)),'REQUIRED_DISCOVERY_CHECK_SET')
require(any(row['config_value']==c and row['mode']==packet['mode'] for row in reg['rows']),'REGISTERED_DISCOVERY_INPUT')
for ref in reg['source']+reg['helpers']:pinned(ref,rows)
returns=packet['tool_returns'];reference=parse(''.join(t['output'] for t in returns))
publish_manifest(reference,out/'observed-reference.json',rows)
result=assess_reference(reference,c,packet['ends'])
publish_saved_assessment(result,c,out/'saved-assessment.json',rows)
checks=dict(result['checks']);checks['true_tool_terminal']=bool(returns) and returns[-1]['exit_code']==0 and not returns[-1].get('session_id') and all(not t.get('original_token_count') or 'truncated' not in t['output'][:100] for t in returns)
argv=[sys.executable,'-B',*sys.argv]
binding={'invocation':meta['invocation'],'registration':meta['registration'],'assessor':reg['assessor'],'protected_argv_sha256':sha(json.dumps(argv,separators=(',',':')).encode()),'raw_sha256':sha(raw)}
receipt=RC.receipt(packet['mode'],binding,checks)
if c.get('input_schema') in ('INTEGRATED_STAGING_INPUT/4','INTEGRATED_STAGING_INPUT/5'):
 receipt.update(schema='MATRIX_ASSESSMENT/3',link_process_limit=result.get('link_process_limit'))
if c.get('input_schema')=='INTEGRATED_STAGING_INPUT/5':
 receipt.update(schema='MATRIX_ASSESSMENT/4',single_source_sha256=result.get('single_source_sha256'))
publish_manifest(receipt,out/'assessment.json',rows)
print(json.dumps(receipt,separators=(',',':')));sys.exit(0 if receipt['PASS'] else 1)
