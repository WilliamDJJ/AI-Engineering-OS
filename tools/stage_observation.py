"""Consume a collected saved derivative; never re-execute its operation."""
import base64,json,re
from pathlib import Path
from stage_io import require,pinned,parse,sha
OWNER_CHECKS=['terminal_readback','current_invocation','current_input','resource_attempts','command_physical']
OWNER_RELEASES=['child_socket_parent_copy','gate_read_parent','gate_write_parent','operation:stdout','operation:stderr','command:stdout','command:stderr','parent_socket','selector','kqueue']
OWNER_ARGV_KEYS=['size','sha256','protected_size','protected_sha256']
BINDING_KEYS=['invocation','registration','assessor','protected_argv_sha256','raw_sha256']
def member_bytes(text,key):
 # Locate the original top-level JSON value without reserializing it.
 decoder=json.JSONDecoder();i=0
 while text[i].isspace():i+=1
 require(text[i]=='{','SAVED_LITERAL_OBJECT');i+=1;found=None;seen=set()
 while True:
  while text[i].isspace():i+=1
  if text[i]=='}':break
  name,end=decoder.raw_decode(text,i);require(type(name) is str and name not in seen,'SAVED_LITERAL_KEY');seen.add(name);i=end
  while text[i].isspace():i+=1
  require(text[i]==':','SAVED_LITERAL_COLON');i+=1
  while text[i].isspace():i+=1
  start=i;_,i=decoder.raw_decode(text,i)
  if name==key:found=text[start:i].encode()
  while text[i].isspace():i+=1
  if text[i]=='}':break
  require(text[i]==',','SAVED_LITERAL_SEPARATOR');i+=1
 require(found is not None,'SAVED_LITERAL_FIELD');return found
def validate(o,result,receipt,rows):
 require(set(o)=={'result','receipt','raw','registration','execution'},'OBSERVATION_BINDING_SCHEMA')
 raw=pinned(o['raw'],rows);reg=parse(pinned(o['registration'],rows));execution=parse(pinned(o['execution'],rows))
 protocol=reg['protocol']
 require(protocol['owner_schema']=='FIXED_SUPERVISION_RETURN/2' and protocol['owner_assessment_schema']=='SUPERVISION_ASSESSMENT/1' and protocol['owner_checks']==OWNER_CHECKS and protocol['owner_release_names']==OWNER_RELEASES and protocol['owner_argv_keys']==OWNER_ARGV_KEYS and protocol['binding_keys']==BINDING_KEYS,'SAVED_PROTOCOL_CONTRACT')
 require(execution['schema']=='INDEPENDENT_DERIVATIVE_EXECUTION/1' and execution['state']=='SAVED_OBSERVATION_PASS','SAVED_EXECUTION_STATE')
 literal=execution['literal'];require(type(literal) is str and len(literal.encode())<=131072,'SAVED_LITERAL_BOUND')
 spec=parse(literal.encode());argv_raw=member_bytes(literal,'argv');argv=parse(argv_raw)
 ends=execution['ends'];translated={'work_wall_ms':ends['work'],'outer_wall_ms':ends['outer'],'batch_wall_ms':ends['batch'],'end':ends.get('end')}
 require(argv==spec['expected_argv']==execution['spec']['argv'] and spec=={**execution['spec'],'ends':translated,'registration_sha256':execution['registration']},'SAVED_INPUT_BINDING')
 require(type(argv) is list and len(argv)==6 and argv[1]=='-B','SAVED_ARGV_SHAPE')
 packet=parse(raw);require(argv[4].encode()==raw and packet==execution['packet'],'SAVED_PACKET_BYTES')
 require(packet['kind']=='saved_observation' and packet['mode']=='normal' and packet['action']=='saved' and packet['fault'] is None and packet['variant'] is None and packet['compile_request'] is False,'SAVED_MODE_SCOPE')
 selected=[r for r in reg['rows'] if r['subject']['invocation']==spec['invocation']]
 require(len(selected)==1 and selected[0]['packet']==packet and selected[0]['mode']=='normal' and argv[3]==selected[0]['root']+'/subject','SAVED_REGISTERED_INPUT')
 require(execution['spec']=={**selected[0]['subject'],'argv':argv,'expected_argv':argv},'SAVED_REGISTERED_SPEC')
 expected={'invocation':spec['invocation'],'registration':o['registration']['sha256'],'assessor':reg['assessor'],'protected_argv_sha256':sha(argv_raw),'raw_sha256':sha(raw)}
 require(list(receipt['binding'])==reg['protocol']['binding_keys'],'SAVED_BINDING_ORDER')
 require(execution['registration']==expected['registration'] and receipt['mode']=='normal' and receipt['binding']==expected,'OBSERVATION_FULL_BINDING')
 require(argv[2]==reg['assessor']['path']==result['source'] and result['assessment_invocation']==spec['invocation'],'SAVED_ASSESSOR_BINDING')
 require(parse(argv[5].encode())=={'invocation':spec['invocation'],'registration':expected['registration']},'SAVED_META_BINDING')
 pinned(reg['assessor'],rows)
 # The historical executable/helper pins come from the registered input,
 # independently of the returned node's claimed prefix or argv digest.
 handoff=str(Path(reg['assessor']['path']).parent/'accepted/exec_handoff.py')
 pinmap={r['path']:r for r in spec['pins']}
 require(len(pinmap)==len(spec['pins']) and argv[0] in pinmap and handoff in pinmap and pinmap[handoff] in reg['source'] and spec['allowed_images']==[argv[0]],'SAVED_HANDOFF_SOURCE')
 pinned(pinmap[argv[0]],rows);pinned(pinmap[handoff],rows)
 returns=execution['returns'];require(type(returns) is list and 0<len(returns)<=9 and type(returns[-1]['exit_code']) is int and returns[-1]['exit_code']==0 and not returns[-1].get('session_id'),'SAVED_TRUE_TOOL_TERMINAL')
 owner=parse(''.join(r['output'] for r in returns).encode());require(owner['schema']=='FIXED_SUPERVISION_RETURN/2' and owner['invocation']==spec['invocation'] and owner['input_sha256']==sha(literal.encode()) and owner['registration_sha256']==expected['registration'],'SAVED_OWNER_INPUT')
 require(owner['accepted'] is True and owner['physical_collection'] is True and owner['within_original_end'] is True and owner['errors']['primary'] is None and not owner['errors']['secondaries'] and owner['finished']<owner['outer_end'] and owner['work_end']<=owner['outer_end']-1,'SAVED_OWNER_COLLECTION')
 require(set(owner['nodes'])=={'operation','command'},'SAVED_OWNER_GRAPH')
 for node in owner['nodes'].values():
  require(type(node['exit']) is int and node['exit']==0 and type(node['pid']) is int and type(node['parent']) is int and all(type(node['acquired'][k]) is int for k in ['pid','pgid','ppid']) and node['physical_collection'] is True and node['group_absent'] is True and node['eof']==['stderr','stdout'] and node['acquired']['pid']==node['pid']==node['acquired']['pgid'] and node['acquired']['ppid']==node['parent'] and node['pid']!=reg['protected_pid'],'SAVED_NODE_COLLECTION')
  for name in ['stdout','stderr']:
   encoded=node['streams'][name];require(type(encoded) is str and len(encoded)<=65536,'SAVED_STREAM_BOUND')
   require(sha(base64.b64decode(encoded,validate=True))==node['streams_sha256'][name],'SAVED_STREAM_DIGEST')
 command=owner['nodes']['command'];binding=command['argv_binding']
 require(type(binding) is dict and set(binding)==set(OWNER_ARGV_KEYS) and type(binding['size']) is int and type(binding['protected_size']) is int,'SAVED_OWNER_ARGV_SCHEMA')
 require(binding['protected_sha256']==sha(argv_raw) and binding['protected_size']==len(argv_raw),'SAVED_COLLECTED_ARGV')
 prefix=command['argv_prefix']
 require(type(prefix) is list and len(prefix)==4 and prefix[:3]==[argv[0],'-B',handoff] and type(prefix[3]) is str and re.fullmatch(r'[0-9]+',prefix[3]) is not None,'SAVED_HANDOFF_PREFIX')
 # Handoff wire is the fixed compact string-array encoding of the checked
 # prefix plus the ORIGINAL argv value text. Numeric/packet JSON is never
 # decoded and reserialized to establish byte identity.
 handed=json.dumps(prefix+[argv_raw.decode('utf-8')],ensure_ascii=False,separators=(',',':')).encode()
 require(binding['sha256']==sha(handed) and binding['size']==len(handed),'SAVED_FULL_HANDOFF')
 require(parse(base64.b64decode(command['streams']['stdout'],validate=True))==receipt==execution['receipt'],'SAVED_COLLECTED_RECEIPT')
 protocol=reg['protocol'];require(len(owner['releases'])==len(protocol['owner_release_names']) and {r['name'] for r in owner['releases']}==set(protocol['owner_release_names']) and all(r['attempts']==1 and r['state']=='RELEASED' for r in owner['releases']),'SAVED_RELEASES')
 response=owner['response'];a=response.get('assessment')
 require(response['invocation']==spec['invocation'] and response['input_sha256']==owner['input_sha256'] and response['accepted'] is True and type(a) is dict and a.get('schema')=='SUPERVISION_ASSESSMENT/1' and a.get('invocation')==spec['invocation'] and a.get('input_sha256')==owner['input_sha256'] and a.get('PASS') is True and type(a.get('checks')) is dict and set(a['checks'])==set(OWNER_CHECKS) and all(v is True for v in a['checks'].values()),'SAVED_REQUIRED_ASSESSMENT')
 return {'invocation':spec['invocation'],'argv_sha256':sha(argv_raw),'packet_sha256':sha(raw),'mode':'normal','scope':'SAVED_DERIVATIVE_ONLY'}
