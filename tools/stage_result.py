"""Typed observations of an original owner record; never a success substitute.

Missing evidence is UNKNOWN or NOT_EVALUATED, not an observed false. Separate
owners retain their own error occurrence chains; no cross-owner ordering is
invented. The strict purpose-specific required checks still decide acceptance.
"""
def state(value):
 return 'OBSERVED_TRUE' if value is True else 'OBSERVED_FALSE' if value is False else 'UNKNOWN'

def missing_summary(owner,authenticated=False):
 response=owner.get('response')
 if type(response) is not dict:return 'RESPONSE_ABSENT' if response is None else 'RESPONSE_SCHEMA'
 if response.get('summary') is not None:return None if type(response['summary']) is dict else 'MANIFEST_REFERENCE_SCHEMA'
 if response.get('accepted') is True or owner.get('accepted') is True:return 'CONTRADICTORY_SUCCESS'
 if not authenticated:return 'MANIFEST_NOT_PRODUCED_OUTCOME_UNKNOWN'
 if owner.get('deadline_stop') is True:return 'ORIGINAL_END_EXPIRED_MANIFEST_NOT_PRODUCED'
 if owner.get('physical_collection') is not True:return 'MANIFEST_NOT_PRODUCED_COLLECTION_UNKNOWN'
 nodes=owner.get('nodes')
 if type(nodes) is not dict:return 'MANIFEST_NOT_PRODUCED_OUTCOME_UNKNOWN'
 commands=[v for k,v in nodes.items() if k.startswith('command')]
 if not commands:
  return 'PRECOMMAND_FAILURE_MANIFEST_NOT_PRODUCED' if owner.get('accepted') is False and response.get('accepted') is False and set(nodes)=={'operation'} else 'MANIFEST_NOT_PRODUCED_OUTCOME_UNKNOWN'
 if not all(type(n) is dict and n.get('physical_collection') is True and type(n.get('exit')) is int for n in commands):return 'MANIFEST_NOT_PRODUCED_OUTCOME_UNKNOWN'
 if any(n['exit']!=0 for n in commands):return 'COMMAND_FAILED_MANIFEST_NOT_PRODUCED'
 if response.get('accepted') is False:return 'OPERATION_FAILED_AFTER_COMMAND_SUCCESS_MANIFEST_NOT_PRODUCED'
 return 'MANIFEST_NOT_PRODUCED_OUTCOME_UNKNOWN'

def facets(capture,authenticated=False):
 r=capture.get('result') if type(capture) is dict else None
 r=r if type(r) is dict else {}
 o=r.get('record');o=o if type(o) is dict else {}
 response=o.get('response');valid=type(response) is dict
 nodes=o.get('nodes');nodes=nodes if type(nodes) is dict else {}
 commands=[v for k,v in nodes.items() if k.startswith('command') and type(v) is dict]
 exits=[v.get('exit') for v in commands]
 success=(all(type(x) is int and x==0 for x in exits) if commands and all(type(x) is int for x in exits) else None)
 summary=response.get('summary') if valid else None
 diagnosis=missing_summary(o,authenticated)
 chains={name:value for name,value in [('owner',o.get('errors')),('operation',response.get('errors') if valid else None),('capture',r.get('capture_errors'))]}
 result={'schema':'PUBLIC_RESULT_FACETS/1','physical_collection':state(o.get('physical_collection')),
  'command_success':state(success) if commands else 'NOT_EVALUATED','original_end_expired':state(o.get('deadline_stop')),
  'owner_accepted':state(o.get('accepted')),'operation_accepted':state(response.get('accepted')) if valid else 'UNKNOWN',
  'response_mapping':state(valid) if response is not None else 'UNKNOWN','manifest_present':state(type(summary) is dict) if valid else 'NOT_EVALUATED',
  'diagnosis':diagnosis,'error_chains':chains,'cross_owner_order':'NOT_INFERRED',
  'release_evidence':{'owner':o.get('releases'),'operation':response.get('resources') if valid else None,'capture':r.get('capture_releases')},
  'acceptance_authority':False,'record_binding':'VALIDATED' if authenticated else 'UNKNOWN'}
 if not authenticated:
  for key in ('physical_collection','command_success','original_end_expired','owner_accepted','operation_accepted'):result[key]='UNKNOWN'
 return result

def required_summary(owner,authenticated=False):
 from stage_io import require
 response=owner.get('response')
 require(type(response) is dict,'RESPONSE_ABSENT' if response is None else 'RESPONSE_SCHEMA')
 summary=response.get('summary')
 if summary is None:
  require(False,missing_summary(owner,authenticated))
 require(type(summary) is dict and set(summary)=={'path','size','sha256'},'MANIFEST_REFERENCE_SCHEMA')
 return response,summary


def record_binding(value,registered,plan,expected):
 """Authenticate original identity, argv, streams and role before facet use."""
 import base64,json
 from pathlib import Path
 from stage_io import sha
 try:
  o=value['result']['record'];nodes=o['nodes']
  if o['schema']!='FIXED_SUPERVISION_RETURN/1' or o['invocation']!=registered['invocation'] or o['registration_sha256']!=registered['admission']['sha256'] or o['input_sha256']!=expected:return False
  if type(nodes) is not dict or not nodes or not set(nodes)<={'operation','command_0'}:return False
  for n in nodes.values():
   a=n['acquired']
   if a['pid']!=n['pid'] or a['pgid']!=n['pid'] or a['ppid']!=n['parent'] or n['pid']==registered['protected_pid']:return False
   if n['exit'] is not None and type(n['exit']) is not int:return False
   if set(n['streams'])!={'stdout','stderr'} or set(n['streams_sha256'])!={'stdout','stderr'}:return False
   for name,b in n['streams'].items():
    raw=base64.b64decode(b,validate=True)
    if len(raw)>262144 or sha(raw)!=n['streams_sha256'][name]:return False
  response=o.get('response')
  if type(response) is dict and (response.get('invocation')!=registered['invocation'] or response.get('input_sha256')!=expected):return False
  if 'command_0' in nodes:
   purpose=registered.get('purpose','dependency-discovery');jobs=o['job_plan']['jobs']
   if len(jobs)!=1 or o['job_plan']['purpose']!=purpose or o['job_plan']['plan_sha256']!=registered['admission']['sha256']:return False
   if purpose=='object-compilation-observation':
    import stage_object as module
    args=module.argv(plan);conf=module.boundary(args,plan['common'],str(Path(plan['output'])/'entry/native_object.o'));role='native_object'
   elif purpose=='dependency-discovery':
    import stage_discovery as module
    args=module.logical_argv(plan);conf=module.boundary(args,plan['common']);role='dependency_scan'
   else:return False
   if jobs[0]['argv']!=args or jobs[0]['confinement']!=conf or jobs[0]['role']!=role:return False
   handoff=nodes['command_0']['argv']
   if len(handoff)!=5 or handoff[1:3]!=['-B',str(Path(__file__).with_name('stage_exec.py'))] or not handoff[3].isdigit() or handoff[4]!=json.dumps(conf,separators=(',',':')):return False
  return True
 except (ValueError,KeyError,TypeError,AttributeError):return False
