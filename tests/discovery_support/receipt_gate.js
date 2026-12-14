const R=bundle.registration, P=R.protocol, W=bundle.workspace, E=bundle.evidence, PY=bundle.python;
const quote=s=>"'"+String(s).replaceAll("'","'\\''")+"'";
const command=a=>a.map(quote).join(' ');
function sha256(value){
 const raw=unescape(encodeURIComponent(value)),bytes=Array.from(raw,c=>c.charCodeAt(0)),length=bytes.length*8;
 const K=[0x428a2f98,0x71374491,0xb5c0fbcf,0xe9b5dba5,0x3956c25b,0x59f111f1,0x923f82a4,0xab1c5ed5,0xd807aa98,0x12835b01,0x243185be,0x550c7dc3,0x72be5d74,0x80deb1fe,0x9bdc06a7,0xc19bf174,0xe49b69c1,0xefbe4786,0x0fc19dc6,0x240ca1cc,0x2de92c6f,0x4a7484aa,0x5cb0a9dc,0x76f988da,0x983e5152,0xa831c66d,0xb00327c8,0xbf597fc7,0xc6e00bf3,0xd5a79147,0x06ca6351,0x14292967,0x27b70a85,0x2e1b2138,0x4d2c6dfc,0x53380d13,0x650a7354,0x766a0abb,0x81c2c92e,0x92722c85,0xa2bfe8a1,0xa81a664b,0xc24b8b70,0xc76c51a3,0xd192e819,0xd6990624,0xf40e3585,0x106aa070,0x19a4c116,0x1e376c08,0x2748774c,0x34b0bcb5,0x391c0cb3,0x4ed8aa4a,0x5b9cca4f,0x682e6ff3,0x748f82ee,0x78a5636f,0x84c87814,0x8cc70208,0x90befffa,0xa4506ceb,0xbef9a3f7,0xc67178f2];
 let h=[0x6a09e667,0xbb67ae85,0x3c6ef372,0xa54ff53a,0x510e527f,0x9b05688c,0x1f83d9ab,0x5be0cd19];bytes.push(128);while(bytes.length%64!==56)bytes.push(0);
 for(let i=7;i>=0;i--)bytes.push(i>=4?0:(length>>>(i*8))&255);
 const R=(x,n)=>(x>>>n)|(x<<(32-n));
 for(let offset=0;offset<bytes.length;offset+=64){
  let w=[];for(let i=0;i<16;i++)w[i]=(bytes[offset+i*4]<<24)|(bytes[offset+i*4+1]<<16)|(bytes[offset+i*4+2]<<8)|bytes[offset+i*4+3];
  for(let i=16;i<64;i++){const a=w[i-15],z=w[i-2];w[i]=(w[i-16]+(R(a,7)^R(a,18)^(a>>>3))+w[i-7]+(R(z,17)^R(z,19)^(z>>>10)))|0;}
  let[a,c,d,e,f,g,j,k]=h;
  for(let i=0;i<64;i++){const t=(k+(R(f,6)^R(f,11)^R(f,25))+((f&g)^(~f&j))+K[i]+w[i])|0,u=((R(a,2)^R(a,13)^R(a,22))+((a&c)^(a&d)^(c&d)))|0;k=j;j=g;g=f;f=(e+t)|0;e=d;d=c;c=a;a=(t+u)|0;}
  h=h.map((v,i)=>(v+[a,c,d,e,f,g,j,k][i])|0);
 }
 return h.map(v=>(v>>>0).toString(16).padStart(8,'0')).join('');
}

function decodeASCII(value){
 if(typeof value!=='string'||value.length>65536||!/^([A-Za-z0-9+/]{4})*([A-Za-z0-9+/]{2}==|[A-Za-z0-9+/]{3}=)?$/.test(value))throw Error('ASSESSMENT_WIRE_BOUND');
 const alphabet='ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/',bytes=[];
 for(let i=0;i<value.length;i+=4){const n=(alphabet.indexOf(value[i])<<18)|(alphabet.indexOf(value[i+1])<<12)|((value[i+2]==='='?0:alphabet.indexOf(value[i+2]))<<6)|(value[i+3]==='='?0:alphabet.indexOf(value[i+3]));bytes.push((n>>>16)&255);if(value[i+2]!=='=')bytes.push((n>>>8)&255);if(value[i+3]!=='=')bytes.push(n&255);}
 if(bytes.some(x=>x>127))throw Error('NON_ASCII_ASSESSMENT_WIRE');return bytes.map(x=>String.fromCharCode(x)).join('');
}
function decodeAssessment(value){
 const wire=decodeASCII(value),parsed=JSON.parse(wire);
 // Closed ASCII mode/check/hash alphabet: canonical equality also rejects duplicate keys and alternate/nonfinite shapes.
 if(wire.replace(/\s/g,'')!==JSON.stringify(parsed))throw Error('NONCANONICAL_ASSESSMENT');return parsed;
}
function summaries(a){return a.map(x=>({exit_code:x.exit_code??null,session_id:x.session_id??null,chunk_id:x.chunk_id??null,output_sha256:sha256(x.output),output_size:unescape(encodeURIComponent(x.output)).length}));}
function assessmentProjection(value){return Object.fromEntries(P.binding_keys.map(k=>[k,value[k]]));}
function exactKeys(o,n){return o!==null&&typeof o==='object'&&!Array.isArray(o)&&JSON.stringify(Object.keys(o).sort())===JSON.stringify([...n].sort());}
function requiredNames(packet){
 if(packet.kind==='saved_observation')return R.saved_checks;
 if(packet.kind==='saved_control')return R.control_checks;
 if(packet.kind==='target_control')return R.control_checks;
 if(packet.kind==='confinement')return R.confinement_checks;
 if(packet.kind==='confinement_edge')return R.edge_checks;
 if(packet.kind==='compiler_route')return R.route_checks;
 if(packet.kind==='target_info')return R.target_checks;
 if(packet.kind==='gate_commit')return ['prior_required_pass','raw_bound','current_invocation','current_registration','commit_readback'];
 if(packet.kind==='gate_control'){const n=['actual_work_collected','actual_oracle_terminal','same_required_gate','gate_outcome','raw_before_assessment','attempt_consumed','following_submission','following_effect','no_following_attempt','hold_durable','true_response_preserved','reentry_refused'];if(packet.reentries.length)n.push('fresh_process_and_plan');if(packet.direct_reentries?.length)n.push('direct_dependent_refusal');n.push('acceptance_required','closed_imports','once_only_permit','inherited_ceiling');if(packet.mode==='namespace')n.push('namespace_isolation');return n;}
 if(packet.kind==='cli'){
  const n=['true_terminal','actual_public_path','no_materialization','no_attempt','original_ends'];
  if(['help','usage','unknown_argument'].includes(packet.mode)){n.push('bound_invocation','informational_schema','bounded_output');if(packet.mode==='help')n.push('usable_help','documented_options');else n.push('syntax_diagnostic');}else n.push('silent_preacquisition');return n;
 }
 if(packet.kind!=='stage')return ['true_terminal','accepted','collected','original_ends','source_epoch'];
 const n=['true_terminal','first_outcome','no_replay','source_epoch','original_ends','all_collected','protected_daemon','no_native','reserve','owner_release_attempts','actual_stdout_collected'];
 if(['positive','unrelated','ambient_short'].includes(packet.mode))n.push('complete_large_manifest','bounded_public_output','required_receipt','compiler_once');
 if(packet.mode==='ambient_short')n.push('inherited_end');
 if(['stdout_block','failure_block','close_block'].includes(packet.mode))n.push('reached_witness','forced_collection');
 if(packet.mode==='failure_block')n.push('original_failure_retained');
 if(packet.mode==='output_hostile')n.push('output_occurrence_order','public_close_once');return n;
}
function selected(spec,limit){return {...spec,ends:{work_wall_ms:limit.work,outer_wall_ms:limit.outer,batch_wall_ms:limit.batch,end:limit.end??null},registration_sha256:bundle.sha256};}
// Sole advancement gate. Ordinary work, faulty required producers, and the
// control oracle ALL enter this exact function, using actual received tools.
function validateRequired(returns,packet,spec,limit){
 if(!returns.length||returns.at(-1).exit_code!==0||returns.at(-1).session_id||returns.some(r=>typeof r.output!=='string'))throw Error('REQUIRED_TOOL_UNKNOWN_OR_FAILED');
 const v=JSON.parse(returns.map(x=>x.output).join('')),hash=sha256(JSON.stringify(selected(spec,limit)));
 if(v.schema!==P.owner_schema||v.invocation!==spec.invocation||v.input_sha256!==hash||v.registration_sha256!==bundle.sha256||v.accepted!==true||v.physical_collection!==true||v.within_original_end!==true||v.errors.primary!==null||v.errors.secondaries.length)throw Error('CURRENT_REQUIRED_OWNER');
 if(!exactKeys(v.nodes,['operation','command']))throw Error('REQUIRED_GRAPH');
 for(const n of Object.values(v.nodes)){
  if(n.exit!==0||n.physical_collection!==true||n.group_absent!==true||JSON.stringify(n.eof)!==JSON.stringify(['stderr','stdout'])||n.pid===R.protected_pid||n.acquired.ppid!==n.parent||n.acquired.pgid!==n.pid||n.acquired.pid!==n.pid)throw Error('REQUIRED_RESOURCE_COMPLETENESS');
  for(const name of ['stdout','stderr']){const wire=decodeASCII(n.streams[name]);if(sha256(wire)!==n.streams_sha256[name])throw Error('REQUIRED_OUTPUT_DIGEST');}
 }
 if(!Array.isArray(v.releases)||v.releases.length!==P.owner_release_names.length||JSON.stringify(v.releases.map(x=>x.name).sort())!==JSON.stringify([...P.owner_release_names].sort())||v.releases.some(x=>x.attempts!==1||x.state!=='RELEASED'))throw Error('REQUIRED_RELEASE_COMPLETENESS');
 const response=v.response,a=response?.assessment;
 if(response?.invocation!==spec.invocation||response.input_sha256!==hash||response.accepted!==true||a?.schema!=='SUPERVISION_ASSESSMENT/1'||a.invocation!==spec.invocation||a.input_sha256!==hash||a.PASS!==true||!exactKeys(a.checks,P.owner_checks)||Object.values(a.checks).some(x=>x!==true))throw Error('REQUIRED_OWNER_ASSESSMENT');
 if(!exactKeys(v.nodes.command.argv_binding,P.owner_argv_keys))throw Error('REQUIRED_OWNER_ARGV_SCHEMA');
 if(v.nodes.command.argv_binding.protected_sha256!==sha256(JSON.stringify(spec.argv))||v.nodes.command.argv_binding.protected_size!==unescape(encodeURIComponent(JSON.stringify(spec.argv))).length)throw Error('PROTECTED_REQUIRED_ARGV');
 const prefix=v.nodes.command.argv_prefix,handed=JSON.stringify([...(prefix??[]),JSON.stringify(spec.argv)]);
 if(!Array.isArray(prefix)||prefix.length!==4||JSON.stringify(prefix.slice(0,3))!==JSON.stringify([PY,'-B',W+'/accepted/exec_handoff.py'])||!/^\d+$/.test(prefix[3])||v.nodes.command.argv_binding.sha256!==sha256(handed)||v.nodes.command.argv_binding.size!==unescape(encodeURIComponent(handed)).length)throw Error('PROTECTED_REQUIRED_HANDOFF');
 const q=decodeAssessment(v.nodes.command.streams.stdout),binding=assessmentProjection({invocation:spec.invocation,registration:bundle.sha256,assessor:packet.kind==='gate_commit'?R.dependency_source:R.assessor,handoff_prefix:[PY,'-B',W+'/accepted/exec_handoff.py'],protected_argv_sha256:sha256(JSON.stringify(spec.argv)),raw_sha256:sha256(JSON.stringify(packet))});
 const single=packet.kind==='compiler_route'&&packet.config?.input_schema==='INTEGRATED_STAGING_INPUT/5';
 const limited=single||(packet.kind==='compiler_route'&&packet.config?.input_schema==='INTEGRATED_STAGING_INPUT/4');
 const keys=single?[...P.assessment_keys,'link_process_limit','single_source_sha256']:limited?[...P.assessment_keys,'link_process_limit']:P.assessment_keys;
 if(!exactKeys(q,keys)||q.schema!==(single?'MATRIX_ASSESSMENT/4':limited?'MATRIX_ASSESSMENT/3':P.assessment_schema)||q.mode!==packet.mode||!exactKeys(q.binding,P.binding_keys)||JSON.stringify(q.binding)!==JSON.stringify(binding)||q.PASS!==true||!exactKeys(q.checks,requiredNames(packet))||Object.values(q.checks).some(x=>x!==true))throw Error('REQUIRED_GROUP_ASSESSMENT');
 if(single && (R.schema!=='PUBLIC_DISCOVERY_MATRIX/4'||q.checks.two_commands!==true||
     q.checks.wheel_cli_source_verified!==true||typeof q.single_source_sha256!=='string'||
     !/^[0-9a-f]{64}$/.test(q.single_source_sha256)))throw Error('REQUIRED_WHEEL_CLI_SOURCE');
 if(limited){
  const c=packet.config,w=q.link_process_limit,id=w?.identity,parent=w?.parent;
  const registered=R.rows.find(row=>row.mode===packet.mode);
  if(!registered||JSON.stringify(registered.config_value)!==JSON.stringify(c)
     ||!exactKeys(w,['schema','contract_sha256','invocation','identity','real_uid','effective_uid','resource','resource_id','before','after','request_ends','inherited_end','parent'])
     ||w.schema!=='LINK_PROCESS_LIMIT_OBSERVATION/1'||w.contract_sha256!==c.link_limit_sha256||w.invocation!==c.invocation
     ||w.resource!=='RLIMIT_NPROC'||!Number.isSafeInteger(w.resource_id)||w.resource_id<0
     ||!Number.isSafeInteger(w.real_uid)||w.real_uid<=0||w.real_uid!==w.effective_uid
     ||!exactKeys(id,['pid','ppid','pgid','uid','start_sec','start_usec'])||!Object.values(id).every(Number.isSafeInteger)
     ||id.uid!==w.real_uid||id.pid<=1||id.pgid!==id.pid||id.pid===R.protected_pid
     ||!exactKeys(parent,['pid','before','after'])||parent.pid!==id.ppid||parent.pid===id.pid||parent.pid<=1
     ||JSON.stringify(w.after)!=='[0,0]'||!Array.isArray(w.before)||w.before.length!==2||!w.before.every(Number.isSafeInteger)
     ||JSON.stringify(w.before)!==JSON.stringify(parent.before)||JSON.stringify(parent.before)!==JSON.stringify(parent.after)
     ||!exactKeys(w.request_ends,['work_wall_ms','outer_wall_ms','batch_wall_ms','end'])||w.request_ends.end!==null
     ||w.request_ends.work_wall_ms!==packet.ends.work||w.request_ends.outer_wall_ms!==packet.ends.outer||w.request_ends.batch_wall_ms!==packet.ends.batch
     ||typeof w.inherited_end!=='string'||!Number.isFinite(Number(w.inherited_end))||Number(w.inherited_end)<=0)throw Error('REQUIRED_LINK_PROCESS_LIMIT');
 }
 return q;
}

return {validateRequired,selected,sha256,command};
