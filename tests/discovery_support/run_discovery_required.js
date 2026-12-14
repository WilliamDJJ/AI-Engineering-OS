const b=load('required_discovery_bundle'),gateSource=load('required_discovery_gate_source');
if(!b||load('required_discovery_consumed'))throw Error('MISSING_OR_CONSUMED');
store('required_discovery_consumed',true);
const G=new Function('bundle',gateSource)(b),R=b.registration,start=Date.now(),end=start+35000;
const record={schema:'PUBLIC_OWNER_SOURCE_EXECUTION/1',registration_sha256:b.sha256,start_ms:start,end_ms:end,rows:[],state:'IN_FLIGHT'};store('required_discovery_record',record);
async function run(cmd,workdir,current,role){
 if(Date.now()>=end-1000)throw Error('ORIGINAL_BATCH_END');
 const call={role,cmd,returns:[]};current.calls.push(call);store('required_discovery_record',record);
 let r=await tools.exec_command({cmd,workdir,login:false,yield_time_ms:1000,max_output_tokens:50000});call.returns.push(r);store('required_discovery_record',record);
 for(let i=0;r.session_id&&i<8;i++){r=await tools.write_stdin({session_id:r.session_id,chars:'',yield_time_ms:1000,max_output_tokens:50000});call.returns.push(r);store('required_discovery_record',record);}
 if(r.session_id)throw Error('UNKNOWN_SESSION');return call.returns;
}
try{
 for(const row of R.rows){
  const now=Date.now(),limit={work:row.mode==='expired'?now-10:now+(row.mode==='shorter_end'?1400:3000),outer:row.mode==='shorter_end'?now+2400:now+5000,batch:end},current={mode:row.mode,calls:[],ends:limit};record.rows.push(current);
  const returns=await run(G.command([b.python,'-B',b.workspace+'/discovery_entry.py',JSON.stringify(row.config),JSON.stringify(limit)]),b.workspace,current,'public_route');current.raw=returns;store('required_discovery_record',record);
  const packet={kind:'compiler_route',mode:row.mode,config:row.config_value,tool_returns:returns,ends:limit,source_sha256:R.source_sha256,registered_source_sha256:R.source_sha256};
  const meta={invocation:row.assessor_invocation,registration:b.sha256},argv=[b.python,'-B',b.workspace+'/discovery_required.py',row.oracle_dir,JSON.stringify(packet),JSON.stringify(meta)];
  const ae={work:Math.min(Date.now()+3000,limit.outer-1000),outer:limit.outer,batch:end},spec={mode:'oracle',purpose:'inert_control',invocation:meta.invocation,argv,expected_argv:argv,pins:R.pins,cwd:b.workspace,output:row.assessor_output,fault:null,graph:{operation:1,command:1,descendants:0},daemon_pid:R.protected_pid,protected_identity:R.protected_identity,allowed_images:[b.python],max_exec_events:1,stream_cap:262144,environment:{}};
  const literal=JSON.stringify(G.selected(spec,ae));if(unescape(encodeURIComponent(literal)).length>131072)throw Error('INPUT_CAP');
  const actual=await run(G.command([b.python,'-B',b.workspace+'/accepted/owner_entry.py',literal]),b.workspace,current,'required_assessor');current.assessor={actual,packet,spec,ends:ae};store('required_discovery_record',record);
  current.required=G.validateRequired(actual,packet,spec,ae);current.state='ASSESSED_PASS';store('required_discovery_record',record);
 }
 record.state='BUILDER_SOURCE_PASS';
}catch(e){record.state='STOPPED_CONSUMED';record.failure=String(e);}
record.finished_ms=Date.now();store('required_discovery_record',record);text({state:record.state,groups:record.rows.length,elapsed_ms:record.finished_ms-start,failure:record.failure??null});
