/* Genuine coordinator code-mode caller. No live call is made merely by loading.
 * Results stay in session memory until the bounded installed receiver records
 * a configured-member observation. That attestation is not a server signature.
 * Never retry an uncertain challenge or allocate another enrollment/revoke ID.
 */
async function pairingMCP(tools, plan) {
  const names={
    challenge:'mcp__codex_apps__ai_engineering_os___work_relay__ai_engineering_os_work_relay_pairing_challenge',
    enroll:'mcp__codex_apps__ai_engineering_os___work_relay__ai_engineering_os_work_relay_pairing_enroll',
    status:'mcp__codex_apps__ai_engineering_os___work_relay__ai_engineering_os_work_relay_pairing_status',
    revoke:'mcp__codex_apps__ai_engineering_os___work_relay__ai_engineering_os_work_relay_pairing_revoke'
  };
  const result=status=>({schema:1,status,execution_authority:false});
  const quote=s=>{if(typeof s!=='string'||!s.length||/[\x00-\x1f\x7f]/.test(s))throw Error();return "'"+s.replace(/'/g,"'\\''")+"'";};
  const values=s=>(s||'').trim().split(/\r?\n/).map(x=>{try{return JSON.parse(x);}catch{return null;}}).filter(Boolean);
  let released=false, liveSession=null;
  try {
    if(!plan || !names[plan.action] || typeof tools[names[plan.action]]!=='function' ||
       typeof tools.exec_command!=='function' || typeof tools.write_stdin!=='function')return result('P1_TOOL_OR_CHANNEL_UNAVAILABLE');
    const command=verb=>[plan.entry,'chat',verb,'--config',plan.config,'--operation-id',plan.operation_id].map(quote).join(' ');
    const release=await tools.exec_command({cmd:command('pairing-dispatch'),yield_time_ms:1000,max_output_tokens:3000});
    liveSession=release.session_id||null;
    let done=release, raw=release.output||'';
    for(let i=0;i<35 && done.session_id && done.exit_code===undefined;i++){
      done=await tools.write_stdin({session_id:done.session_id,chars:'',yield_time_ms:1000,max_output_tokens:3000});raw+=done.output||'';
      if(raw.length>16384)return result('P1_RELEASE_PROTOCOL_REJECTED');
    }
    const call=values(raw).find(v=>v.status==='P1_CALL_RELEASED');
    if(done.exit_code!==undefined)liveSession=null;
    if(done.exit_code!==0||!call||call.operation_id!==plan.operation_id||call.tool!==names[plan.action])return result('P1_ORIGINAL_OPERATION_REQUIRED');
    released=true;
    const wrapper=await tools[call.tool](call.arguments);
    async function transfer(verb, observation_ref) {
    let raw; let start=await tools.exec_command({cmd:command(verb),tty:true,yield_time_ms:1000,max_output_tokens:1000});
    const session=start.session_id;liveSession=session||null;if(!session)return result('P1_ORIGINAL_OBSERVATION_REQUIRED');
    raw=start.output||'';
    for(let i=0;i<10&&!values(raw).some(v=>v.status==='READY');i++){
      start=await tools.write_stdin({session_id:session,chars:'',yield_time_ms:1000,max_output_tokens:1000});raw+=start.output||'';
      if(start.exit_code!==undefined||raw.length>8192)break;
    }
    const ready=values(raw).find(v=>v.status==='READY');
    if(!ready||ready.operation_id!==plan.operation_id||!/^[0-9a-f-]{36}$/.test(ready.channel))return result('P1_RECEIVER_BINDING_MISMATCH');
    const body=JSON.stringify({schema:1,operation_id:plan.operation_id,channel:ready.channel,tool:call.tool,arguments:call.arguments,wrapper,observation_ref});
    const size=unescape(encodeURIComponent(body)).length;if(size>8192)return result('P1_RESULT_TOO_LARGE');
    let observed=await tools.write_stdin({session_id:session,chars:String(size)+'\n'+body,yield_time_ms:1000,max_output_tokens:1000});raw=observed.output||'';
    for(let i=0;i<35&&observed.exit_code===undefined;i++){
      observed=await tools.write_stdin({session_id:session,chars:'',yield_time_ms:1000,max_output_tokens:1000});raw+=observed.output||'';
      if(raw.length>8192)return result('P1_RECEIVER_PROTOCOL_REJECTED');
    }
    const receipt=values(raw).find(v=>v.status==='P1_OBSERVATION_COMMITTED'&&v.operation_id===plan.operation_id);
    if(observed.exit_code!==undefined)liveSession=null;
    if(observed.exit_code!==0||!receipt)throw Error();
    return receipt;
    }
    // Only the genuine coordinator authors this explicit observation after its
    // own tool call. The import receiver cannot author its own provenance.
    const attested=await transfer('pairing-attest',null);
    if(attested.state!=='COORDINATOR_ATTESTED'||!attested.observation_ref)return result('P1_ORIGINAL_OBSERVATION_REQUIRED');
    const receipt=await transfer('pairing-receive',attested.observation_ref);
    if(!receipt.state)return result('P1_ORIGINAL_OBSERVATION_REQUIRED');
    return {...result('P1_OBSERVATION_COMMITTED'),operation_id:plan.operation_id,state:receipt.state};
  } catch(_) {return result(released?'P1_ORIGINAL_OUTCOME_REQUIRED':'P1_CHANNEL_UNAVAILABLE');}
  finally {
    // Reject an incomplete frame and collect the owned bounded child. No signal
    // by executable name, unrelated process lookup or channel reuse is involved.
    if(liveSession!==null) {
      try {
        let end=await tools.write_stdin({session_id:liveSession,chars:'0\n',yield_time_ms:1000,max_output_tokens:1000});
        for(let i=0;i<35&&end.exit_code===undefined;i++)end=await tools.write_stdin({session_id:liveSession,chars:'',yield_time_ms:1000,max_output_tokens:1000});
      } catch(_) {} // The owned receiver also enforces its own finite deadline.
    }
  }
}
if(typeof module!=='undefined')module.exports={pairingMCP};
