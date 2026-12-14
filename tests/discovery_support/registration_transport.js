// Full original file transport for PUBLIC_DISCOVERY_MATRIX/1 and its fixed
// data-acceptance variant. No field projection and no recipe execution.
return function assemble(chunks,expected,sha256){
 const bytes=s=>unescape(encodeURIComponent(s)).length;
 const integer=(n,min,max)=>Number.isSafeInteger(n)&&n>=min&&n<=max;
 if(!Array.isArray(chunks)||!chunks.length||chunks.some(x=>typeof x!=='string'||bytes(x)>49152))throw Error('REGISTRATION_CHUNK_BOUND');
 if(!expected||!integer(expected.size,1,1048576)||typeof expected.sha256!=='string'||!/^[0-9a-f]{64}$/.test(expected.sha256))throw Error('REGISTRATION_FILE_BOUND');
 const raw=chunks.join('');
 if(bytes(raw)!==expected.size||sha256(raw)!==expected.sha256)throw Error('REGISTRATION_FILE_BINDING');
 const r=JSON.parse(raw);
 const keys=['schema','selection','family','rows','source','helpers','pins','assessor','route_checks','protocol','protected_pid','bounds','source_sha256','graph','fit'];
 const twoJob=r?.schema==='PUBLIC_DISCOVERY_MATRIX/4';
 const ordinary=twoJob||r?.schema==='PUBLIC_DISCOVERY_MATRIX/3';
 if(ordinary){
  keys.push('ordinary');const a=r.ordinary;
  if(!a||Object.keys(a).sort().join(',')!=='body,inner_peak_children,node,notice_bytes,selection_id'||a.inner_peak_children!==2||a.notice_bytes!==4096||typeof a.selection_id!=='string'||a.selection_id!==r.selection)throw Error('ORDINARY_REGISTRATION');
  for(const p of [a.body,a.node])if(!p||Object.keys(p).sort().join(',')!=='path,sha256,size'||typeof p.path!=='string'||!integer(p.size,1,p===a.body?32768:268435456)||typeof p.sha256!=='string'||!/^[0-9a-f]{64}$/.test(p.sha256))throw Error('ORDINARY_PIN');
 }
 if(r?.schema==='PUBLIC_DISCOVERY_MATRIX/2'||ordinary){
  keys.push('protected_identity');
  const p=r.protected_identity;
  if(!p||p.pid!==r.protected_pid||Object.keys(p).sort().join(',')!=='pgid,pid,ppid,start_sec,start_usec,status,uid'||Object.values(p).some(v=>!integer(v,0,Number.MAX_SAFE_INTEGER)))throw Error('REGISTRATION_PROTECTED_IDENTITY');
 }
 if(r&&Object.hasOwn(r,'adapter')){
  keys.push('adapter');const a=r.adapter;
  if(!a||a.children!==r.rows.length||a.supervision_output_pipes!==2*r.rows.length||a.peak_children!==1||a.phase!=='after_subject_and_assessor_collected'||a.total_submissions!==r.graph.owners+r.rows.length||a.total_submissions>64||r.graph.children+a.children>128||r.graph.supervision_output_pipes+a.supervision_output_pipes>256)throw Error('ADAPTER_GRAPH_BOUND');
 }
 if(r&&Object.hasOwn(r,'capture_files')){
  keys.push('capture_files');
  const expected={per_record_chunks_max:16,chunk_bytes:262144,index_bytes:131072,record_bytes_max:4194304,records:2,total_new_files_max:34,peak_additional_open_descriptors:4,new_children:0};
  const c=r.capture_files;
  if(!c||Object.keys(c).length!==Object.keys(expected).length+1||Object.keys(expected).some(k=>c[k]!==expected[k])||typeof c.basis!=='string'||!c.basis)throw Error('REGISTRATION_CAPTURE_BOUND');
 }
 if(r&&Object.hasOwn(r,'purpose')){
  keys.push('purpose');
  if(r.purpose!=='actual exact public capture and fixed full required data-only consumer')throw Error('REGISTRATION_PURPOSE');
 }
 if(!r||typeof r!=='object'||Array.isArray(r)||Object.keys(r).length!==keys.length||keys.some(k=>!Object.hasOwn(r,k))||!['PUBLIC_DISCOVERY_MATRIX/1','PUBLIC_DISCOVERY_MATRIX/2','PUBLIC_DISCOVERY_MATRIX/3','PUBLIC_DISCOVERY_MATRIX/4'].includes(r.schema))throw Error('REGISTRATION_FIELDS');
 const pin=p=>p&&typeof p.path==='string'&&integer(p.size,1,Number.MAX_SAFE_INTEGER)&&typeof p.sha256==='string'&&/^[0-9a-f]{64}$/.test(p.sha256);
 if(r.adapter&&(!pin(r.adapter.node)||!pin(r.adapter.driver)||!pin(r.adapter.gate)))throw Error('ADAPTER_SOURCE_PIN');
 if(!pin(r.assessor)||!r.protocol||typeof r.protocol!=='object'||!Array.isArray(r.rows)||!r.rows.length||r.rows.length>32||!Array.isArray(r.route_checks)||!r.route_checks.length||r.route_checks.some(x=>typeof x!=='string'||!x)||new Set(r.route_checks).size!==r.route_checks.length||!integer(r.protected_pid,1,2147483647)||typeof r.fit!=='string'||!r.fit||typeof r.source_sha256!=='string'||!/^[0-9a-f]{64}$/.test(r.source_sha256))throw Error('REGISTRATION_REQUIRED_FIELDS');
 for(const k of ['source','helpers','pins'])if(!Array.isArray(r[k])||!r[k].length||!r[k].every(pin)||new Set(r[k].map(x=>x.path)).size!==r[k].length)throw Error('REGISTRATION_PINS');
 const bounds={source:3,outer:5,batch:35,input:131072,stream:262144};
 if(!r.bounds||Object.keys(r.bounds).length!==5||Object.keys(bounds).some(k=>r.bounds[k]!==bounds[k]))throw Error('REGISTRATION_FINITE_BOUND');
 const g=r.graph,gkeys=['owners','children','supervision_output_pipes','public_capture_pipes','peak_children','command_descendants'];
 if(!g||Object.keys(g).length!==gkeys.length||gkeys.some(k=>!Object.hasOwn(g,k))||!integer(g.owners,1,64)||!integer(g.children,1,128)||!integer(g.supervision_output_pipes,1,256)||!integer(g.public_capture_pipes,1,64)||g.peak_children!==(ordinary?3:2)||g.command_descendants!==0||r.pins.length>20)throw Error('REGISTRATION_FINITE_BOUND');
 let owners=ordinary?1:0,children=0,pipes=0,capture=0;
 for(const row of r.rows){
  const integrated=row?.config_value?.purpose==='integrated-staging-observation';
  const single=integrated&&row.config_value.input_schema==='INTEGRATED_STAGING_INPUT/5';
  if(single!==twoJob)throw Error('REGISTRATION_GRAPH_VERSION');
  if(integrated){
   const c=row.config_value,limited=single||c.input_schema==='INTEGRATED_STAGING_INPUT/4',signed=limited||c.input_schema==='INTEGRATED_STAGING_INPUT/3';
   if(single && (!r.route_checks.includes('two_commands')||!r.route_checks.includes('wheel_cli_source_verified')
      ||r.route_checks.includes('three_commands')||c.commands>2||(c.scope==='native_data_observation'&&c.commands!==2)))throw Error('REGISTRATION_TWO_JOB_GRAPH');
   if(!single && (r.route_checks.includes('wheel_cli_source_verified')||r.route_checks.includes('two_commands')))throw Error('REGISTRATION_GRAPH_VERSION');
   if(!ordinary||(!signed&&c.input_schema!=='INTEGRATED_STAGING_INPUT/2')
      ||signed!==Object.hasOwn(c,'link_review_sha256')
      ||(signed&&!/^[0-9a-f]{64}$/.test(c.link_review_sha256))
      ||limited!==Object.hasOwn(c,'link_limit_sha256')||(limited&&!/^[0-9a-f]{64}$/.test(c.link_limit_sha256))
      ||limited!==r.route_checks.includes('link_process_limit_verified')
      ||signed!==r.route_checks.includes('linker_ad_hoc_verified'))throw Error('INTEGRATED_REGISTRATION_PURPOSE');
  }
  if(!row||typeof row.mode!=='string'||!pin(row.config)||!row.config_value||!integer(row.config_value.commands,0,integrated?3:1)||row.mode!==row.config_value.mode||typeof row.assessor_invocation!=='string'||typeof row.oracle_dir!=='string'||typeof row.assessor_output!=='string')throw Error('REGISTRATION_ROW');
  if(ordinary){
   if(typeof row.node_invocation!=='string'||typeof row.node_output!=='string'||typeof row.expected_host_refusal!=='boolean')throw Error('ORDINARY_ROW');
   owners+=3;children+=single?10:integrated?11:9;pipes+=single?22:integrated?24:20;capture+=1;continue;
  }
  const reentry=row.mode==='reentry'?1:0;
  owners+=2+reentry;children+=3+row.config_value.commands+reentry;pipes+=5+2*row.config_value.commands+reentry;capture+=1+reentry;
 }
 if(g.owners!==owners||g.children!==children||g.supervision_output_pipes!==pipes||g.public_capture_pipes!==capture)throw Error('REGISTRATION_GRAPH_FIT');
 return r;
};
