// Development-only adapter. The gate bytes are unchanged; returned recipes
// are never executed. This process runs after both subject owners are collected.
const fs = require('node:fs');
const crypto = require('node:crypto');
const path = require('node:path');
// Reads run inside the selected existing owner, which enforces the original
// end independently of this synchronous code. No unbounded readFile buffering.
function boundedRead(p, cap) {
 let fd, failure, result;
 try {
  if (path.resolve(p)!==p || fs.realpathSync(p)!==p) throw Error('ADAPTER_CANONICAL_PATH');
  fd=fs.openSync(p, fs.constants.O_RDONLY|fs.constants.O_NOFOLLOW|fs.constants.O_NONBLOCK);
  const s=fs.fstatSync(fd);
  if (!s.isFile()||s.nlink!==1||!Number.isSafeInteger(s.size)||s.size<1||s.size>cap) throw Error('ADAPTER_FILE_BOUND');
  const b=Buffer.alloc(s.size+1);let n=0;
  while(n<b.length){const got=fs.readSync(fd,b,n,b.length-n,null);if(!got)break;n+=got;}
  const after=fs.fstatSync(fd), named=fs.lstatSync(p);
  if(n!==s.size||['dev','ino','size','mtimeMs','ctimeMs'].some(k=>s[k]!==after[k]||s[k]!==named[k]))throw Error('ADAPTER_FILE_CHANGED');
  result=b.subarray(0,n);
 } catch(e){failure=e;}
 finally {if(fd!==undefined)try{fs.closeSync(fd);}catch(e){if(failure)failure.closeError=e;else failure=e;}}
 if(failure)throw failure;return result;
}
const raw = process.argv[2]==='--literal' ? Buffer.from(process.argv[3]||'','utf8') : boundedRead(process.argv[2],131072);
if (raw.length > 131072) throw Error('ADAPTER_INPUT_CAP');
const request = JSON.parse(raw.toString('utf8'));
const hash = b => crypto.createHash('sha256').update(b).digest('hex');
const gate = boundedRead(path.join(__dirname, 'receipt_gate.js'),131072);
const transport = boundedRead(path.join(__dirname, 'registration_transport.js'),131072);
if (hash(gate) !== request.gate_sha256 || hash(transport) !== request.transport_sha256) throw Error('ADAPTER_SOURCE_BINDING');
const original = boundedRead(request.registration_path,1048576);
if (original.length > 1048576 || hash(original) !== request.bundle.sha256) throw Error('REGISTRATION_FILE_BINDING');
let registration = JSON.parse(original.toString('utf8'));
const provisional = {...request.bundle, registration};
const G = new Function('bundle', gate.toString('utf8'))(provisional);
const wire = original.toString('utf8'), chunks = [];
for (let i=0;i<wire.length;i+=40000) chunks.push(wire.slice(i,i+40000));
registration = new Function(transport.toString('utf8'))()(chunks, {size: original.length, sha256: hash(original)}, G.sha256);
if (JSON.stringify(registration) !== JSON.stringify(provisional.registration)) throw Error('REGISTRATION_DECODED_BINDING');
const receipt = G.validateRequired(request.returns,request.packet,request.spec,request.ends);
process.stdout.write(JSON.stringify({PASS:true,receipt,gate_sha256:hash(gate),registration_sha256:hash(original)}));
