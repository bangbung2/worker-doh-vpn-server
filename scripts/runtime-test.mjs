// Local workerd integration test. Credentials are imported, never printed.
import assert from 'node:assert/strict';
import {randomBytes} from 'node:crypto';
import {resolve4} from 'node:dns/promises';
import {ADMIN_KEY} from '../src/embedded.js';
import {OP,frame,dnsEnvelope,parseEnvelope,parseResult,openData} from '../src/wire.js';
const base=process.env.WORKER_BASE||'http://127.0.0.1:8791';
if(!['127.0.0.1','localhost'].includes(new URL(base).hostname))throw Error('This integration test changes settings temporarily; use a local Wrangler instance only.');
const auth={Authorization:'Bearer '+ADMIN_KEY,'Content-Type':'application/json'};
async function api(path,method='GET',data){const response=await fetch(base+path,{method,headers:auth,body:data?JSON.stringify(data):undefined,signal:AbortSignal.timeout(20000)});assert.equal(response.status,200,'Admin API '+path);return response.json();}
const page=await fetch(base+'/');assert.equal(page.status,200);const html=await page.text();assert.ok(!html.includes(ADMIN_KEY));console.log('PASS: UI loads without exposing admin credentials');
assert.equal((await fetch(base+'/api/settings')).status,401);console.log('PASS: admin authentication required');
const status=await api('/api/status');assert.equal(status.storage,true);console.log('PASS: actual SQLite Durable Object storage reachable');
const original=await api('/api/settings');let token=original.vpnToken;
const sid=randomBytes(16).toString('hex');let id=1;
async function call(op,seq=0,ack=0,data=new Uint8Array()){
 const current=id++;const reply=await fetch(base+'/vpn/dns-query',{method:'POST',headers:{Authorization:'Bearer '+token,'Content-Type':'application/dns-message','X-Worker-Session':sid},body:dnsEnvelope(frame(op,seq,ack,data),current),signal:AbortSignal.timeout(25000)});
 assert.equal(reply.status,200);const e=parseEnvelope(new Uint8Array(await reply.arrayBuffer()),true);assert.equal(e.id,current);const r=parseResult(e.payload);assert.ok(r.status<=1,'Tunnel status '+r.status);return r;
}
let opened=false,ack=0;
try{
 const updated={vpnToken:randomBytes(32).toString('hex'),upstream:'https://cloudflare-dns.com/dns-query'};
 await api('/api/settings','PUT',updated);assert.deepEqual(await api('/api/settings'),updated);token=updated.vpnToken;console.log('PASS: settings persist and token can be changed through authenticated API');
 const old=await fetch(base+'/vpn/dns-query',{method:'POST',headers:{Authorization:'Bearer '+original.vpnToken,'Content-Type':'application/dns-message'},body:dnsEnvelope(frame(OP.PING),1)});assert.equal(old.status,401);await call(OP.PING);console.log('PASS: rotated token works; previous token rejected');
 await api('/api/test','POST',{});
 const query=Uint8Array.from([0x12,0x34,1,0,0,1,0,0,0,0,0,0,7,101,120,97,109,112,108,101,3,99,111,109,0,0,1,0,1]);
 const dns=await call(OP.DNS,0,0,query);assert.equal(dns.data[0],0x12);assert.equal(dns.data[2]&128,128);console.log('PASS: real DoH upstream through Worker');
 // Use a non-Cloudflare destination: example.com now resolves to Cloudflare IPs.
 const [ip]=await resolve4('www.google.com');const parts=[];await call(OP.OPEN,0,0,openData(ip,80));opened=true;
 const request=new TextEncoder().encode('GET /generate_204 HTTP/1.1\r\nHost: www.google.com\r\nConnection: close\r\n\r\n');
 await call(OP.WRITE,0,0,request);await call(OP.WRITE,0,0,request);await call(OP.FIN,request.length);
 for(let count=0;count<20;count++){const r=await call(OP.POLL,0,ack);assert.equal(r.start,ack);parts.push(r.data);ack+=r.data.length;if(r.status===1)break;}
 const firstLine=Buffer.concat(parts).toString().split('\r\n')[0];console.log('Upstream HTTP status line:',firstLine.slice(0,100));assert.match(firstLine,/^HTTP\/1\.[01] (?:2\d\d|3\d\d)\b/);console.log('PASS: actual TCP HTTP via Durable Object; duplicate upload, half-close and download');
}finally{
 if(opened)try{await call(OP.CLOSE,0,ack);}catch{}
 await api('/api/settings','PUT',original);console.log('RESTORED: original settings; credentials not logged');
}
console.log('Local runtime validation only: not a deployed Cloudflare or physical Android/TUN test.');
