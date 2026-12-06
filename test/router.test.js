import {test} from 'node:test';import assert from 'node:assert/strict';import {webcrypto} from 'node:crypto';
if(!globalThis.crypto)globalThis.crypto=webcrypto;
import {createRouter} from '../src/router.js';
import {OP,STATUS,frame,dnsEnvelope,parseEnvelope,parseResult,openData} from '../src/wire.js';
const token='test-only-'+ 'a'.repeat(40),sid='1234567890abcdef1234567890abcdef';
const query=Uint8Array.from([0x12,0x34,1,0,0,1,0,0,0,0,0,0,7,101,120,97,109,112,108,101,4,116,101,115,116,0,0,1,0,1]);
function post(path,body,headers={}){return new Request('https://local'+path,{method:'POST',headers:{Authorization:'Bearer '+token,'Content-Type':'application/dns-message',...headers},body});}
const env={VPN_TOKEN:token,TCP_SESSIONS:{idFromName:n=>n,get:()=>({fetch:async()=>new Response('stub')})}};

test('health and dashboard public, credentials never exposed, readiness fails closed',async()=>{
 const route=createRouter(()=>{throw Error('should not fetch');});
 assert.equal((await route(new Request('https://local/health'),{})).status,503);
 const health=await route(new Request('https://local/health'),env);assert.equal(health.status,200);assert.equal((await health.json()).udp,false);
 const page=await (await route(new Request('https://local/'),env)).text();assert.ok(!page.includes(token));
 for(const path of ['/dns-query','/vpn/dns-query'])assert.equal((await route(new Request('https://local'+path,{method:'POST',body:query}),env)).status,401);
});
test('custom probe is valid DNS, authenticated, requires binding, no upstream call',async()=>{
 const route=createRouter(()=>{throw Error('Unexpected fetch');});
 const req=()=>post('/vpn/dns-query',dnsEnvelope(frame(OP.PING),4242));
 assert.equal((await route(req(),{VPN_TOKEN:token})).status,503);
 const reply=await route(req(),env);assert.equal(reply.status,200);assert.equal(reply.headers.get('Cache-Control'),'no-store');
 const e=parseEnvelope(new Uint8Array(await reply.arrayBuffer()),true);assert.equal(e.id,4242);assert.equal(parseResult(e.payload).status,STATUS.OK);
});
test('DNS uses per-request configured upstream, does not forward bearer token',async()=>{
 const seen=[];const route=createRouter(async(url,options)=>{
  seen.push({url,headers:options.headers,body:options.body});const answer=query.slice();answer[2]|=0x80;return new Response(answer,{headers:{'Content-Type':'application/dns-message'}});
 });
 for(const upstream of ['https://dns.google/dns-query','https://cloudflare-dns.com/dns-query']){
  const req=post('/vpn/dns-query',dnsEnvelope(frame(OP.DNS,0,0,query),19));const reply=await route(req,{...env,DOH_UPSTREAM:upstream});assert.equal(reply.status,200);
  const e=parseEnvelope(new Uint8Array(await reply.arrayBuffer()),true);const r=parseResult(e.payload);assert.equal(r.data[2]&0x80,128);
 }
 assert.deepEqual(seen.map(s=>s.url),['https://dns.google/dns-query','https://cloudflare-dns.com/dns-query']);
 assert.ok(seen.every(s=>!JSON.stringify(s.headers).includes(token)));assert.ok(seen.every(s=>s.headers['Content-Type']==='application/dns-message'));
});
test('normal authenticated DoH GET/POST, invalid content type and bounded errors',async()=>{
 const route=createRouter(async()=>{const reply=query.slice();reply[2]|=128;return new Response(reply,{headers:{'Content-Type':'application/dns-message'}});});
 assert.equal((await route(post('/dns-query',query),env)).status,200);
 const encoded=Buffer.from(query).toString('base64url');const get=new Request('https://local/dns-query?dns='+encoded,{headers:{Authorization:'Bearer '+token}});assert.equal((await route(get,env)).status,200);
 assert.equal((await route(post('/vpn/dns-query',query,{'Content-Type':'text/plain'}),env)).status,415);
 assert.equal((await route(post('/vpn/dns-query',query),env)).status,400);
 const broken=createRouter(async()=>{throw Error('private upstream failure with secret');});const reply=await broken(post('/dns-query',query),env);assert.equal(reply.status,502);assert.ok(!(await reply.text()).includes('secret'));
});
test('sessions routed by hashed token namespace + random session header; not URL tokens',async()=>{
 let name,received;const bound={...env,TCP_SESSIONS:{idFromName:n=>{name=n;return n;},get:()=>({fetch:async req=>{received=req;return new Response('ok');}})}};
 const route=createRouter();const body=dnsEnvelope(frame(OP.OPEN,0,0,openData('1.1.1.1',443)),7);
 assert.equal((await route(post('/vpn/dns-query',body),bound)).status,400);
 assert.equal((await route(post('/vpn/dns-query',body,{'X-Worker-Session':sid}),bound)).status,200);
 assert.match(name,new RegExp('^v1:[0-9a-f]{64}:'+sid+'$'));assert.ok(!name.includes(token));assert.equal(received.url,'https://session.invalid/tunnel');
 assert.equal(received.headers.get('Authorization'),'Bearer '+token);
 const wrong=new Request('https://local/vpn/dns-query?token='+token,{method:'POST',body});assert.equal((await route(wrong,bound)).status,401);
});
