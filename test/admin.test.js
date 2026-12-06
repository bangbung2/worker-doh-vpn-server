import {test} from 'node:test';
import assert from 'node:assert/strict';
import {webcrypto} from 'node:crypto';
if(!globalThis.crypto)globalThis.crypto=webcrypto;
import {makeApp,settingsStore,SETTINGS_ID} from '../src/admin.js';
import {frame,OP,dnsEnvelope} from '../src/wire.js';
const admin='test-admin-'+'x'.repeat(40),vpn='test-vpn-'+'y'.repeat(40),rotated='rotated-'+'z'.repeat(40);
function fixture(){
 const state=new Map();let tunnelAuth;
 const env={TCP_SESSIONS:{idFromName:n=>n,get:id=>({fetch:async request=>{
  if(id===SETTINGS_ID)return settingsStore(request,{get:async k=>state.get(k),put:async(k,v)=>{state.set(k,v);}},admin,vpn);
  tunnelAuth=request.headers.get('Authorization');return new Response('tunnel');
 }})}};
 return {env,state,get tunnelAuth(){return tunnelAuth;}};
}
function req(path,method='GET',data,auth=admin,extra={}){return new Request('https://local'+path,{method,headers:{...(auth?{Authorization:'Bearer '+auth}:{}),...(data?{'Content-Type':'application/json'}:{}),...extra},body:data?JSON.stringify(data):undefined});}
test('UI public, no embedded secrets rendered, admin APIs protected',async()=>{
 const app=makeApp(admin,vpn);const page=await app.fetch(req('/'),{});assert.equal(page.status,200);const text=await page.text();assert.ok(text.includes('Masuk sebagai admin'));assert.ok(!text.includes(admin)&&!text.includes(vpn));assert.ok(page.headers.get('Content-Security-Policy').includes("frame-ancestors 'none'"));
 for(const path of ['/api/settings','/api/status','/api/test']){const r=await app.fetch(req(path,'GET',null,''),{});assert.equal(r.status,401);assert.ok(!(await r.text()).includes(vpn));}
 assert.equal((await app.fetch(req('/api/settings','GET',null,vpn),{})).status,401);
});
test('no binding or broken binding produces controlled response, no exception/false ready',async()=>{
 const app=makeApp(admin,vpn);let r=await app.fetch(req('/health'),{});assert.equal(r.status,503);assert.equal((await r.json()).ready,false);
 const status=await (await app.fetch(req('/api/status'),{})).json();assert.deepEqual([status.binding,status.storage],[false,false]);
 assert.equal((await app.fetch(req('/api/settings'),{})).status,503);
 const broken={TCP_SESSIONS:{idFromName(){throw Error('DO migration absent');}}};r=await app.fetch(req('/health'),broken);assert.equal(r.status,503);
 assert.equal((await app.fetch(req('/api/settings'),broken)).status,503);
});
test('default token usable, persistent settings survive app recreation; failed input not saved',async()=>{
 const f=fixture();let app=makeApp(admin,vpn);const first=await (await app.fetch(req('/api/settings'),f.env)).json();assert.equal(first.vpnToken,vpn);
 const updated={vpnToken:rotated,upstream:'https://dns.google/dns-query'};
 assert.equal((await app.fetch(req('/api/settings','PUT',updated),f.env)).status,200);
 app=makeApp(admin,vpn);assert.deepEqual(await (await app.fetch(req('/api/settings'),f.env)).json(),updated);
 for(const s of [{...updated,vpnToken:'short'},{...updated,upstream:'https://evil.test/'},{...updated,vpnToken:admin}])assert.equal((await app.fetch(req('/api/settings','PUT',s),f.env)).status,400);
 assert.deepEqual(f.state.get('settings-v1'),updated);
 assert.equal((await app.fetch(req('/api/settings','PUT',updated,admin,{Origin:'https://evil.test'}),f.env)).status,403);
});
test('rotated VPN token rejects old token immediately; internal tunnel credential never exposed',async()=>{
 const f=fixture(),app=makeApp(admin,vpn);const ping=auth=>new Request('https://local/vpn/dns-query',{method:'POST',headers:{Authorization:'Bearer '+auth,'Content-Type':'application/dns-message'},body:dnsEnvelope(frame(OP.PING),1)});
 assert.equal((await app.fetch(ping(vpn),f.env)).status,200);
 await app.fetch(req('/api/settings','PUT',{vpnToken:rotated,upstream:'https://dns.google/dns-query'}),f.env);
 assert.equal((await app.fetch(ping(vpn),f.env)).status,401);assert.equal((await app.fetch(ping(rotated),f.env)).status,200);assert.equal((await app.fetch(ping(admin),f.env)).status,401);
 const open=new Request('https://local/vpn/dns-query',{method:'POST',headers:{Authorization:'Bearer '+rotated,'Content-Type':'application/dns-message','X-Worker-Session':'a'.repeat(32)},body:dnsEnvelope(frame(OP.OPEN,0,0,Uint8Array.of(8,8,8,8,1,187)),2)});
 const r=await app.fetch(open,f.env);assert.equal(r.status,200);assert.equal(f.tunnelAuth,'Bearer '+admin);assert.ok(!(await r.text()).includes(admin));
});
test('DNS test reports actual outcome without claiming TCP/phone success',async()=>{
 const f=fixture();const ok=makeApp(admin,vpn,async(url,opt)=>{const a=opt.body.slice();a[2]|=128;return new Response(a,{headers:{'Content-Type':'application/dns-message'}});});
 let r=await ok.fetch(req('/api/test','POST',{}),f.env);assert.equal(r.status,200);assert.match((await r.json()).message,/belum membuktikan/);
 const bad=makeApp(admin,vpn,async()=>{throw Error('private failure');});r=await bad.fetch(req('/api/test','POST',{}),f.env);assert.equal(r.status,502);assert.ok(!(await r.text()).includes('private failure'));
});
test('internal configuration store rejects unauthenticated calls',async()=>{
 const r=await settingsStore(req('/internal/settings','GET',null,''),{get(){throw Error('must not read');}},admin,vpn);assert.equal(r.status,401);
});

test('DoH uses Worker-compatible manual redirects and rejects redirect responses',async()=>{
 const {dnsForward}=await import('../src/router.js');
 const query=Uint8Array.from([0,1,1,0,0,1,0,0,0,0,0,0,0,0,1,0,1]);let seen;
 await assert.rejects(()=>dnsForward(query,{},async(url,opt)=>{seen=opt.redirect;return new Response(null,{status:302,headers:{Location:'https://evil.test/'}});}));
 assert.equal(seen,'manual');
});
