import {test} from 'node:test';
import assert from 'node:assert/strict';
import {webcrypto} from 'node:crypto';
if(!globalThis.crypto)globalThis.crypto=webcrypto;
import {OP,QUESTION,frame,parseFrame,dnsEnvelope,parseEnvelope,result,parseResult,openData,parseOpen,publicIPv4,authorized,upstreamUrl,readLimited} from '../src/wire.js';

test('custom DNS envelope and frame round trip, every truncated position rejected',()=>{
 const f=frame(OP.WRITE,123,456,Uint8Array.of(1,2,3));const b=dnsEnvelope(f,0xbeef);
 const e=parseEnvelope(b);assert.equal(e.id,0xbeef);assert.deepEqual(parseFrame(e.payload),{op:OP.WRITE,seq:123,ack:456,data:Uint8Array.of(1,2,3)});
 for(let i=0;i<b.length;i++)assert.throws(()=>parseEnvelope(b.subarray(0,i)));
 assert.throws(()=>parseEnvelope(b,true));
 const response=parseEnvelope(dnsEnvelope(result(0,99,77,Uint8Array.of(4,5)),0xbeef,true),true);assert.deepEqual(parseResult(response.payload),{status:0,tx:99,start:77,data:Uint8Array.of(4,5)});
});
test('envelope rejects alternate question, EDNS option, extra data and bad version',()=>{
 const b=dnsEnvelope(frame(OP.PING),1);
 for(const p of [12,12+QUESTION.length-3,b.length-11]){const bad=b.slice();bad[p]^=1;assert.throws(()=>parseEnvelope(bad));}
 const longer=new Uint8Array(b.length+1);longer.set(b);assert.throws(()=>parseEnvelope(longer));
 assert.throws(()=>parseFrame(Uint8Array.of(2,1,0,0,0,0,0,0,0,0)));
});
test('destination policy only allows public literal IPv4 and allowed ports',()=>{
 for(const host of ['0.0.0.0','10.1.2.3','127.0.0.1','169.254.169.254','172.16.1.1','172.31.255.255','192.168.1.1','100.64.0.1','198.18.0.1','192.0.2.1','198.51.100.1','203.0.113.1','224.0.0.1','255.255.255.255','::1','2606:4700::1111','example.com','01.1.1.1','1.2.3.999'])assert.equal(publicIPv4(host),false,host);
 for(const host of ['1.1.1.1','8.8.8.8','172.32.0.1'])assert.equal(publicIPv4(host),true,host);
 for(const port of [0,25,65536,1.5])assert.throws(()=>openData('1.1.1.1',port));
 assert.deepEqual(parseOpen(openData('1.1.1.1',443)),{host:'1.1.1.1',port:443});
});
test('authorization mandatory, bearer only, no weak configuration',async()=>{
 const token='test-only-'+ 'a'.repeat(32);
 for(const value of ['', 'Bearer bad','Basic '+token])assert.equal(await authorized(new Request('https://local/',{headers:{Authorization:value}}),token),false);
 assert.equal(await authorized(new Request('https://local/',{headers:{Authorization:'Bearer '+token}}),token),true);
 assert.equal(await authorized(new Request('https://local/',{headers:{Authorization:'Bearer tiny'}}),'tiny'),false);
});
test('upstream calculated per request, HTTPS allowlist and body cap enforced',async()=>{
 assert.equal(upstreamUrl({DOH_UPSTREAM:'https://dns.google/dns-query'}),'https://dns.google/dns-query');
 assert.equal(upstreamUrl({}),'https://cloudflare-dns.com/dns-query');
 for(const value of ['http://dns.google/dns-query','https://localhost/dns-query','https://dns.google/dns-query?token=bad','https://u:p@dns.google/dns-query'])assert.throws(()=>upstreamUrl({DOH_UPSTREAM:value}));
 assert.deepEqual(await readLimited(new Response(Uint8Array.of(1,2)).body,2),Uint8Array.of(1,2));
 await assert.rejects(readLimited(new Response(Uint8Array.of(1,2,3)).body,2),/Body limit/);
});
