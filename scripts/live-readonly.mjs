// Read-only public-server smoke test. Never prints credentials or changes settings.
import {Duplex} from 'node:stream';
import tls from 'node:tls';
import {randomBytes} from 'node:crypto';
import {resolve4} from 'node:dns/promises';
import assert from 'node:assert/strict';
import {DEFAULT_VPN_TOKEN} from '../src/embedded.js';
import {OP,frame,dnsEnvelope,parseEnvelope,parseResult,openData} from '../src/wire.js';
const BASE=process.env.WORKER_BASE;if(!BASE)throw Error('Set WORKER_BASE');
const TOKEN=process.env.VPN_TOKEN||DEFAULT_VPN_TOKEN;
async function rpc(sid,op,seq=0,ack=0,data=new Uint8Array()){
 const id=randomBytes(2).readUInt16BE();
 const body=dnsEnvelope(frame(op,seq,ack,data),id);
 let last;
 for(let retry=0;retry<2;retry++)try{
  const r=await fetch(BASE+'/vpn/dns-query',{method:'POST',headers:{'Content-Type':'application/dns-message',Authorization:'Bearer '+TOKEN,...(sid?{'X-Worker-Session':sid}:{})},body,signal:AbortSignal.timeout(25000)});
  if(r.status===401)throw Error('AUTH_REJECTED: token changed; no secret requested or printed');
  assert.equal(r.status,200,'Worker HTTP status');const env=parseEnvelope(new Uint8Array(await r.arrayBuffer()),true);assert.equal(env.id,id);const reply=parseResult(env.payload);assert.ok(reply.status<=1,'Tunnel status '+reply.status);return reply;
 }catch(e){last=e;if(String(e.message).includes('AUTH_REJECTED'))break;}
 throw last;
}
class Tunnel extends Duplex{
 constructor(ip,port){super({allowHalfOpen:true});this.sid=randomBytes(16).toString('hex');this.tx=0;this.rx=0;this.polling=false;this.opened=rpc(this.sid,OP.OPEN,0,0,openData(ip,port));this.opened.catch(e=>this.destroy(e));}
 _read(){if(this.polling||this.remoteEOF||this.destroyed)return;this.polling=true;(async()=>{await this.opened;while(!this.destroyed){const r=await rpc(this.sid,OP.POLL,0,this.rx);assert.equal(r.start,this.rx);this.rx+=r.data.length;let more=true;if(r.data.length)more=this.push(Buffer.from(r.data));if(r.status===1){this.remoteEOF=true;this.push(null);break;}if(!more)break;}})().catch(e=>this.destroy(e)).finally(()=>{this.polling=false;});}
 _write(buf,enc,cb){(async()=>{await this.opened;for(let p=0;p<buf.length;p+=16384){const part=buf.subarray(p,p+16384);const r=await rpc(this.sid,OP.WRITE,this.tx,this.rx,part);this.tx+=part.length;assert.equal(r.tx,this.tx);}})().then(()=>cb(),cb);}
 _final(cb){this.opened.then(()=>rpc(this.sid,OP.FIN,this.tx,this.rx)).then(()=>cb(),cb);}
 _destroy(err,cb){rpc(this.sid,OP.CLOSE,this.tx,this.rx).catch(()=>{}).finally(()=>cb(err));}
}
async function request(host,path,secure){
 const [ip]=await resolve4(host);const tunnel=new Tunnel(ip,secure?443:80);const conn=secure?tls.connect({socket:tunnel,servername:host,rejectUnauthorized:true,ALPNProtocols:['http/1.1']}):tunnel;
 const result=await new Promise((resolve,reject)=>{const chunks=[];const timer=setTimeout(()=>{conn.destroy();reject(Error('Live test timeout'));},65000);const done=()=>{clearTimeout(timer);tunnel.destroy();};conn.once('error',e=>{done();reject(e);});conn.on('data',b=>chunks.push(b));conn.once('end',()=>{done();resolve(Buffer.concat(chunks));});
  const send=()=>conn.write('GET '+path+' HTTP/1.1\r\nHost: '+host+'\r\nConnection: close\r\n\r\n');
  if(secure)conn.once('secureConnect',send);else tunnel.opened.then(send,reject);
 });
 const first=result.toString().split('\r\n')[0];assert.match(first,/^HTTP\/1\.[01] [23]\d\d\b/);console.log(JSON.stringify({host,secure,status:first,bytes:result.length,certificateVerified:secure}));
}
await rpc(null,OP.PING);console.log('PASS public server authenticated probe');
await request('www.google.com','/generate_204',false);
await request('www.google.com','/robots.txt',true);
console.log('PASS public TCP + certificate-verified inner HTTPS; not an Android/TUN test.');
