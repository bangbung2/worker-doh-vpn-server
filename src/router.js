import {OP,STATUS,MAX_DNS,MAX_REPLY,parseFrame,parseEnvelope,dnsEnvelope,result,configured,authorized,upstreamUrl,readLimited,binaryResponse} from './wire.js';
const noStore={'Cache-Control':'no-store','X-Content-Type-Options':'nosniff'};
function plain(message,status){return new Response(message,{status,headers:{...noStore,'Content-Type':'text/plain; charset=utf-8'}});}
export async function dnsForward(bytes,env,fetcher=(...args)=>globalThis.fetch(...args),limit=MAX_REPLY){
 if(bytes.length<12||bytes[2]&0x80)throw Error('Invalid DNS query');
 const upstream=upstreamUrl(env);
 const controller=new AbortController(),timer=setTimeout(()=>controller.abort(),10000);
 try{
  const response=await fetcher(upstream,{method:'POST',headers:{Accept:'application/dns-message','Content-Type':'application/dns-message'},body:bytes,redirect:'manual',signal:controller.signal});
  if(!response.ok||!(response.headers.get('Content-Type')||'').toLowerCase().startsWith('application/dns-message'))throw Error('DNS upstream failed');
  const answer=await readLimited(response.body,limit);
  if(answer.length<12||answer[0]!==bytes[0]||answer[1]!==bytes[1]||!(answer[2]&0x80))throw Error('Invalid DNS reply');
  return answer;
 }finally{clearTimeout(timer);}
}
export function createRouter(fetcher=(...args)=>globalThis.fetch(...args)){return async function route(request,env){
 let url;try{url=new URL(request.url);}catch{return plain('Bad request',400);}
 if(url.pathname==='/health'){
  const ready=configured(env.VPN_TOKEN)&&Boolean(env.TCP_SESSIONS);
  return new Response(JSON.stringify({service:'Worker DoH VPN',version:'0.1.0',ready,transport:'custom-dns-stream-v1',tcp:true,dns:true,udp:false,ipv6:false,durableObjectsRequired:true,limits:['Cloudflare TCP destination restrictions','No arbitrary UDP','Not compatible with Rail DoH VPN IP-packet v0.1.3']}),{status:ready?200:503,headers:{...noStore,'Content-Type':'application/json'}});
 }
 if(url.pathname==='/')return new Response('<!doctype html><meta name="viewport" content="width=device-width"><title>Worker DoH VPN</title><style>body{font:16px system-ui;max-width:680px;margin:60px auto;padding:24px;background:#0b1422;color:#e5eef8}code{color:#6ee7b7}</style><h1>Worker DoH VPN</h1><p>Experimental TCP + DNS tunnel. No Railway or VPS backend.</p><p>Requires a paired client, VPN_TOKEN secret and TCP_SESSIONS Durable Object binding.</p><p>Custom tunnel: <code>/vpn/dns-query</code><br>Authenticated standard DoH: <code>/dns-query</code></p><p>Not a general UDP VPN. Direct TCP connections to Cloudflare IP ranges are restricted by the platform. Old Rail DoH VPN APK is not compatible.</p>',{headers:{...noStore,'Content-Type':'text/html; charset=utf-8','Content-Security-Policy':"default-src 'none'; style-src 'unsafe-inline'; frame-ancestors 'none'"}});
 if(!['/vpn/dns-query','/dns-query'].includes(url.pathname))return plain('Not found',404);
 if(!configured(env.VPN_TOKEN))return plain('Service not configured',503);
 if(!await authorized(request,env.VPN_TOKEN))return plain('Unauthorized',401);
 if(request.headers.get('Content-Encoding')&&!['identity',''].includes(request.headers.get('Content-Encoding')))return plain('Encoding not supported',415);
 const length=Number(request.headers.get('Content-Length')||0);if(!Number.isFinite(length)||length>MAX_DNS)return plain('Body limit',413);
 if(url.pathname==='/dns-query'){
  let query;
  if(request.method==='POST'){
   if(!(request.headers.get('Content-Type')||'').toLowerCase().startsWith('application/dns-message'))return plain('DNS message required',415);
   try{query=await readLimited(request.body);}catch{return plain('Body limit',413);}
  }else if(request.method==='GET'){
   const encoded=url.searchParams.get('dns');if(!encoded||encoded.length>80000||!/^[A-Za-z0-9_-]+={0,2}$/.test(encoded))return plain('Valid dns parameter required',400);
   try{query=Uint8Array.from(atob(encoded.replace(/-/g,'+').replace(/_/g,'/')),c=>c.charCodeAt(0));}catch{return plain('Invalid encoding',400);}
   if(query.length>MAX_DNS)return plain('Body limit',413);
  }else return plain('Method not allowed',405);
  try{return binaryResponse(await dnsForward(query,env,fetcher,MAX_DNS));}catch{return plain('DNS upstream failed',502);}
 }
 if(request.method!=='POST')return plain('POST required',405);
 if(!(request.headers.get('Content-Type')||'').toLowerCase().startsWith('application/dns-message'))return plain('DNS message required',415);
 let bytes,envelope,frame;
 try{bytes=await readLimited(request.body);envelope=parseEnvelope(bytes);frame=parseFrame(envelope.payload);}catch{return plain('Invalid tunnel envelope',400);}
 if(frame.op===OP.PING){
  if(!env.TCP_SESSIONS)return plain('Durable Object binding required',503);
  if(frame.seq||frame.ack||frame.data.length)return plain('Invalid probe',400);
  return binaryResponse(dnsEnvelope(result(STATUS.OK,0,0,new TextEncoder().encode('worker-doh-stream/1;tcp=1;dns=1;udp=0')),envelope.id,true));
 }
 if(frame.op===OP.DNS){
  if(frame.seq||frame.ack)return plain('Invalid DNS frame',400);
  try{return binaryResponse(dnsEnvelope(result(STATUS.OK,0,0,await dnsForward(frame.data,env,fetcher)),envelope.id,true));}catch{return plain('DNS upstream failed',502);}
 }
 if(![OP.OPEN,OP.WRITE,OP.POLL,OP.FIN,OP.CLOSE].includes(frame.op))return plain('Unsupported operation',400);
 const sid=request.headers.get('X-Worker-Session')||'';
 if(!/^[0-9a-f]{32}$/.test(sid))return plain('Session required',400);
 if(!env.TCP_SESSIONS)return plain('Durable Object binding required',503);
 const digest=new Uint8Array(await crypto.subtle.digest('SHA-256',new TextEncoder().encode(env.VPN_TOKEN)));
 const namespace=[...digest].map(v=>v.toString(16).padStart(2,'0')).join('');
 try{
  const id=env.TCP_SESSIONS.idFromName('v1:'+namespace+':'+sid),stub=env.TCP_SESSIONS.get(id);
  return await stub.fetch(new Request('https://session.invalid/tunnel',{method:'POST',headers:{'Content-Type':'application/dns-message','Authorization':request.headers.get('Authorization')},body:bytes}));
 }catch{return plain('Session failed',502);}
};}
