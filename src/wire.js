// Custom tunnel envelope, NOT a public recursive-DNS tunnel or DNSTT.
export const OP={OPEN:1,WRITE:2,POLL:3,FIN:4,CLOSE:5,DNS:6,PING:7};
export const STATUS={OK:0,EOF:1,REJECTED:2,LOST:3,GAP:4,FAILED:5,LIMIT:6};
export const MAX_DNS=60000,MAX_CHUNK=16384,MAX_REPLY=32768;
export const QUESTION=Uint8Array.from([3,118,112,110,6,119,111,114,107,101,114,7,105,110,118,97,108,105,100,0,0,16,0,1]);
// vpn.worker.invalid. IN TXT
const utf8=new TextEncoder();
export function join(...parts){const out=new Uint8Array(parts.reduce((n,b)=>n+b.length,0));let p=0;for(const b of parts){out.set(b,p);p+=b.length;}return out;}
export function u16(b,p){if(p+2>b.length)throw Error('Truncated message');return (b[p]<<8)|b[p+1];}
export function u32(b,p){if(p+4>b.length)throw Error('Truncated message');return new DataView(b.buffer,b.byteOffset,b.byteLength).getUint32(p);}
export function put16(b,p,n){new DataView(b.buffer,b.byteOffset,b.byteLength).setUint16(p,n);}
export function put32(b,p,n){if(!Number.isInteger(n)||n<0||n>0xffffffff)throw Error('Offset outside version-1 range');new DataView(b.buffer,b.byteOffset,b.byteLength).setUint32(p,n);}
export function frame(op,seq=0,ack=0,data=new Uint8Array()){
 const out=new Uint8Array(10+data.length);out[0]=1;out[1]=op;put32(out,2,seq);put32(out,6,ack);out.set(data,10);return out;
}
export function parseFrame(b){if(b.length<10||b[0]!==1)throw Error('Unsupported frame');return {op:b[1],seq:u32(b,2),ack:u32(b,6),data:b.subarray(10)};}
export function result(status,tx=0,start=0,data=new Uint8Array()){
 const out=new Uint8Array(11+data.length);out[0]=1;out[1]=status;put32(out,2,tx);put32(out,6,start);out[10]=0;out.set(data,11);return out;
}
export function parseResult(b){if(b.length<11||b[0]!==1||b[10]!==0)throw Error('Unsupported response frame');return {status:b[1],tx:u32(b,2),start:u32(b,6),data:b.subarray(11)};}
export function dnsEnvelope(payload,id=0,response=false){
 if(payload.length>MAX_DNS-64)throw Error('Payload too large');
 const b=new Uint8Array(12+QUESTION.length+15+payload.length);put16(b,0,id);put16(b,2,response?0x8000:0x0100);put16(b,4,1);put16(b,10,1);b.set(QUESTION,12);
 let p=12+QUESTION.length;b[p++]=0;put16(b,p,41);p+=2;put16(b,p,1232);p+=2;p+=4;put16(b,p,4+payload.length);p+=2;put16(b,p,65001);p+=2;put16(b,p,payload.length);p+=2;b.set(payload,p);return b;
}
export function parseEnvelope(b,response=false){
 if(b.length<12||b.length>MAX_DNS)throw Error('Invalid DNS size');
 const flags=u16(b,2);if(Boolean(flags&0x8000)!==response||(flags&0x780f)!==0)throw Error('Invalid DNS flags');
 if(u16(b,4)!==1||u16(b,6)!==0||u16(b,8)!==0||u16(b,10)!==1)throw Error('Invalid DNS counts');
 let p=12;for(const v of QUESTION)if(b[p++]!==v)throw Error('Unsupported DNS question');
 if(b[p++]!==0||u16(b,p)!==41)throw Error('Missing OPT');p+=2;const udp=u16(b,p);p+=2;if(udp<512)throw Error('Invalid EDNS size');
 if(u32(b,p)!==0)throw Error('Unsupported EDNS flags');p+=4;const n=u16(b,p);p+=2;
 if(n<4||p+n!==b.length||u16(b,p)!==65001||u16(b,p+2)!==n-4)throw Error('Invalid EDNS payload');
 return {id:u16(b,0),payload:b.subarray(p+4)};
}
export function publicIPv4(value){
 if(!/^(?:\d{1,3}\.){3}\d{1,3}$/.test(value))return false;
 const a=value.split('.').map(Number);if(a.some((v,i)=>v>255||String(v)!==value.split('.')[i]))return false;
 const [x,y,z]=a;
 if(x===0||x===10||x===127||x>=224)return false;
 if(x===100&&y>=64&&y<=127)return false;
 if(x===169&&y===254||x===172&&y>=16&&y<=31||x===192&&y===168)return false;
 if(x===192&&(y===0||y===2||y===88&&z===99))return false;
 if(x===198&&(y===18||y===19||y===51&&z===100))return false;
 if(x===203&&y===0&&z===113)return false;
 return true;
}
export function openData(host,port){if(!publicIPv4(host)||!Number.isInteger(port)||port<1||port>65535||port===25)throw Error('Destination denied');const b=new Uint8Array(6);b.set(host.split('.').map(Number));put16(b,4,port);return b;}
export function parseOpen(b){if(b.length!==6)throw Error('Invalid open frame');const host=[...b.subarray(0,4)].join('.'),port=u16(b,4);openData(host,port);return {host,port};}
export async function authorized(request,token){
 if(typeof token!=='string'||token.length<32||token.length>1024||/[\r\n]/.test(token))return false;
 const received=request.headers.get('Authorization')||'';if(!received.startsWith('Bearer ')||received.length>1040)return false;
 const [a,b]=await Promise.all([crypto.subtle.digest('SHA-256',utf8.encode(token)),crypto.subtle.digest('SHA-256',utf8.encode(received.slice(7)))]);
 const x=new Uint8Array(a),y=new Uint8Array(b);let diff=0;for(let i=0;i<x.length;i++)diff|=x[i]^y[i];return diff===0;
}
export function configured(token){return typeof token==='string'&&token.length>=32&&token.length<=1024&&!/[\r\n]/.test(token);}
export function upstreamUrl(env){
 const u=new URL(env.DOH_UPSTREAM||'https://cloudflare-dns.com/dns-query');
 if(u.protocol!=='https:'||u.username||u.password||u.hash||u.search||u.port&&u.port!=='443')throw Error('Invalid configured DoH upstream');
 if(!['cloudflare-dns.com','dns.google','dns.quad9.net'].includes(u.hostname))throw Error('Upstream is not allowlisted');
 return u.href;
}
export async function readLimited(body,limit=MAX_DNS){
 if(!body)return new Uint8Array();const reader=body.getReader();const parts=[];let total=0;
 try{for(;;){const {value,done}=await reader.read();if(done)break;total+=value.length;if(total>limit)throw Error('Body limit');parts.push(value);}}finally{try{await reader.cancel();}catch{}}
 return join(...parts);
}
export function binaryResponse(bytes,status=200){return new Response(bytes,{status,headers:{'Content-Type':'application/dns-message','Cache-Control':'no-store','X-Content-Type-Options':'nosniff'}});}
