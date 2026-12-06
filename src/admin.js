import {authorized,readLimited,upstreamUrl,configured} from './wire.js';
import {dnsForward,createRouter} from './router.js';
import {UI} from './ui.js';
export const SETTINGS_ID='worker-doh-vpn-settings-v1';
const jsonHeaders={'Content-Type':'application/json; charset=utf-8','Cache-Control':'no-store','X-Content-Type-Options':'nosniff','Referrer-Policy':'no-referrer'};
export function json(value,status=200){return new Response(JSON.stringify(value),{status,headers:jsonHeaders});}
export function validateSettings(s){
 if(!s||typeof s!=='object'||Array.isArray(s)||!configured(s.vpnToken)||!/^[\x21-\x7e]{32,1024}$/.test(s.vpnToken))throw Error('Token wajib 32–1024 karakter ASCII tanpa spasi.');
 const upstream=upstreamUrl({DOH_UPSTREAM:s.upstream});
 if(!['https://cloudflare-dns.com/dns-query','https://dns.google/dns-query','https://dns.quad9.net/dns-query'].includes(upstream))throw Error('Pilih salah satu DNS yang tersedia.');
 return {vpnToken:s.vpnToken,upstream};
}
export function defaults(vpnToken){return {vpnToken,upstream:'https://cloudflare-dns.com/dns-query'};}
export async function settingsStore(request,storage,adminKey,defaultVpnToken){
 if(!await authorized(request,adminKey))return json({error:'Akses internal ditolak.'},401);
 if(request.method==='GET')return json((await storage.get('settings-v1'))||defaults(defaultVpnToken));
 if(request.method!=='PUT')return json({error:'Metode tidak didukung.'},405);
 let config;try{config=validateSettings(JSON.parse(new TextDecoder().decode(await readLimited(request.body,4096))));}catch{return json({error:'Token atau DNS tidak valid.'},400);}
 // Never overwrite settings when parsing/validation fails; storage failure is explicit.
 await storage.put('settings-v1',config);return json(config);
}
export async function configRequest(env,adminKey,method='GET',config){
 if(!env.TCP_SESSIONS)throw Error('Durable Object belum dihubungkan.');
 const ns=env.TCP_SESSIONS,stub=ns.get(ns.idFromName(SETTINGS_ID));
 const response=await stub.fetch(new Request('https://settings.invalid/internal/settings',{method,headers:{Authorization:'Bearer '+adminKey,'Content-Type':'application/json'},body:config?JSON.stringify(config):undefined}));
 if(!response.ok)throw Error('Penyimpanan Durable Object belum siap.');return validateSettings(await response.json());
}
export function internalBinding(binding,adminKey){
 return {idFromName:name=>binding.idFromName(name),get:id=>{const stub=binding.get(id);return {fetch:request=>{const headers=new Headers(request.headers);headers.set('Authorization','Bearer '+adminKey);return stub.fetch(new Request(request,{headers}));}};}};
}
function uiResponse(){return new Response(UI,{headers:{...jsonHeaders,'Content-Type':'text/html; charset=utf-8','Content-Security-Policy':"default-src 'none'; script-src 'unsafe-inline'; style-src 'unsafe-inline'; connect-src 'self'; base-uri 'none'; form-action 'self'; frame-ancestors 'none'",'X-Frame-Options':'DENY'}});}
export function makeApp(adminKey,defaultVpnToken,fetcher){
 return {async fetch(request,env){
  // Catch request-time failures so missing bindings/storage do not become an unhandled 1101.
  // This cannot catch Cloudflare startup errors or runtime termination/platform limits.
  try{
   const url=new URL(request.url),path=url.pathname;
   if(path==='/')return uiResponse();
   if(path.startsWith('/api/')){
    if(!await authorized(request,adminKey))return json({error:'Password admin salah.'},401);
    const origin=request.headers.get('Origin');if(origin&&origin!==url.origin)return json({error:'Origin ditolak.'},403);
    if(path==='/api/status'&&request.method==='GET'){
     let storage=false;if(env.TCP_SESSIONS){try{await configRequest(env,adminKey);storage=true;}catch{}}
     return json({version:'0.1.1-ui',binding:Boolean(env.TCP_SESSIONS),storage,trafficTested:false});
    }
    if(path==='/api/settings'){
     if(!env.TCP_SESSIONS)return json({error:'Hubungkan binding TCP_SESSIONS ke class TcpSession terlebih dahulu.'},503);
     if(request.method==='GET')return json(await configRequest(env,adminKey));
     if(request.method==='PUT'){
      if(!(request.headers.get('Content-Type')||'').startsWith('application/json'))return json({error:'JSON diperlukan.'},415);
      let config;try{config=validateSettings(JSON.parse(new TextDecoder().decode(await readLimited(request.body,4096))));}catch{return json({error:'Token atau DNS tidak valid. Token minimal 32 karakter tanpa spasi.'},400);}
      if(config.vpnToken===adminKey)return json({error:'Token VPN harus berbeda dari password admin.'},400);
      return json(await configRequest(env,adminKey,'PUT',config));
     }
     return json({error:'Metode tidak didukung.'},405);
    }
    if(path==='/api/test'&&request.method==='POST'){
     const c=await configRequest(env,adminKey);
     const q=Uint8Array.from([0x41,0x23,1,0,0,1,0,0,0,0,0,0,7,101,120,97,109,112,108,101,3,99,111,109,0,0,1,0,1]);
     try{await dnsForward(q,{DOH_UPSTREAM:c.upstream},fetcher);return json({message:'Uji DNS server berhasil. Ini belum membuktikan trafik TCP atau VPN di HP bekerja.'});}catch{return json({error:'Uji DNS upstream gagal. Konfigurasi tersimpan, tetapi jalur DNS belum berfungsi.'},502);}
    }
    return json({error:'Endpoint tidak ditemukan.'},404);
   }
   if(path==='/health'){
    let storage=false;if(env.TCP_SESSIONS){try{await configRequest(env,adminKey);storage=true;}catch{}}
    return json({service:'Worker DoH VPN',version:'0.1.1-ui',ready:storage,binding:Boolean(env.TCP_SESSIONS),storage,tcp:true,dns:true,udp:false,ipv6:false,trafficTested:false},storage?200:503);
   }
   if(!['/vpn/dns-query','/dns-query'].includes(path))return json({error:'Tidak ditemukan.'},404);
   const c=await configRequest(env,adminKey);
   const effective={VPN_TOKEN:c.vpnToken,DOH_UPSTREAM:c.upstream,TCP_SESSIONS:internalBinding(env.TCP_SESSIONS,adminKey)};
   // Lazy creation: do not access runtime fetch while evaluating this module.
   return await createRouter(fetcher)(request,effective);
  }catch{return json({error:'Layanan belum siap. Periksa binding TCP_SESSIONS, class TcpSession, dan migration SQLite.'},503);}
 }};
}
