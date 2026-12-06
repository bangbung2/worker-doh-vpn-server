import {connect} from 'cloudflare:sockets';
import {SessionEngine} from './session.js';
import {authorized,readLimited,parseEnvelope,parseFrame,dnsEnvelope,binaryResponse,OP} from './wire.js';
import {ADMIN_KEY,DEFAULT_VPN_TOKEN} from './embedded.js';
import {makeApp,settingsStore,json} from './admin.js';

export class TcpSession {
 constructor(ctx,env){this.ctx=ctx;this.env=env;this.engine=null;this.alarmPending=false;}
 async fetch(request){
  try{
   if(new URL(request.url).pathname==='/internal/settings')return await settingsStore(request,this.ctx.storage,ADMIN_KEY,DEFAULT_VPN_TOKEN);
   // Only the authenticated edge router can reach this binding with the internal admin key.
   if(!await authorized(request,ADMIN_KEY))return json({error:'Akses internal ditolak.'},401);
   let envelope,frame;
   try{envelope=parseEnvelope(await readLimited(request.body));frame=parseFrame(envelope.payload);}catch{return new Response('Invalid envelope',{status:400});}
   if(!this.engine)this.engine=new SessionEngine(connect);
   const reply=await this.engine.handle(frame);
   if(this.engine.state==='open'&&!this.alarmPending){await this.ctx.storage.setAlarm(Date.now()+60000);this.alarmPending=true;}
   if(frame.op===OP.CLOSE&&this.alarmPending){await this.ctx.storage.deleteAlarm();this.alarmPending=false;}
   return binaryResponse(dnsEnvelope(reply,envelope.id,true));
  }catch{return json({error:'Durable Object gagal memproses permintaan.'},503);}
 }
 async alarm(){
  this.alarmPending=false;if(!this.engine)return;
  if(this.engine.expired()){await this.engine.close();return;}
  if(this.engine.state==='open'){await this.ctx.storage.setAlarm(Date.now()+60000);this.alarmPending=true;}
 }
}
// No I/O, timers, sockets or random generation at module scope.
export default makeApp(ADMIN_KEY,DEFAULT_VPN_TOKEN);
