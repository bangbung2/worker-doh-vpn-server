import {OP,STATUS,MAX_CHUNK,MAX_REPLY,join,result,parseOpen} from './wire.js';
const MAX_BUFFER=131072,MAX_OFFSET=0xffffffff;
async function timeout(promise,ms){let timer;try{return await Promise.race([promise,new Promise((_,reject)=>{timer=setTimeout(()=>reject(Error('Socket timeout')),ms);})]);}finally{clearTimeout(timer);}}
export class SessionEngine {
 constructor(connector,options={}){
  this.connector=connector;this.now=options.now||Date.now;this.pollMs=options.pollMs??15000;
  this.created=this.now();this.lastIO=this.created;this.state='new';this.destination=null;this.tx=0;
  this.rxBase=0;this.rxOffered=0;this.rx=new Uint8Array();this.remoteEOF=false;this.fin=false;
  this.writerChain=Promise.resolve();this.waiters=new Set();this.polling=false;
 }
 wake(){for(const wake of [...this.waiters])wake();}
 async waitFor(ms){let timer,done;await new Promise(resolve=>{done=()=>{clearTimeout(timer);this.waiters.delete(done);resolve();};this.waiters.add(done);timer=setTimeout(done,ms);});}
 expired(){return this.now()-this.lastIO>300000||this.now()-this.created>1800000;}
 async handle(frame){
  if(this.expired()&&this.state!=='new')await this.close();
  if(frame.op===OP.CLOSE){await this.close();return result(STATUS.OK,this.tx,this.rxBase);}
  if(frame.op===OP.OPEN)return this.open(frame);
  if(this.state==='new'||this.state==='closed')return result(STATUS.LOST,this.tx,this.rxBase);
  if(this.state==='failed')return result(STATUS.FAILED,this.tx,this.rxBase);
  if(this.state==='opening')await this.opening;
  if(this.state!=='open')return result(STATUS.FAILED,this.tx,this.rxBase);
  if(!this.acceptAck(frame.ack))return result(STATUS.GAP,this.tx,this.rxBase);
  if(frame.op===OP.WRITE||frame.op===OP.FIN){
   const action=this.writerChain.then(()=>this.write(frame));
   this.writerChain=action.catch(()=>{});
   try{return await action;}catch{await this.fail();return result(STATUS.FAILED,this.tx,this.rxBase);}
  }
  if(frame.op===OP.POLL){
   if(frame.data.length||frame.seq!==0)return result(STATUS.GAP,this.tx,this.rxBase);
   if(this.polling)return result(STATUS.LIMIT,this.tx,this.rxBase);
   this.polling=true;
   try{
    if(!this.rx.length&&!this.remoteEOF&&this.state==='open')await this.waitFor(this.pollMs);
    if(this.state==='failed')return result(STATUS.FAILED,this.tx,this.rxBase);
    if(this.state!=='open')return result(STATUS.LOST,this.tx,this.rxBase);
    const data=this.rx.slice(0,MAX_REPLY);this.rxOffered=Math.max(this.rxOffered,this.rxBase+data.length);
    return result(this.remoteEOF&&data.length===this.rx.length?STATUS.EOF:STATUS.OK,this.tx,this.rxBase,data);
   }finally{this.polling=false;}
  }
  return result(STATUS.REJECTED,this.tx,this.rxBase);
 }
 acceptAck(ack){
  if(ack<=this.rxBase)return true;
  if(ack>this.rxOffered)return false;
  this.rx=this.rx.subarray(ack-this.rxBase);this.rxBase=ack;this.wake();return true;
 }
 async open(frame){
  let dest;try{dest=parseOpen(frame.data);}catch{return result(STATUS.REJECTED);}
  if(frame.seq||frame.ack)return result(STATUS.REJECTED);
  const key=dest.host+':'+dest.port;
  if(this.destination&&this.destination!==key)return result(STATUS.REJECTED,this.tx,this.rxBase);
  if(this.state==='open'||this.state==='opening'){
   if(this.opening)await this.opening;return result(this.state==='open'?STATUS.OK:STATUS.FAILED,this.tx,this.rxBase);
  }
  if(this.state!=='new')return result(STATUS.LOST,this.tx,this.rxBase);
  this.destination=key;this.state='opening';
  this.opening=(async()=>{
   try{
    this.socket=this.connector({hostname:dest.host,port:dest.port},{secureTransport:'off',allowHalfOpen:true});
    await timeout(this.socket.opened,10000);
    if(this.state!=='opening'){await this.socket.close();return;}
    this.writer=this.socket.writable.getWriter();this.reader=this.socket.readable.getReader();this.state='open';this.lastIO=this.now();
    this.pump=this.readLoop();this.pump.catch(()=>{});
    this.socket.closed.catch(()=>{if(this.state==='open'&&!this.remoteEOF)this.fail();});
   }catch{await this.fail();}
  })();
  await this.opening;return result(this.state==='open'?STATUS.OK:STATUS.FAILED,this.tx,this.rxBase);
 }
 async write(frame){
  if(this.state!=='open')return result(STATUS.LOST,this.tx,this.rxBase);
  if(frame.data.length>MAX_CHUNK||frame.seq>this.tx)return result(STATUS.GAP,this.tx,this.rxBase);
  if(frame.op===OP.FIN){
   if(frame.data.length||frame.seq!==this.tx)return result(STATUS.GAP,this.tx,this.rxBase);
   if(!this.fin){await timeout(this.writer.close(),15000);this.fin=true;this.lastIO=this.now();}
   return result(STATUS.OK,this.tx,this.rxBase);
  }
  const already=this.tx-frame.seq;
  if(already>=frame.data.length)return result(STATUS.OK,this.tx,this.rxBase); // retry, already accepted
  if(this.fin)return result(STATUS.REJECTED,this.tx,this.rxBase);
  const data=frame.data.subarray(already);
  if(this.tx+data.length>MAX_OFFSET){await this.close();return result(STATUS.LIMIT,this.tx,this.rxBase);}
  await timeout(this.writer.write(data),15000);this.tx+=data.length;this.lastIO=this.now();
  return result(STATUS.OK,this.tx,this.rxBase);
 }
 async readLoop(){
  try{while(this.state==='open'){
   while(this.rx.length>=MAX_BUFFER&&this.state==='open')await this.waitFor(1000);
   if(this.state!=='open')break;
   const {value,done}=await this.reader.read();if(done){this.remoteEOF=true;this.wake();break;}
   if(!(value instanceof Uint8Array)||value.length>262144)throw Error('Read limit');
   let p=0;while(p<value.length&&this.state==='open'){
    const n=Math.min(value.length-p,MAX_BUFFER-this.rx.length);
    if(!n){await this.waitFor(1000);continue;}
    if(this.rxBase+this.rx.length+n>MAX_OFFSET)throw Error('Offset limit');
    this.rx=join(this.rx,value.subarray(p,p+n));p+=n;this.lastIO=this.now();this.wake();
   }
  }}catch{if(this.state==='open')await this.fail();}
 }
 async fail(){if(this.state==='closed'||this.state==='failed')return;this.state='failed';this.wake();try{await this.socket?.close();}catch{}}
 async close(){if(this.state==='closed')return;this.state='closed';this.rx=new Uint8Array();this.wake();try{await this.socket?.close();}catch{}}
}
