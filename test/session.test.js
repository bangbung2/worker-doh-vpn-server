import {test} from 'node:test';
import assert from 'node:assert/strict';
import net from 'node:net';
import {Readable,Writable} from 'node:stream';
import {once} from 'node:events';
import {SessionEngine} from '../src/session.js';
import {OP,STATUS,MAX_CHUNK,MAX_REPLY,openData,parseResult} from '../src/wire.js';
const tick=()=>new Promise(r=>setImmediate(r));
function packet(op,seq=0,ack=0,data=new Uint8Array()){return {op,seq,ack,data};}
function fixture(options={}){
 let controller,closedResolve,dials=0;const writes=[];let fin=0;
 const closed=new Promise(r=>closedResolve=r);
 const socket={opened:Promise.resolve({}),closed,
  readable:new ReadableStream({start(c){controller=c;}}),
  writable:new WritableStream({async write(b){if(options.delay)await new Promise(r=>setTimeout(r,options.delay));writes.push(b.slice());if(options.echo)controller.enqueue(b.slice());},close(){fin++;}}),
  async close(){try{controller.close();}catch{}closedResolve();}
 };
 const engine=new SessionEngine(()=>{dials++;return socket;},{pollMs:20,...options});
 return {engine,writes,get dials(){return dials;},get fin(){return fin;},push:b=>controller.enqueue(b),eof:()=>controller.close()};
}
async function opened(f){assert.equal(parseResult(await f.engine.handle(packet(OP.OPEN,0,0,openData('1.1.1.1',443)))).status,STATUS.OK);}

test('open idempotent, immutable destination, rejected private target never dialed',async t=>{
 const f=fixture();t.after(()=>f.engine.close());
 assert.equal(parseResult(await f.engine.handle(packet(OP.OPEN,0,0,Uint8Array.of(127,0,0,1,0,80)))).status,STATUS.REJECTED);assert.equal(f.dials,0);
 await opened(f);await opened(f);assert.equal(f.dials,1);
 assert.equal(parseResult(await f.engine.handle(packet(OP.OPEN,0,0,openData('8.8.8.8',443)))).status,STATUS.REJECTED);
});
test('upload retries and overlapping offsets never duplicate bytes',async t=>{
 const f=fixture();t.after(()=>f.engine.close());await opened(f);
 for(const p of [packet(OP.WRITE,0,0,Uint8Array.of(1,2,3)),packet(OP.WRITE,0,0,Uint8Array.of(1,2,3)),packet(OP.WRITE,2,0,Uint8Array.of(3,4,5))])assert.equal(parseResult(await f.engine.handle(p)).status,STATUS.OK);
 assert.deepEqual(f.writes,[Uint8Array.of(1,2,3),Uint8Array.of(4,5)]);
 assert.equal(parseResult(await f.engine.handle(packet(OP.WRITE,9,0,Uint8Array.of(1)))).status,STATUS.GAP);
 assert.equal(f.engine.tx,5);
});
test('concurrent writes serialized with sequence validation at execution time',async t=>{
 const f=fixture({delay:10});t.after(()=>f.engine.close());await opened(f);
 const replies=await Promise.all([f.engine.handle(packet(OP.WRITE,0,0,Uint8Array.of(1,2))),f.engine.handle(packet(OP.WRITE,2,0,Uint8Array.of(3,4)))]);
 assert.deepEqual(replies.map(b=>parseResult(b).tx),[2,4]);assert.equal(f.writes.length,2);
});
test('downlink retried poll replays data until explicit ack; forged ack rejected',async t=>{
 const f=fixture();t.after(()=>f.engine.close());await opened(f);f.push(Uint8Array.of(5,6,7));await tick();
 const a=parseResult(await f.engine.handle(packet(OP.POLL))),b=parseResult(await f.engine.handle(packet(OP.POLL)));
 assert.deepEqual(a,b);assert.deepEqual(a.data,Uint8Array.of(5,6,7));
 assert.equal(parseResult(await f.engine.handle(packet(OP.POLL,0,4))).status,STATUS.GAP);
 const c=parseResult(await f.engine.handle(packet(OP.POLL,0,3)));assert.equal(c.start,3);assert.equal(c.data.length,0);
});
test('bounded downlink backpressure, chunks and EOF drain without loss',async t=>{
 const f=fixture();t.after(()=>f.engine.close());await opened(f);
 const payload=Uint8Array.from({length:170000},(_,i)=>i%251);f.push(payload);f.eof();await tick();assert.ok(f.engine.rx.length<=131072);
 let ack=0;const chunks=[];
 for(let i=0;i<20;i++){
  const r=parseResult(await f.engine.handle(packet(OP.POLL,0,ack)));assert.equal(r.start,ack);assert.ok(r.data.length<=MAX_REPLY);chunks.push(r.data);ack+=r.data.length;
  if(r.status===STATUS.EOF)break;
  await tick();
 }
 assert.equal(ack,payload.length);const actual=Buffer.concat(chunks.map(b=>Buffer.from(b)));assert.deepEqual(actual,Buffer.from(payload));
});
test('FIN supports response after client half-close, duplicate FIN is safe',async t=>{
 const f=fixture();t.after(()=>f.engine.close());await opened(f);
 await f.engine.handle(packet(OP.WRITE,0,0,Uint8Array.of(1)));
 for(let i=0;i<2;i++)assert.equal(parseResult(await f.engine.handle(packet(OP.FIN,1))).status,STATUS.OK);assert.equal(f.fin,1);
 f.push(Uint8Array.of(9));f.eof();await tick();
 const r=parseResult(await f.engine.handle(packet(OP.POLL)));assert.equal(r.status,STATUS.EOF);assert.deepEqual(r.data,Uint8Array.of(9));
 assert.equal(parseResult(await f.engine.handle(packet(OP.WRITE,1,0,Uint8Array.of(2)))).status,STATUS.REJECTED);
});
test('session loss/expiry are explicit, do not silently reopen sockets',async()=>{
 let now=1000;const f=fixture({now:()=>now});
 assert.equal(parseResult(await f.engine.handle(packet(OP.WRITE))).status,STATUS.LOST);
 await opened(f);now+=300001;
 assert.equal(parseResult(await f.engine.handle(packet(OP.POLL))).status,STATUS.LOST);
 assert.equal(parseResult(await f.engine.handle(packet(OP.OPEN,0,0,openData('1.1.1.1',443)))).status,STATUS.LOST);assert.equal(f.dials,1);
});
test('real TCP echo 512 KiB using stream adapter, retransmission and poll ack',async t=>{
 const echo=net.createServer({allowHalfOpen:true},s=>{s.on('end',()=>s.end());s.pipe(s,{end:false});});echo.listen(0,'127.0.0.1');await once(echo,'listening');t.after(()=>echo.close());
 let sock;
 const engine=new SessionEngine(()=>{
  sock=net.createConnection({host:'127.0.0.1',port:echo.address().port,allowHalfOpen:true});
  const opened=once(sock,'connect').then(()=>({}));const closed=new Promise(resolve=>sock.once('close',resolve));
  return {opened,closed,readable:Readable.toWeb(sock),writable:Writable.toWeb(sock),close:async()=>sock.destroy()};
 },{pollMs:100});t.after(()=>engine.close());
 assert.equal(parseResult(await engine.handle(packet(OP.OPEN,0,0,openData('1.1.1.1',443)))).status,STATUS.OK);
 const payload=Uint8Array.from({length:524288},(_,i)=>i%253);let tx=0,rx=0;const parts=[];
 const upload=(async()=>{while(tx<payload.length){const data=payload.slice(tx,tx+MAX_CHUNK),p=packet(OP.WRITE,tx,rx,data);let r=parseResult(await engine.handle(p));assert.equal(r.status,STATUS.OK);await engine.handle(p);tx+=data.length;}await engine.handle(packet(OP.FIN,tx,rx));})();
 while(rx<payload.length){const r=parseResult(await engine.handle(packet(OP.POLL,0,rx)));assert.equal(r.start,rx);parts.push(r.data);rx+=r.data.length;}
 await upload;assert.deepEqual(Buffer.concat(parts.map(b=>Buffer.from(b))),Buffer.from(payload));await engine.close();
});
