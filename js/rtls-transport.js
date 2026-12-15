import wisp_client from './wispjs.mjs';
import initRtls, { Conn } from '../pkg/rtls.js';

const te = new TextEncoder();
function clog(m){ try{ if(globalThis.__CTLSLOG) console.log(m); }catch(e){} }
function concat(...a){let n=0;for(const x of a)n+=x.length;const o=new Uint8Array(n);let i=0;for(const x of a){o.set(x,i);i+=x.length}return o}

let _wasmReady=null;
function loadWasm(){ if(!_wasmReady) _wasmReady=initRtls(); return _wasmReady; }

async function bodyToU8(body){
  if(body==null) return new Uint8Array();
  if(body instanceof Uint8Array) return body;
  if(body instanceof ArrayBuffer) return new Uint8Array(body);
  if(typeof body==='string') return te.encode(body);
  if(body instanceof Blob) return new Uint8Array(await body.arrayBuffer());
  if(body.getReader){ const r=body.getReader(); const ch=[]; for(;;){ const {done,value}=await r.read(); if(done)break; ch.push(value); } return concat(...ch); }
  try { return new Uint8Array(await new Response(body).arrayBuffer()); } catch { return new Uint8Array(); }
}

export default class RtlsTransport {
  constructor(opts){ this.wispUrl=opts.wisp||opts.w; this.wconn=null; this.wready=null; this.conns=new Map(); this.ready=false; }

  async init(){ await loadWasm(); await this.ensureWisp(); this.ready=true; }
  async meta(){}

  ensureWisp(){
    if(this.wready) return this.wready;
    this.wready=new Promise((res,rej)=>{
      const c=new wisp_client.client.ClientConnection(this.wispUrl,{wisp_version:2});
      c.onopen=()=>{ this.wconn=c; res(); };
      c.onerror=()=>{ this.wready=null; rej(new Error('wisp connect failed')); };
      c.onclose=()=>{ this.wready=null; this.wconn=null; };
    });
    return this.wready;
  }

  openSock(host,port){
    const stream=this.wconn.create_stream(host,port,'tcp');
    let mcb=null,ccb=null; const q=[]; let closed=false;
    stream.onmessage=(bytes)=>{ const u=bytes instanceof Uint8Array?bytes:new Uint8Array(bytes); if(mcb)mcb(u); else q.push(u); };
    stream.onclose=()=>{ closed=true; if(ccb)ccb(); };
    const sock={};
    Object.defineProperty(sock,'onmessage',{configurable:true,set(fn){mcb=fn; while(q.length)fn(q.shift());},get(){return mcb;}});
    Object.defineProperty(sock,'onclose',{configurable:true,set(fn){ccb=fn; if(closed)fn();},get(){return ccb;}});
    sock.write=(u8)=>{ try{ stream.send(u8); }catch(e){} };
    sock.close=()=>{ try{ stream.close(); }catch(e){} };
    return sock;
  }

  async makeConn(host,port){
    await this.ensureWisp();
    const sock=this.openSock(host,port);
    const conn=new Conn(host);
    const co={ conn, sock, host, dead:false, streams:new Map(), inq:[], incb:null, closed:false, readyResolve:null, readyReject:null };
    co.ready=new Promise((res,rej)=>{ co.readyResolve=res; co.readyReject=rej; });
    sock.onmessage=(u)=>{ if(co.incb){const f=co.incb;co.incb=null;f(u);} else co.inq.push(u); };
    sock.onclose=()=>{ co.closed=true; if(co.incb){const f=co.incb;co.incb=null;f(null);} };
    this.pumpConn(co);
    await co.ready;
    return co;
  }

  nextIn(co){ return co.inq.length?Promise.resolve(co.inq.shift()):(co.closed?Promise.resolve(null):new Promise(r=>{co.incb=r;})); }

  resolveStreams(co){
    for(const [id,waiter] of Array.from(co.streams.entries())){
      if(co.conn.stream_done(id)){ co.conn.finalize(id);
        const hf=co.conn.stream_headers(id); const hdrs=[]; for(let i=0;i<hf.length;i+=2) hdrs.push([hf[i],hf[i+1]]);
        const bb=co.conn.stream_body(id);
        const buf=bb.buffer.slice(bb.byteOffset, bb.byteOffset+bb.byteLength);
        const status=co.conn.stream_status(id);
        co.conn.stream_free(id); co.streams.delete(id);
        waiter.resolve({ body: buf, headers: hdrs, status, statusText:'' });
      } else if(co.conn.stream_failed(id)){
        co.conn.stream_free(id); co.streams.delete(id);
        waiter.reject(new Error('rtls stream failed'));
      }
    }
  }

  async pumpConn(co){
    try{
      for(;;){
        const st=co.conn.poll_io();
        const out=co.conn.send(); if(out&&out.length) co.sock.write(out);
        if(st===1) break;
        if(st<0){ co.readyReject(new Error('rtls handshake: '+co.conn.err())); this.killConn(co); return; }
        const d=await this.nextIn(co);
        if(d===null){ co.readyReject(new Error('rtls socket closed in handshake')); this.killConn(co); return; }
        co.conn.recv(d);
      }
      co.readyResolve();
      for(;;){
        if(co.conn.is_dead()){ this.killConn(co); return; }
        const d=await this.nextIn(co);
        if(d===null){ co.conn.recv(new Uint8Array()); co.conn.pump(); this.resolveStreams(co); this.killConn(co); return; }
        co.conn.recv(d);
        co.conn.pump();
        const out=co.conn.send(); if(out&&out.length) co.sock.write(out);
        this.resolveStreams(co);
      }
    }catch(e){ this.killConn(co, e); }
  }

  killConn(co, e){
    co.dead=true;
    if(this.conns.get(co.host)===co) this.conns.delete(co.host);
    for(const [id,waiter] of Array.from(co.streams.entries())){ co.streams.delete(id); try{waiter.reject(e||new Error('rtls conn dead'))}catch(_){} }
    try{ co.sock.close(); }catch(_){}
  }

  async getConn(host,port){
    const cur=this.conns.get(host);
    if(cur && !cur.dead){ return cur; }
    const co=await this.makeConn(host,port);
    if(co.conn.is_h2() && !co.dead){ this.conns.set(host,co); }
    return co;
  }

  async request(remote, method, body, headers, signal){
    const _t0=Date.now(), _lg=globalThis.__CTLSLOG;
    const host=remote.hostname;
    const port=remote.port?parseInt(remote.port):(remote.protocol==='http:'?80:443);
    const path=(remote.pathname||'/')+(remote.search||'');
    const bodyU8=await bodyToU8(body);
    const flat=[]; (headers||[]).forEach(h=>{ flat.push(String(h[0])); flat.push(String(h[1])); });
    let co=await this.getConn(host,port);
    if(co.dead){ co=await this.makeConn(host,port); if(co.conn.is_h2()&&!co.dead) this.conns.set(host,co); }
    const id=co.conn.open_stream((method||'GET').toUpperCase(), path, host, flat, bodyU8);
    const out=co.conn.send(); if(out&&out.length) co.sock.write(out);
    const resp=await new Promise((resolve,reject)=>{ co.streams.set(id,{resolve,reject}); this.resolveStreams(co); });
    if(_lg) clog('[rtls] '+method+' '+host+path.slice(0,36)+' -> '+resp.status+' '+(Date.now()-_t0)+'ms '+resp.body.byteLength+'B h2='+co.conn.is_h2());
    return resp;
  }

  connect(url, protocols, requestHeaders, onopen, onmessage, onclose, onerror){
    setTimeout(function(){ try{ onerror&&onerror(new Error('rtls ws not supported')); }catch(e){} },0);
    return [function(){}, function(){}];
  }
}
