// rtls.all.js - self-contained Chrome-TLS (BoringSSL/wasm) HTTP/2 transport
// requires rtls.wasm alongside this file. default export = RtlsTransport

/* ==== wisp client ==== */
var wisp_client;(()=>{"use strict";var e={d:(t,s)=>{for(var i in s)e.o(s,i)&&!e.o(t,i)&&Object.defineProperty(t,i,{enumerable:!0,get:s[i]})},o:(e,t)=>Object.prototype.hasOwnProperty.call(e,t),r:e=>{"undefined"!=typeof Symbol&&Symbol.toStringTag&&Object.defineProperty(e,Symbol.toStringTag,{value:"Module"}),Object.defineProperty(e,"__esModule",{value:!0})}},t={};e.r(t),e.d(t,{client:()=>n,extensions:()=>i,packet:()=>s});var s={};e.r(s),e.d(s,{ClosePayload:()=>f,ConnectPayload:()=>_,ContinuePayload:()=>u,DataPayload:()=>w,InfoPayload:()=>y,WispBuffer:()=>p,WispPacket:()=>d,close_reasons:()=>g,packet_classes:()=>m,packet_types:()=>v,stream_types:()=>b});var i={};e.r(i),e.d(i,{BaseExtension:()=>z,MOTDExtension:()=>C,PasswordAuthExtension:()=>U,UDPExtension:()=>E,extensions_map:()=>N,parse_extensions:()=>T,serialize_extensions:()=>O});var n={};e.r(n),e.d(n,{ClientConnection:()=>P,WispWebSocket:()=>k,_wisp_connections:()=>D});const r="undefined"==typeof globalThis?window:globalThis,o=r.WebSocket,a=(r.crypto,new TextEncoder),c=a.encode.bind(a),h=new TextDecoder,l=h.decode.bind(h);class p{constructor(e){if(e instanceof Uint8Array)this.from_array(e);else if("number"==typeof e)this.from_array(new Uint8Array(e));else{if("string"!=typeof e)throw console.trace(),"invalid data type passed to wisp buffer constructor";this.from_array(c(e))}}from_array(e){this.size=e.length,this.bytes=e,this.view=new DataView(e.buffer)}concat(e){let t=new p(this.size+e.size);return t.bytes.set(this.bytes,0),t.bytes.set(e.bytes,this.size),t}slice(e,t){let s=this.bytes.slice(e,t);return new p(s)}get_string(){return h.decode(this.bytes)}}class d{static min_size=5;constructor({type:e,stream_id:t,payload:s,payload_bytes:i}){this.type=e,this.stream_id=t,this.payload_bytes=i,this.payload=s}static parse(e){return new d({type:e.view.getUint8(0),stream_id:e.view.getUint32(1,!0),payload_bytes:e.slice(5)})}static parse_all(e){if(e.size<d.min_size)throw TypeError("packet too small");let t=d.parse(e),s=m[t.type];if(void 0===s)throw TypeError("invalid packet type");if(t.payload_bytes.size<s.size)throw TypeError("payload too small");return t.payload=s.parse(t.payload_bytes),t}serialize(){let e=new p(5);return e.view.setUint8(0,this.type),e.view.setUint32(1,this.stream_id,!0),e=e.concat(this.payload.serialize()),e}}class _{static min_size=3;static type=1;static name="CONNECT";constructor({stream_type:e,port:t,hostname:s}){this.stream_type=e,this.port=t,this.hostname=s}static parse(e){return new _({stream_type:e.view.getUint8(0),port:e.view.getUint16(1,!0),hostname:l(e.slice(3).bytes)})}serialize(){let e=new p(3);return e.view.setUint8(0,this.stream_type),e.view.setUint16(1,this.port,!0),e=e.concat(new p(this.hostname)),e}}class w{static min_size=0;static type=2;static name="DATA";constructor({data:e}){this.data=e}static parse(e){return new w({data:e})}serialize(){return this.data}}class u{static type=3;static name="CONTINUE";constructor({buffer_remaining:e}){this.buffer_remaining=e}static parse(e){return new u({buffer_remaining:e.view.getUint32(0,!0)})}serialize(){let e=new p(4);return e.view.setUint32(0,this.buffer_remaining,!0),e}}class f{static min_size=1;static type=4;static name="CLOSE";constructor({reason:e}){this.reason=e}static parse(e){return new f({reason:e.view.getUint8(0)})}serialize(){let e=new p(1);return e.view.setUint8(0,this.reason),e}}class y{static min_size=2;static type=5;static name="INFO";constructor({major_ver:e,minor_ver:t,extensions:s}){this.major_ver=e,this.minor_ver=t,this.extensions=s}static parse(e){return new y({major_ver:e.view.getUint8(0),minor_ver:e.view.getUint8(1),extensions:e.slice(2)})}serialize(){let e=new p(2);return e.view.setUint8(0,this.major_ver),e.view.setUint8(1,this.minor_ver),e.concat(this.extensions)}}const m={1:_,2:w,3:u,4:f,5:y},v={CONNECT:1,DATA:2,CONTINUE:3,CLOSE:4,INFO:5},b={TCP:1,UDP:2},g={Unknown:1,Voluntary:2,NetworkError:3,IncompatibleExtensions:4,InvalidInfo:65,UnreachableHost:66,NoResponse:67,ConnRefused:68,TransferTimeout:71,HostBlocked:72,ConnThrottled:73,ClientError:129,AuthBadPassword:192,AuthBadSignature:193,AuthMissingCredentials:194};class x{constructor(){}static parse(){return new x}serialize(){return new p(0)}}class z{static id=0;static name="";static Server=x;static Client=x;constructor({server_config:e,client_config:t}={}){this.id=this.constructor.id,this.name=this.constructor.name,e?this.payload=new this.constructor.Server(e):t&&(this.payload=new this.constructor.Client(t))}static parse(e,t,s){let i=new e({});if("client"===s)i.payload=e.Client.parse(t.slice(5));else{if("server"!==s)throw TypeError("invalid role");i.payload=e.Server.parse(t.slice(5))}return i}serialize(){let e=new p(5),t=this.payload.serialize();return e.view.setInt8(0,this.constructor.id),e.view.setUint32(1,t.size,!0),e.concat(t)}}class E extends z{static id=1;static name="UDP"}class U extends z{static id=2;static name="Password Authentication";static Server=class{constructor({required:e=1}){this.required=e?1:0}static parse(e){return new U.Server({required:e.view.getUint8(0)})}serialize(){let e=new p(1);return e.view.setUint8(0,this.required),e}};static Client=class{constructor({username:e,password:t}){this.username=e,this.password=t}static parse(e){let t=e.view.getUint8(0),s=e.view.getUint16(1,!0),i=t+3;return new U.Client({username:e.slice(3,t).get_string(),password:e.slice(i,s).get_string()})}serialize(){let e=new p(this.username),t=new p(this.password),s=new p(3);return s.view.setUint8(0,e.size),s.view.setUint16(1,t.size,!0),s.concat(e).concat(t)}}}class C extends z{static id=4;static name="Server MOTD";static Server=class{constructor({message:e}){this.message=e}static parse(e){return new C.Server({message:e.get_string()})}serialize(){return new p(this.message)}};static Client=x}function T(e,t,s){let i=[];for(;e.size;){let n,r=e.view.getUint8(0),o=e.view.getUint32(1,!0),a=e.slice(0,5+o);for(let e of t)if(e.id===r){n=e.constructor;break}if(n){let e=z.parse(n,a,s);i.push(e)}e=e.slice(5+o)}return i}function O(e){{let t=new p(0);for(let s of e)t=t.concat(s.serialize());return t}}const N={1:E,2:U,4:C};class S{constructor(e,t,s,i,n,r,o){this.hostname=e,this.port=t,this.ws=s,this.buffer_size=i,this.stream_id=n,this.connection=r,this.stream_type=o,this.send_buffer=[],this.open=!0,this.onopen=()=>{},this.onclose=()=>{},this.onmessage=()=>{}}send(e){if(this.buffer_size>0||!this.open||this.stream_type===b.UDP){let t=new d({type:v.DATA,stream_id:this.stream_id,payload:new w({data:new p(e)})});this.ws.send(t.serialize().bytes),this.buffer_size--}else this.send_buffer.push(e)}continue_received(e){for(this.buffer_size=e;this.buffer_size>0&&this.send_buffer.length>0;)this.send(this.send_buffer.shift())}close(e=1){if(!this.open)return;let t=new d({type:v.CLOSE,stream_id:this.stream_id,payload:new f({reason:e})});this.ws.send(t.serialize().bytes),this.open=!1,delete this.connection.active_streams[this.stream_id]}}class P{constructor(e,{wisp_version:t,wisp_extensions:s}={}){if(!e.endsWith("/"))throw new TypeError("wisp endpoints must end with a trailing forward slash");this.wisp_url=e,this.wisp_version=t||2,this.wisp_extensions=s||null,this.max_buffer_size=null,this.active_streams={},this.connected=!1,this.connecting=!1,this.next_stream_id=1,this.server_exts={},this.client_exts={},this.info_received=!1,this.server_motd=null,this.udp_enabled=!0,this.onopen=()=>{},this.onclose=()=>{},this.onerror=()=>{},this.onmessage=()=>{},2===this.wisp_version&&null===this.wisp_extensions&&this.add_extensions(),this.connect_ws()}add_extensions(){this.wisp_extensions=[],this.wisp_extensions.push(new E({client_config:{}})),this.wisp_extensions.push(new C({client_config:{}}))}connect_ws(){let e=2===this.wisp_version?"wisp-v2":void 0;this.ws=new o(this.wisp_url,e),this.ws.binaryType="arraybuffer",this.connecting=!0,this.ws.onerror=()=>{if(2===this.wisp_version)return this.ws.onclose=null,this.cleanup(),this.wisp_version=1,void this.connect_ws();this.cleanup(),this.onerror()},this.ws.onclose=()=>{this.cleanup(),this.onclose()},this.ws.onmessage=e=>{this.on_ws_msg(e),this.connected&&this.connecting&&(this.connecting=!1,this.onopen())}}close(){this.ws.close()}create_stream(e,t,s=1){let i=s;if("string"==typeof i&&(i="udp"===s?b.UDP:b.TCP),i==b.UDP&&!this.udp_enabled)throw new Error("udp is not enabled for this wisp connection");let n=this.next_stream_id++,r=new S(e,t,this.ws,this.max_buffer_size,n,this,i);this.active_streams[n]=r,r.open=this.connected;let o=new d({type:v.CONNECT,stream_id:n,payload:new _({stream_type:i,port:t,hostname:e})});return this.ws.send(o.serialize().bytes),r}close_stream(e,t){e.onclose(t),delete this.active_streams[e.stream_id]}on_ws_msg(e){let t=new p(new Uint8Array(e.data));if(t.size<d.min_size)return void console.warn("wisp client warning: received a packet which is too short");let s=d.parse_all(t),i=this.active_streams[s.stream_id];if(0===s.stream_id&&this.connecting){if(s.type===v.CONTINUE&&(this.max_buffer_size=s.payload.buffer_remaining,this.connected=!0,this.info_received||(this.wisp_version=1)),s.type===v.INFO&&2===this.wisp_version){let e=T(s.payload.extensions,this.wisp_extensions,"server");for(let t of e)for(let e of this.wisp_extensions)t.id===e.id&&(this.server_exts[t.id]=t,this.client_exts[e.id]=e);this.info_received=!0,this.server_motd=this.server_exts[C.id]?.payload?.message,this.udp_enabled=!!this.server_exts[E.id];let t=O(this.wisp_extensions),i=new d({type:y.type,stream_id:0,payload:new y({major_ver:this.wisp_version,minor_ver:0,extensions:t})});this.ws.send(i.serialize().bytes)}}else void 0!==i?s.type===v.DATA?i.onmessage(s.payload_bytes.bytes):s.type===v.CONTINUE?i.continue_received(s.payload.buffer_remaining):s.type===v.CLOSE?this.close_stream(i,s.payload.reason):console.warn(`wisp client warning: received an invalid packet of type ${s.type}`):console.warn(`wisp client warning: received a ${m[s.type].name} packet for a stream which doesn't exist`)}cleanup(){this.connected=!1,this.connecting=!1;for(let e of Object.keys(this.active_streams))this.close_stream(this.active_streams[e],3)}}const A=r.CloseEvent||Event,D={};class k extends EventTarget{constructor(e,t=null,s={}){super(),this.url=e,this.protocols=t,this.options=s,this.binaryType="blob",this.stream=null,this.connection=null,this.onopen=()=>{},this.onerror=()=>{},this.onmessage=()=>{},this.onclose=()=>{},this.CONNECTING=0,this.OPEN=1,this.CLOSING=2,this.CLOSED=3,this._ready_state=this.CONNECTING;let i=this.url.split("/"),n=i.pop().split(":");this.host=n[0],this.port=parseInt(n[1]),this.real_url=i.join("/")+"/",this.init_connection()}on_conn_close(){this._ready_state=this.CLOSED,D[this.real_url]&&(this.onerror(new Event("error")),this.dispatchEvent(new Event("error"))),delete D[this.real_url]}init_connection(){if(this.connection=D[this.real_url],this.connection)if(this.connection.connected)this.connection=D[this.real_url],this.init_stream();else{let e=this.connection.onopen;this.connection.onopen=()=>{e(),this.init_stream()}}else this.connection=new P(this.real_url,this.options),this.connection.onopen=()=>{this.init_stream()},this.connection.onclose=()=>{this.on_conn_close()},this.connection.onerror=()=>{this.on_conn_close()},D[this.real_url]=this.connection}init_stream(){this._ready_state=this.OPEN,this.stream=this.connection.create_stream(this.host,this.port),this.stream.onmessage=e=>{let t;if("blob"==this.binaryType)t=new Blob(e);else{if("arraybuffer"!=this.binaryType)throw"invalid binaryType string";t=e.buffer}let s=new MessageEvent("message",{data:t});this.onmessage(s),this.dispatchEvent(s)},this.stream.onclose=e=>{this._ready_state=this.CLOSED;let t=new A("close",{code:e});this.onclose(t),this.dispatchEvent(t)};let e=new Event("open");this.onopen(e),this.dispatchEvent(e)}send(e){let t;if(e instanceof Uint8Array)t=e;else if("string"==typeof e)t=(new TextEncoder).encode(e);else{if(e instanceof Blob)return void e.arrayBuffer().then(e=>{this.send(e)});if(e instanceof ArrayBuffer)t=new Uint8Array(e);else{if(!ArrayBuffer.isView(e))throw"invalid data type to be sent";t=new Uint8Array(e.buffer)}}if(!this.stream)throw"websocket is not ready";this.stream.send(t)}close(){this.stream.close(2)}get bufferedAmount(){let e=0;for(let t of this.stream.send_buffer)e+=t.length;return e}get extensions(){return""}get protocol(){return"binary"}get readyState(){return this._ready_state}}wisp_client=t})();
//# sourceMappingURL=wisp-client.js.map

/* ==== wasm-bindgen glue ==== */
/* @ts-self-types="./rtls.d.ts" */

class Conn {
    __destroy_into_raw() {
        const ptr = this.__wbg_ptr;
        this.__wbg_ptr = 0;
        ConnFinalization.unregister(this);
        return ptr;
    }
    free() {
        const ptr = this.__destroy_into_raw();
        wasm.__wbg_conn_free(ptr, 0);
    }
    /**
     * @returns {string}
     */
    alpn() {
        let deferred1_0;
        let deferred1_1;
        try {
            const ret = wasm.conn_alpn(this.__wbg_ptr);
            deferred1_0 = ret[0];
            deferred1_1 = ret[1];
            return getStringFromWasm0(ret[0], ret[1]);
        } finally {
            wasm.__wbindgen_free(deferred1_0, deferred1_1, 1);
        }
    }
    /**
     * @returns {string}
     */
    err() {
        let deferred1_0;
        let deferred1_1;
        try {
            const ret = wasm.conn_err(this.__wbg_ptr);
            deferred1_0 = ret[0];
            deferred1_1 = ret[1];
            return getStringFromWasm0(ret[0], ret[1]);
        } finally {
            wasm.__wbindgen_free(deferred1_0, deferred1_1, 1);
        }
    }
    /**
     * @param {number} id
     */
    finalize(id) {
        wasm.conn_finalize(this.__wbg_ptr, id);
    }
    /**
     * @returns {boolean}
     */
    is_dead() {
        const ret = wasm.conn_is_dead(this.__wbg_ptr);
        return ret !== 0;
    }
    /**
     * @returns {boolean}
     */
    is_h2() {
        const ret = wasm.conn_is_h2(this.__wbg_ptr);
        return ret !== 0;
    }
    /**
     * @param {string} host
     * @param {boolean} ws
     */
    constructor(host, ws) {
        const val2 = +ws;
        const ptr0 = passStringToWasm0(host, wasm.__wbindgen_malloc, wasm.__wbindgen_realloc);
        const len0 = WASM_VECTOR_LEN;
        const ret = wasm.conn_new(ptr0, len0, val2);
        if (ret[2]) {
            throw takeFromExternrefTable0(ret[1]);
        }
        this.__wbg_ptr = ret[0];
        ConnFinalization.register(this, this.__wbg_ptr, this);
        return this;
    }
    /**
     * @param {string} method
     * @param {string} path
     * @param {string} authority
     * @param {string[]} headers
     * @param {Uint8Array | number[]} body
     * @returns {number}
     */
    open_stream(method, path, authority, headers, body) {
        let ptr0, len0, ptr1, len1, ptr2, len2, ptr3, len3, ptr4, len4;
        try {
            ptr0 = passStringToWasm0(method, wasm.__wbindgen_malloc, wasm.__wbindgen_realloc);
            len0 = WASM_VECTOR_LEN;
            ptr1 = passStringToWasm0(path, wasm.__wbindgen_malloc, wasm.__wbindgen_realloc);
            len1 = WASM_VECTOR_LEN;
            ptr2 = passStringToWasm0(authority, wasm.__wbindgen_malloc, wasm.__wbindgen_realloc);
            len2 = WASM_VECTOR_LEN;
            ptr3 = passArrayJsValueToWasm0(headers, wasm.__wbindgen_malloc);
            len3 = WASM_VECTOR_LEN;
            ptr4 = passArray8ToWasm0(body, wasm.__wbindgen_malloc);
            len4 = WASM_VECTOR_LEN;
        } catch (e) {
            if (ptr4) { wasm.__wbindgen_free(ptr4, len4 * 1, 1); }
            if (ptr3) { wasm.__externref_drop_slice(ptr3, len3); wasm.__wbindgen_free(ptr3, len3 * 4, 4); }
            if (ptr2) { wasm.__wbindgen_free(ptr2, len2 * 1, 1); }
            if (ptr1) { wasm.__wbindgen_free(ptr1, len1 * 1, 1); }
            if (ptr0) { wasm.__wbindgen_free(ptr0, len0 * 1, 1); }
            throw e;
        }
        const ret = wasm.conn_open_stream(this.__wbg_ptr, ptr0, len0, ptr1, len1, ptr2, len2, ptr3, len3, ptr4, len4);
        return ret >>> 0;
    }
    /**
     * @returns {number}
     */
    poll_io() {
        const ret = wasm.conn_poll_io(this.__wbg_ptr);
        return ret;
    }
    /**
     * @returns {number}
     */
    pump() {
        const ret = wasm.conn_pump(this.__wbg_ptr);
        return ret;
    }
    /**
     * @param {Uint8Array | number[]} data
     */
    recv(data) {
        const ptr0 = passArray8ToWasm0(data, wasm.__wbindgen_malloc);
        const len0 = WASM_VECTOR_LEN;
        wasm.conn_recv(this.__wbg_ptr, ptr0, len0);
    }
    /**
     * @returns {Uint8Array}
     */
    send() {
        const ret = wasm.conn_send(this.__wbg_ptr);
        var v1 = getArrayU8FromWasm0(ret[0], ret[1]).slice();
        wasm.__wbindgen_free(ret[0], ret[1] * 1, 1);
        return v1;
    }
    /**
     * @param {number} id
     * @returns {Uint8Array}
     */
    stream_body(id) {
        const ret = wasm.conn_stream_body(this.__wbg_ptr, id);
        var v1 = getArrayU8FromWasm0(ret[0], ret[1]).slice();
        wasm.__wbindgen_free(ret[0], ret[1] * 1, 1);
        return v1;
    }
    /**
     * @param {number} id
     * @returns {boolean}
     */
    stream_done(id) {
        const ret = wasm.conn_stream_done(this.__wbg_ptr, id);
        return ret !== 0;
    }
    /**
     * @param {number} id
     * @returns {boolean}
     */
    stream_failed(id) {
        const ret = wasm.conn_stream_failed(this.__wbg_ptr, id);
        return ret !== 0;
    }
    /**
     * @param {number} id
     */
    stream_free(id) {
        wasm.conn_stream_free(this.__wbg_ptr, id);
    }
    /**
     * @param {number} id
     * @returns {string[]}
     */
    stream_headers(id) {
        const ret = wasm.conn_stream_headers(this.__wbg_ptr, id);
        var v1 = getArrayJsValueFromWasm0(ret[0], ret[1]);
        wasm.__wbindgen_free(ret[0], ret[1] * 4, 4);
        return v1;
    }
    /**
     * @param {number} id
     * @returns {number}
     */
    stream_status(id) {
        const ret = wasm.conn_stream_status(this.__wbg_ptr, id);
        return ret;
    }
    /**
     * @returns {Uint8Array}
     */
    tls_read() {
        const ret = wasm.conn_tls_read(this.__wbg_ptr);
        var v1 = getArrayU8FromWasm0(ret[0], ret[1]).slice();
        wasm.__wbindgen_free(ret[0], ret[1] * 1, 1);
        return v1;
    }
    /**
     * @param {Uint8Array | number[]} data
     * @returns {boolean}
     */
    tls_write(data) {
        const ptr0 = passArray8ToWasm0(data, wasm.__wbindgen_malloc);
        const len0 = WASM_VECTOR_LEN;
        const ret = wasm.conn_tls_write(this.__wbg_ptr, ptr0, len0);
        return ret !== 0;
    }
}
if (Symbol.dispose) Conn.prototype[Symbol.dispose] = Conn.prototype.free;
function __wbg_get_imports() {
    const import0 = {
        __proto__: null,
        __wbg___wbindgen_string_get_7ce8eee7fd327545: function(arg0, arg1) {
            const obj = arg1;
            const ret = typeof(obj) === 'string' ? obj : undefined;
            var ptr1 = isLikeNone(ret) ? 0 : passStringToWasm0(ret, wasm.__wbindgen_malloc, wasm.__wbindgen_realloc);
            var len1 = WASM_VECTOR_LEN;
            getDataViewMemory0().setInt32((arg0 >>> 0) + 4 * 1, len1, true);
            getDataViewMemory0().setInt32((arg0 >>> 0) + 4 * 0, ptr1, true);
        },
        __wbg___wbindgen_throw_4c88d8bf264fd984: function(arg0, arg1) {
            throw new Error(getStringFromWasm0(arg0, arg1));
        },
        __wbg_getRandomValues_5d8c030b527203a6: function() { return handleError(function (arg0, arg1) {
            globalThis.crypto.getRandomValues(getArrayU8FromWasm0(arg0, arg1));
        }, arguments); },
        __wbg_now_463ac581d2fc7ea3: function() {
            const ret = Date.now();
            return ret;
        },
        __wbindgen_generic_0000000000000001: function(arg0, arg1) {
            // Cast intrinsic for `Ref(String) -> Externref`.
            const ret = getStringFromWasm0(arg0, arg1);
            return ret;
        },
        __wbindgen_init_externref_table: function() {
            const table = wasm.__wbindgen_externrefs;
            table.set(0, undefined);
            table.set(1024, undefined);
            table.set(1025, null);
            table.set(1026, true);
            table.set(1027, false);
        },
    };
    return {
        __proto__: null,
        "./rtls_bg.js": import0,
    };
}

const ConnFinalization = (typeof FinalizationRegistry === 'undefined')
    ? { register: () => {}, unregister: () => {} }
    : new FinalizationRegistry(ptr => wasm.__wbg_conn_free(ptr, 1));

function addToExternrefTable0(obj) {
    const idx = wasm.__externref_table_alloc();
    wasm.__wbindgen_externrefs.set(idx, obj);
    return idx;
}

function getArrayJsValueFromWasm0(ptr, len) {
    ptr = ptr >>> 0;
    const mem = getDataViewMemory0();
    const result = [];
    for (let i = ptr; i < ptr + 4 * len; i += 4) {
        result.push(wasm.__wbindgen_externrefs.get(mem.getUint32(i, true)));
    }
    wasm.__externref_drop_slice(ptr, len);
    return result;
}

function getArrayU8FromWasm0(ptr, len) {
    ptr = ptr >>> 0;
    return getUint8ArrayMemory0().subarray(ptr / 1, ptr / 1 + len);
}

let cachedDataViewMemory0 = null;
function getDataViewMemory0() {
    if (cachedDataViewMemory0 === null || cachedDataViewMemory0.buffer.detached === true || (cachedDataViewMemory0.buffer.detached === undefined && cachedDataViewMemory0.buffer !== wasm.memory.buffer)) {
        cachedDataViewMemory0 = new DataView(wasm.memory.buffer);
    }
    return cachedDataViewMemory0;
}

function getStringFromWasm0(ptr, len) {
    ptr = ptr >>> 0;
    return decodeText(getUint8ArrayMemory0().subarray(ptr, ptr + len));
}

let cachedUint8ArrayMemory0 = null;
function getUint8ArrayMemory0() {
    if (cachedUint8ArrayMemory0 === null || cachedUint8ArrayMemory0.byteLength === 0) {
        cachedUint8ArrayMemory0 = new Uint8Array(wasm.memory.buffer);
    }
    return cachedUint8ArrayMemory0;
}

function handleError(f, args) {
    try {
        return f.apply(this, args);
    } catch (e) {
        const idx = addToExternrefTable0(e);
        wasm.__wbindgen_exn_store(idx);
    }
}

function isLikeNone(x) {
    return x === undefined || x === null;
}

function passArray8ToWasm0(arg, malloc) {
    const ptr = malloc(arg.length * 1, 1) >>> 0;
    getUint8ArrayMemory0().set(arg, ptr / 1);
    WASM_VECTOR_LEN = arg.length;
    return ptr;
}

function passArrayJsValueToWasm0(array, malloc) {
    const ptr = malloc(array.length * 4, 4) >>> 0;
    for (let i = 0; i < array.length; i++) {
        const add = addToExternrefTable0(array[i]);
        getDataViewMemory0().setUint32(ptr + 4 * i, add, true);
    }
    WASM_VECTOR_LEN = array.length;
    return ptr;
}

function passStringToWasm0(arg, malloc, realloc) {
    if (realloc === undefined) {
        const buf = cachedTextEncoder.encode(arg);
        const ptr = malloc(buf.length, 1) >>> 0;
        getUint8ArrayMemory0().subarray(ptr, ptr + buf.length).set(buf);
        WASM_VECTOR_LEN = buf.length;
        return ptr;
    }

    let len = arg.length;
    let ptr = malloc(len, 1) >>> 0;

    const mem = getUint8ArrayMemory0();

    let offset = 0;

    for (; offset < len; offset++) {
        const code = arg.charCodeAt(offset);
        if (code > 0x7F) break;
        mem[ptr + offset] = code;
    }
    if (offset !== len) {
        if (offset !== 0) {
            arg = arg.slice(offset);
        }
        ptr = realloc(ptr, len, len = offset + arg.length * 3, 1) >>> 0;
        const view = getUint8ArrayMemory0().subarray(ptr + offset, ptr + len);
        const ret = cachedTextEncoder.encodeInto(arg, view);

        offset += ret.written;
        ptr = realloc(ptr, len, offset, 1) >>> 0;
    }

    WASM_VECTOR_LEN = offset;
    return ptr;
}

function takeFromExternrefTable0(idx) {
    const value = wasm.__wbindgen_externrefs.get(idx);
    wasm.__externref_table_dealloc(idx);
    return value;
}

let cachedTextDecoder = new TextDecoder('utf-8', { ignoreBOM: true });
cachedTextDecoder.decode();
const MAX_SAFARI_DECODE_BYTES = 2146435072;
let numBytesDecoded = 0;
function decodeText(bytes) {
    numBytesDecoded += bytes.length;
    if (numBytesDecoded >= MAX_SAFARI_DECODE_BYTES) {
        cachedTextDecoder = new TextDecoder('utf-8', { ignoreBOM: true });
        cachedTextDecoder.decode();
        numBytesDecoded = bytes.length;
    }
    return cachedTextDecoder.decode(bytes);
}

const cachedTextEncoder = new TextEncoder();

if (!('encodeInto' in cachedTextEncoder)) {
    cachedTextEncoder.encodeInto = function (arg, view) {
        const buf = cachedTextEncoder.encode(arg);
        view.set(buf);
        return {
            read: arg.length,
            written: buf.length
        };
    };
}

let WASM_VECTOR_LEN = 0;

let wasmModule, wasmInstance, wasm;
function __wbg_finalize_init(instance, module) {
    wasmInstance = instance;
    wasm = instance.exports;
    wasmModule = module;
    cachedDataViewMemory0 = null;
    cachedUint8ArrayMemory0 = null;
    wasm.__wbindgen_start();
    return wasm;
}

async function __wbg_load(module, imports) {
    if (typeof Response === 'function' && module instanceof Response) {
        if (!module.ok) {
            throw new Error(`failed to fetch Wasm: ${module.status} ${module.statusText} fetching '${module.url}'`);
        }

        if (typeof WebAssembly.instantiateStreaming === 'function') {
            try {
                return await WebAssembly.instantiateStreaming(module, imports);
            } catch (e) {
                const validResponse = expectedResponseType(module.type);

                if (validResponse && module.headers.get('Content-Type') !== 'application/wasm') {
                    console.warn("`WebAssembly.instantiateStreaming` failed because your server does not serve Wasm with `application/wasm` MIME type. Falling back to `WebAssembly.instantiate` which is slower. Original error:\n", e);

                } else { throw e; }
            }
        }

        const bytes = await module.arrayBuffer();
        return await WebAssembly.instantiate(bytes, imports);
    } else {
        const instance = await WebAssembly.instantiate(module, imports);

        if (instance instanceof WebAssembly.Instance) {
            return { instance, module };
        } else {
            return instance;
        }
    }

    function expectedResponseType(type) {
        switch (type) {
            case 'basic': case 'cors': case 'default': return true;
        }
        return false;
    }
}

function initSync(module) {
    if (wasm !== undefined) return wasm;


    if (module !== undefined) {
        if (Object.getPrototypeOf(module) === Object.prototype) {
            ({module} = module)
        } else {
            console.warn('using deprecated parameters for `initSync()`; pass a single object instead')
        }
    }

    const imports = __wbg_get_imports();
    if (!(module instanceof WebAssembly.Module)) {
        module = new WebAssembly.Module(module);
    }
    const instance = new WebAssembly.Instance(module, imports);
    return __wbg_finalize_init(instance, module);
}

let __wbg_init_promise;
async function __wbg_init(module_or_path) {
    if (wasm !== undefined) return wasm;
    if (__wbg_init_promise === undefined) {
        __wbg_init_promise = __wbg_init_once(module_or_path);
        __wbg_init_promise.catch(() => { __wbg_init_promise = undefined; });
    }
    return __wbg_init_promise;
}

async function __wbg_init_once(module_or_path) {

    if (module_or_path !== undefined) {
        if (Object.getPrototypeOf(module_or_path) === Object.prototype) {
            ({module_or_path} = module_or_path)
        } else {
            console.warn('using deprecated parameters for the initialization function; pass a single object instead')
        }
    }

    if (module_or_path === undefined) {
        module_or_path = new URL('rtls.wasm', import.meta.url);
    }
    const imports = __wbg_get_imports();

    if (typeof module_or_path === 'string' || (typeof Request === 'function' && module_or_path instanceof Request) || (typeof URL === 'function' && module_or_path instanceof URL)) {
        module_or_path = fetch(module_or_path);
    }

    const { instance, module } = await __wbg_load(await module_or_path, imports);

    return __wbg_finalize_init(instance, module);
}


const initRtls = __wbg_init;

/* ==== transport ==== */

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
