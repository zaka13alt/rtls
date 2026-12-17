use core::ffi::{c_char, c_int, c_void};
use std::collections::HashMap;
use wasm_bindgen::prelude::*;

#[unsafe(no_mangle)]
pub unsafe extern "C" fn getentropy(buf: *mut c_void, len: usize) -> c_int {
    let out = unsafe { core::slice::from_raw_parts_mut(buf.cast::<u8>(), len) };
    if getrandom::fill(out).is_ok() { 0 } else { -1 }
}

#[repr(C)]
pub struct Timeval {
    tv_sec: i64,
    tv_usec: i64,
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn gettimeofday(tv: *mut Timeval, _tz: *mut c_void) -> c_int {
    let ms = js_sys::Date::now();
    let sec = (ms / 1000.0).floor();
    unsafe {
        tv.write(Timeval {
            tv_sec: sec as i64,
            tv_usec: ((ms - sec * 1000.0) * 1000.0) as i64,
        })
    };
    0
}

use boring_sys as bs;

const TLS1_2_VERSION: u16 = 0x0303;
const TLS1_3_VERSION: u16 = 0x0304;
const SSL_VERIFY_PEER: c_int = 1;
const SSL_ERROR_WANT_READ: c_int = 2;
const SSL_ERROR_WANT_WRITE: c_int = 3;

static CA_STORE: std::sync::OnceLock<usize> = std::sync::OnceLock::new();

fn ca_store() -> *mut bs::X509_STORE {
    *CA_STORE.get_or_init(|| unsafe {
        let store = bs::X509_STORE_new();
        if store.is_null() {
            return 0;
        }
        let pem: &[u8] = include_bytes!("cacert.pem");
        let bio = bs::BIO_new_mem_buf(pem.as_ptr() as *const c_void, pem.len() as isize);
        if !bio.is_null() {
            loop {
                let x = bs::PEM_read_bio_X509(
                    bio,
                    core::ptr::null_mut(),
                    None,
                    core::ptr::null_mut(),
                );
                if x.is_null() {
                    break;
                }
                bs::X509_STORE_add_cert(store, x);
                bs::X509_free(x);
            }
        }
        store as usize
    }) as *mut bs::X509_STORE
}

const CHROME_CIPHERS: &[u8] = b"TLS_AES_128_GCM_SHA256:TLS_AES_256_GCM_SHA384:TLS_CHACHA20_POLY1305_SHA256:ECDHE-ECDSA-AES128-GCM-SHA256:ECDHE-RSA-AES128-GCM-SHA256:ECDHE-ECDSA-AES256-GCM-SHA384:ECDHE-RSA-AES256-GCM-SHA384:ECDHE-ECDSA-CHACHA20-POLY1305:ECDHE-RSA-CHACHA20-POLY1305:ECDHE-RSA-AES128-SHA:ECDHE-RSA-AES256-SHA:AES128-GCM-SHA256:AES256-GCM-SHA384:AES128-SHA:AES256-SHA\0";

const SSL_GROUP_X25519_MLKEM768: u16 = 0x11ec;
const SSL_GROUP_X25519: u16 = 29;
const SSL_GROUP_SECP256R1: u16 = 23;
const SSL_GROUP_SECP384R1: u16 = 24;

unsafe extern "C" fn brotli_decompress(
    _ssl: *mut bs::SSL,
    out: *mut *mut bs::CRYPTO_BUFFER,
    uncompressed_len: usize,
    inp: *const u8,
    in_len: usize,
) -> c_int {
    let input = unsafe { core::slice::from_raw_parts(inp, in_len) };
    let mut decomp: Vec<u8> = Vec::with_capacity(uncompressed_len);
    {
        use std::io::Read;
        let mut r = brotli_decompressor::Decompressor::new(input, 4096);
        if r.read_to_end(&mut decomp).is_err() {
            return 0;
        }
    }
    if decomp.len() != uncompressed_len {
        return 0;
    }
    let buf = unsafe { bs::CRYPTO_BUFFER_new(decomp.as_ptr(), decomp.len(), core::ptr::null_mut()) };
    if buf.is_null() {
        return 0;
    }
    unsafe { *out = buf };
    1
}

fn make_chrome_ctx(ws: bool) -> Result<*mut bs::SSL_CTX, String> {
    unsafe {
        let method = bs::TLS_method();
        if method.is_null() {
            return Err("TLS_method null".into());
        }
        let ctx = bs::SSL_CTX_new(method);
        if ctx.is_null() {
            return Err("SSL_CTX_new null".into());
        }
        bs::SSL_CTX_set_min_proto_version(ctx, TLS1_2_VERSION);
        bs::SSL_CTX_set_max_proto_version(ctx, TLS1_3_VERSION);
        let store = ca_store();
        if !store.is_null() {
            bs::SSL_CTX_set1_verify_cert_store(ctx, store);
        }
        bs::SSL_CTX_set_verify(ctx, SSL_VERIFY_PEER, None);
        if bs::SSL_CTX_set_cipher_list(ctx, CHROME_CIPHERS.as_ptr() as *const c_char) != 1 {
            return Err("set_cipher_list failed".into());
        }
        let groups: [u16; 4] = [
            SSL_GROUP_X25519_MLKEM768,
            SSL_GROUP_X25519,
            SSL_GROUP_SECP256R1,
            SSL_GROUP_SECP384R1,
        ];
        if bs::SSL_CTX_set1_group_ids(ctx, groups.as_ptr(), groups.len()) != 1 {
            return Err("set1_group_ids failed".into());
        }
        let sigalgs: [u16; 8] = [
            0x0403, 0x0804, 0x0401, 0x0503, 0x0805, 0x0501, 0x0806, 0x0601,
        ];
        if bs::SSL_CTX_set_verify_algorithm_prefs(ctx, sigalgs.as_ptr(), sigalgs.len()) != 1 {
            return Err("set_verify_algorithm_prefs failed".into());
        }
        bs::SSL_CTX_set_grease_enabled(ctx, 1);
        bs::SSL_CTX_set_permute_extensions(ctx, 1);
        bs::SSL_CTX_enable_ocsp_stapling(ctx);
        bs::SSL_CTX_enable_signed_cert_timestamps(ctx);
        bs::SSL_CTX_add_cert_compression_alg(ctx, 2, None, Some(brotli_decompress));
        let alpn: &[u8] = if ws { b"\x08http/1.1" } else { b"\x02h2\x08http/1.1" };
        if bs::SSL_CTX_set_alpn_protos(ctx, alpn.as_ptr(), alpn.len()) != 0 {
            return Err("set_alpn_protos failed".into());
        }
        Ok(ctx)
    }
}

fn hpack_int(out: &mut Vec<u8>, mut val: usize, prefix_bits: u8, flags: u8) {
    let max = (1u32 << prefix_bits) as usize - 1;
    if val < max {
        out.push(flags | val as u8);
        return;
    }
    out.push(flags | max as u8);
    val -= max;
    while val >= 128 {
        out.push(((val & 0x7f) | 0x80) as u8);
        val >>= 7;
    }
    out.push(val as u8);
}

fn hpack_str(out: &mut Vec<u8>, s: &[u8]) {
    hpack_int(out, s.len(), 7, 0);
    out.extend_from_slice(s);
}

fn hpack_encode(headers: &[(Vec<u8>, Vec<u8>)]) -> Vec<u8> {
    let mut out = Vec::new();
    for (n, v) in headers {
        out.push(0x00);
        hpack_str(&mut out, n);
        hpack_str(&mut out, v);
    }
    out
}

fn h2_frame(out: &mut Vec<u8>, ftype: u8, flags: u8, stream: u32, payload: &[u8]) {
    let len = payload.len();
    out.push((len >> 16) as u8);
    out.push((len >> 8) as u8);
    out.push(len as u8);
    out.push(ftype);
    out.push(flags);
    out.extend_from_slice(&(stream & 0x7fff_ffff).to_be_bytes());
    out.extend_from_slice(payload);
}

const H2_PREFACE: &[u8] = b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n";
const MAX_FRAME: usize = 16384;

fn skip_conn_header(name: &str) -> bool {
    matches!(
        name,
        "connection" | "keep-alive" | "proxy-connection" | "transfer-encoding" | "upgrade" | "host"
    )
}

struct Stream {
    method: String,
    path: String,
    authority: String,
    headers: Vec<(String, String)>,
    body: Vec<u8>,
    hdr_block: Vec<u8>,
    status: u16,
    resp_headers: Vec<(String, String)>,
    resp_body: Vec<u8>,
    done: bool,
    failed: bool,
    is_h2: bool,
}

#[wasm_bindgen]
pub struct Conn {
    ssl: *mut bs::SSL,
    ctx: *mut bs::SSL_CTX,
    rbio: *mut bs::BIO,
    wbio: *mut bs::BIO,
    hs_done: bool,
    is_h2: bool,
    h2_init_sent: bool,
    dead: bool,
    hpack_dec: hpack::Decoder<'static>,
    next_id: u32,
    streams: HashMap<u32, Stream>,
    order: Vec<u32>,
    plain: Vec<u8>,
    cur_h1: u32,
    err_msg: String,
}

#[wasm_bindgen]
impl Conn {
    #[wasm_bindgen(constructor)]
    pub fn new(host: &str, ws: bool) -> Result<Conn, JsValue> {
        unsafe {
            let ctx = make_chrome_ctx(ws).map_err(|e| JsValue::from_str(&e))?;
            let ssl = bs::SSL_new(ctx);
            if ssl.is_null() {
                bs::SSL_CTX_free(ctx);
                return Err(JsValue::from_str("SSL_new null"));
            }
            let host_c = format!("{host}\0");
            bs::SSL_set_tlsext_host_name(ssl, host_c.as_ptr() as *const c_char);
            bs::SSL_set1_host(ssl, host_c.as_ptr() as *const c_char);
            bs::SSL_set_enable_ech_grease(ssl, 1);
            bs::SSL_set_alps_use_new_codepoint(ssl, 1);
            let alps = b"h2";
            bs::SSL_add_application_settings(ssl, alps.as_ptr(), alps.len(), core::ptr::null(), 0);
            let rbio = bs::BIO_new(bs::BIO_s_mem());
            let wbio = bs::BIO_new(bs::BIO_s_mem());
            if rbio.is_null() || wbio.is_null() {
                return Err(JsValue::from_str("BIO_new null"));
            }
            bs::SSL_set_bio(ssl, rbio, wbio);
            bs::SSL_set_connect_state(ssl);
            let mut dec = hpack::Decoder::new();
            dec.set_max_table_size(65536);
            Ok(Conn {
                ssl,
                ctx,
                rbio,
                wbio,
                hs_done: false,
                is_h2: false,
                h2_init_sent: false,
                dead: false,
                hpack_dec: dec,
                next_id: 1,
                streams: HashMap::new(),
                order: Vec::new(),
                plain: Vec::new(),
                cur_h1: 0,
                err_msg: String::new(),
            })
        }
    }

    pub fn recv(&mut self, data: &[u8]) {
        if data.is_empty() {
            return;
        }
        unsafe {
            bs::BIO_write(self.rbio, data.as_ptr() as *const c_void, data.len() as c_int);
        }
    }

    pub fn send(&mut self) -> Vec<u8> {
        let mut out = Vec::new();
        unsafe {
            let mut buf = [0u8; 16384];
            loop {
                let n = bs::BIO_read(self.wbio, buf.as_mut_ptr() as *mut c_void, buf.len() as c_int);
                if n <= 0 {
                    break;
                }
                out.extend_from_slice(&buf[..n as usize]);
            }
        }
        out
    }

    fn mark_dead(&mut self, msg: &str) {
        self.dead = true;
        if self.err_msg.is_empty() {
            self.err_msg = msg.to_string();
        }
        for id in &self.order {
            if let Some(s) = self.streams.get_mut(id) {
                if !s.done {
                    s.failed = true;
                }
            }
        }
    }

    fn ssl_write_all(&mut self, data: &[u8]) -> bool {
        let mut off = 0;
        while off < data.len() {
            let w = unsafe {
                bs::SSL_write(
                    self.ssl,
                    data[off..].as_ptr() as *const c_void,
                    (data.len() - off) as c_int,
                )
            };
            if w > 0 {
                off += w as usize;
                continue;
            }
            let e = unsafe { bs::SSL_get_error(self.ssl, w) };
            if e == SSL_ERROR_WANT_READ || e == SSL_ERROR_WANT_WRITE {
                return true;
            }
            self.mark_dead(&format!("ssl_write {e}"));
            return false;
        }
        true
    }

    pub fn poll_io(&mut self) -> i32 {
        if self.dead {
            return -1;
        }
        if !self.hs_done {
            let r = unsafe { bs::SSL_do_handshake(self.ssl) };
            if r == 1 {
                self.hs_done = true;
                self.is_h2 = self.alpn() == "h2";
            } else {
                let e = unsafe { bs::SSL_get_error(self.ssl, r) };
                if e == SSL_ERROR_WANT_READ || e == SSL_ERROR_WANT_WRITE {
                    return 0;
                }
                self.mark_dead(&format!("handshake {e}"));
                return -1;
            }
        }
        if self.is_h2 && !self.h2_init_sent {
            let mut out = Vec::new();
            out.extend_from_slice(H2_PREFACE);
            let mut settings = Vec::new();
            for (id, val) in [(1u16, 65536u32), (2, 0), (4, 6291456), (6, 262144)] {
                settings.extend_from_slice(&id.to_be_bytes());
                settings.extend_from_slice(&val.to_be_bytes());
            }
            h2_frame(&mut out, 4, 0, 0, &settings);
            h2_frame(&mut out, 8, 0, 0, &15663105u32.to_be_bytes());
            if !self.ssl_write_all(&out) {
                return -1;
            }
            self.h2_init_sent = true;
        }
        1
    }

    pub fn tls_write(&mut self, data: &[u8]) -> bool {
        self.ssl_write_all(data)
    }

    pub fn tls_read(&mut self) -> Vec<u8> {
        let mut out = Vec::new();
        unsafe {
            let mut buf = [0u8; 16384];
            loop {
                let n = bs::SSL_read(self.ssl, buf.as_mut_ptr() as *mut c_void, buf.len() as c_int);
                if n > 0 {
                    out.extend_from_slice(&buf[..n as usize]);
                    continue;
                }
                let e = bs::SSL_get_error(self.ssl, n);
                if e == SSL_ERROR_WANT_READ || e == SSL_ERROR_WANT_WRITE {
                    break;
                }
                self.mark_dead(&format!("ssl_read {e}"));
                break;
            }
        }
        out
    }

    pub fn open_stream(
        &mut self,
        method: &str,
        path: &str,
        authority: &str,
        headers: Vec<String>,
        body: &[u8],
    ) -> u32 {
        let mut hs = Vec::new();
        let mut i = 0;
        while i + 1 < headers.len() {
            hs.push((headers[i].clone(), headers[i + 1].clone()));
            i += 2;
        }
        let id = if self.is_h2 {
            let v = self.next_id;
            self.next_id += 2;
            v
        } else {
            1
        };
        let st = Stream {
            method: method.to_string(),
            path: path.to_string(),
            authority: authority.to_string(),
            headers: hs,
            body: body.to_vec(),
            hdr_block: Vec::new(),
            status: 0,
            resp_headers: Vec::new(),
            resp_body: Vec::new(),
            done: false,
            failed: false,
            is_h2: self.is_h2,
        };
        let out = if self.is_h2 {
            self.build_h2(id, &st)
        } else {
            self.cur_h1 = id;
            self.build_h1(&st)
        };
        self.streams.insert(id, st);
        self.order.push(id);
        if !self.ssl_write_all(&out) {
            if let Some(s) = self.streams.get_mut(&id) {
                s.failed = true;
            }
        }
        id
    }

    fn build_h1(&self, st: &Stream) -> Vec<u8> {
        let mut r = format!("{} {} HTTP/1.1\r\n", st.method, st.path).into_bytes();
        r.extend_from_slice(format!("Host: {}\r\n", st.authority).as_bytes());
        for (n, v) in &st.headers {
            let ln = n.to_ascii_lowercase();
            if skip_conn_header(&ln) {
                continue;
            }
            r.extend_from_slice(format!("{n}: {v}\r\n").as_bytes());
        }
        r.extend_from_slice(b"Connection: close\r\n\r\n");
        r.extend_from_slice(&st.body);
        r
    }

    fn build_h2(&self, id: u32, st: &Stream) -> Vec<u8> {
        let mut hdrs: Vec<(Vec<u8>, Vec<u8>)> = Vec::new();
        hdrs.push((b":method".to_vec(), st.method.as_bytes().to_vec()));
        hdrs.push((b":authority".to_vec(), st.authority.as_bytes().to_vec()));
        hdrs.push((b":scheme".to_vec(), b"https".to_vec()));
        hdrs.push((b":path".to_vec(), st.path.as_bytes().to_vec()));
        for (n, v) in &st.headers {
            let ln = n.to_ascii_lowercase();
            if skip_conn_header(&ln) || ln.starts_with(':') {
                continue;
            }
            hdrs.push((ln.into_bytes(), v.as_bytes().to_vec()));
        }
        let block = hpack_encode(&hdrs);
        let mut out = Vec::new();
        let end_stream = if st.body.is_empty() { 0x1 } else { 0 };
        h2_frame(&mut out, 1, 0x4 | end_stream, id, &block);
        if !st.body.is_empty() {
            let mut off = 0;
            while off < st.body.len() {
                let end = (off + MAX_FRAME).min(st.body.len());
                let last = end == st.body.len();
                h2_frame(&mut out, 0, if last { 0x1 } else { 0 }, id, &st.body[off..end]);
                off = end;
            }
        }
        out
    }

    pub fn pump(&mut self) -> i32 {
        if self.dead {
            return -1;
        }
        unsafe {
            let mut buf = [0u8; 16384];
            loop {
                let n = bs::SSL_read(self.ssl, buf.as_mut_ptr() as *mut c_void, buf.len() as c_int);
                if n > 0 {
                    self.plain.extend_from_slice(&buf[..n as usize]);
                    continue;
                }
                let e = bs::SSL_get_error(self.ssl, n);
                if e == SSL_ERROR_WANT_READ || e == SSL_ERROR_WANT_WRITE {
                    break;
                }
                if self.is_h2 {
                    break;
                }
                self.process_h1_close();
                self.mark_dead("eof");
                return -1;
            }
        }
        if self.is_h2 {
            self.process_h2();
        } else {
            self.process_h1();
        }
        if self.dead {
            -1
        } else {
            0
        }
    }

    fn process_h2(&mut self) {
        let mut outbuf = Vec::new();
        let mut pos = 0;
        loop {
            if self.plain.len() < pos + 9 {
                break;
            }
            let len = ((self.plain[pos] as usize) << 16)
                | ((self.plain[pos + 1] as usize) << 8)
                | (self.plain[pos + 2] as usize);
            let ftype = self.plain[pos + 3];
            let flags = self.plain[pos + 4];
            let stream = u32::from_be_bytes([
                self.plain[pos + 5] & 0x7f,
                self.plain[pos + 6],
                self.plain[pos + 7],
                self.plain[pos + 8],
            ]);
            if self.plain.len() < pos + 9 + len {
                break;
            }
            let payload = self.plain[pos + 9..pos + 9 + len].to_vec();
            pos += 9 + len;
            match ftype {
                4 => {
                    if flags & 0x1 == 0 {
                        h2_frame(&mut outbuf, 4, 0x1, 0, &[]);
                    }
                }
                6 => {
                    if flags & 0x1 == 0 {
                        h2_frame(&mut outbuf, 6, 0x1, 0, &payload);
                    }
                }
                1 | 9 => {
                    let (hs, he) = if ftype == 1 {
                        let mut s0 = 0usize;
                        let mut e0 = payload.len();
                        if flags & 0x8 != 0 && !payload.is_empty() {
                            let pad = payload[0] as usize;
                            s0 = 1;
                            if 1 + pad <= payload.len() {
                                e0 = payload.len() - pad;
                            }
                        }
                        if flags & 0x20 != 0 && e0 >= s0 + 5 {
                            s0 += 5;
                        }
                        (s0, e0)
                    } else {
                        (0, payload.len())
                    };
                    if let Some(s) = self.streams.get_mut(&stream) {
                        if hs <= he {
                            s.hdr_block.extend_from_slice(&payload[hs..he]);
                        }
                    }
                    if flags & 0x4 != 0 {
                        let blk = self
                            .streams
                            .get_mut(&stream)
                            .map(|s| core::mem::take(&mut s.hdr_block));
                        if let Some(blk) = blk {
                            match self.hpack_dec.decode(&blk) {
                                Ok(list) => {
                                    if let Some(s) = self.streams.get_mut(&stream) {
                                        for (n, v) in list {
                                            let name = String::from_utf8_lossy(&n).into_owned();
                                            let val = String::from_utf8_lossy(&v).into_owned();
                                            if name == ":status" {
                                                s.status = val.parse().unwrap_or(0);
                                            } else if !name.starts_with(':') {
                                                s.resp_headers.push((name, val));
                                            }
                                        }
                                        if flags & 0x1 != 0 {
                                            s.done = true;
                                        }
                                    }
                                }
                                Err(_) => {
                                    self.mark_dead("hpack");
                                    return;
                                }
                            }
                        }
                    }
                }
                0 => {
                    if len > 0 {
                        h2_frame(&mut outbuf, 8, 0, 0, &(len as u32).to_be_bytes());
                        h2_frame(&mut outbuf, 8, 0, stream, &(len as u32).to_be_bytes());
                    }
                    let (ds, de) = if flags & 0x8 != 0 {
                        if payload.is_empty() {
                            (0, 0)
                        } else {
                            let pad = payload[0] as usize;
                            if 1 + pad <= payload.len() {
                                (1, payload.len() - pad)
                            } else {
                                (0, 0)
                            }
                        }
                    } else {
                        (0, payload.len())
                    };
                    if let Some(s) = self.streams.get_mut(&stream) {
                        s.resp_body.extend_from_slice(&payload[ds..de]);
                        if flags & 0x1 != 0 {
                            s.done = true;
                        }
                    }
                }
                7 => {
                    self.mark_dead("goaway");
                    if pos > 0 {
                        self.plain.drain(0..pos);
                    }
                    return;
                }
                3 => {
                    if let Some(s) = self.streams.get_mut(&stream) {
                        if !s.done {
                            s.failed = true;
                        }
                    }
                }
                _ => {}
            }
        }
        if pos > 0 {
            self.plain.drain(0..pos);
        }
        if !outbuf.is_empty() {
            self.ssl_write_all(&outbuf);
        }
    }

    fn process_h1(&mut self) {
        let id = self.cur_h1;
        let plain = self.plain.clone();
        let hdr_end = match find_subseq(&plain, b"\r\n\r\n") {
            Some(i) => i + 4,
            None => return,
        };
        let head = String::from_utf8_lossy(&plain[..hdr_end]).into_owned();
        let mut lines = head.split("\r\n");
        let status_line = lines.next().unwrap_or("");
        let sp: Vec<&str> = status_line.splitn(3, ' ').collect();
        let mut status = 0u16;
        if sp.len() >= 2 {
            status = sp[1].parse().unwrap_or(0);
        }
        let mut cl: Option<usize> = None;
        let mut chunked = false;
        let mut rh = Vec::new();
        for line in lines {
            if line.is_empty() {
                continue;
            }
            if let Some(ci) = line.find(':') {
                let n = line[..ci].trim().to_string();
                let v = line[ci + 1..].trim().to_string();
                let ln = n.to_ascii_lowercase();
                if ln == "content-length" {
                    cl = v.parse().ok();
                } else if ln == "transfer-encoding" && v.to_ascii_lowercase().contains("chunked") {
                    chunked = true;
                }
                rh.push((n, v));
            }
        }
        let body_part = &plain[hdr_end..];
        if let Some(s) = self.streams.get_mut(&id) {
            s.status = status;
            s.resp_headers = rh;
            if let Some(n) = cl {
                if body_part.len() >= n {
                    s.resp_body = body_part[..n].to_vec();
                    s.done = true;
                }
            } else if chunked {
                if let Some(end) = find_subseq(body_part, b"0\r\n\r\n") {
                    s.resp_body = dechunk(&body_part[..end]);
                    s.done = true;
                }
            }
        }
    }

    fn process_h1_close(&mut self) {
        let id = self.cur_h1;
        let plain = self.plain.clone();
        if let Some(hdr_end) = find_subseq(&plain, b"\r\n\r\n") {
            if let Some(s) = self.streams.get_mut(&id) {
                if !s.done {
                    s.resp_body = plain[hdr_end + 4..].to_vec();
                    s.done = true;
                }
            }
        }
    }

    pub fn finalize(&mut self, id: u32) {
        let s = match self.streams.get_mut(&id) {
            Some(s) => s,
            None => return,
        };
        let mut enc = String::new();
        for (n, v) in &s.resp_headers {
            if n.eq_ignore_ascii_case("content-encoding") {
                enc = v.trim().to_ascii_lowercase();
            }
        }
        if !enc.is_empty() {
            if let Some(dec) = decode_body(&enc, &s.resp_body) {
                s.resp_body = dec;
                s.resp_headers.retain(|(n, _)| {
                    !n.eq_ignore_ascii_case("content-encoding")
                        && !n.eq_ignore_ascii_case("content-length")
                });
            }
        }
    }

    pub fn stream_done(&self, id: u32) -> bool {
        self.streams.get(&id).map(|s| s.done).unwrap_or(false)
    }
    pub fn stream_failed(&self, id: u32) -> bool {
        self.streams.get(&id).map(|s| s.failed).unwrap_or(false)
    }
    pub fn stream_status(&self, id: u32) -> u16 {
        self.streams.get(&id).map(|s| s.status).unwrap_or(0)
    }
    pub fn stream_headers(&self, id: u32) -> Vec<String> {
        let mut v = Vec::new();
        if let Some(s) = self.streams.get(&id) {
            for (n, val) in &s.resp_headers {
                v.push(n.clone());
                v.push(val.clone());
            }
        }
        v
    }
    pub fn stream_body(&self, id: u32) -> Vec<u8> {
        self.streams.get(&id).map(|s| s.resp_body.clone()).unwrap_or_default()
    }
    pub fn stream_free(&mut self, id: u32) {
        self.streams.remove(&id);
        self.order.retain(|&x| x != id);
    }

    pub fn is_dead(&self) -> bool {
        self.dead
    }
    pub fn err(&self) -> String {
        self.err_msg.clone()
    }

    pub fn alpn(&self) -> String {
        unsafe {
            let mut p: *const u8 = core::ptr::null();
            let mut len: u32 = 0;
            bs::SSL_get0_alpn_selected(self.ssl, &mut p, &mut len);
            if p.is_null() || len == 0 {
                return String::new();
            }
            String::from_utf8_lossy(core::slice::from_raw_parts(p, len as usize)).into_owned()
        }
    }
    pub fn is_h2(&self) -> bool {
        self.is_h2
    }
}

impl Drop for Conn {
    fn drop(&mut self) {
        unsafe {
            if !self.ssl.is_null() {
                bs::SSL_free(self.ssl);
            }
            if !self.ctx.is_null() {
                bs::SSL_CTX_free(self.ctx);
            }
        }
    }
}

fn decode_body(enc: &str, data: &[u8]) -> Option<Vec<u8>> {
    use std::io::Read;
    let first = enc.split(',').next().unwrap_or("").trim();
    match first {
        "gzip" | "x-gzip" => {
            let mut d = flate2::read::GzDecoder::new(data);
            let mut o = Vec::new();
            d.read_to_end(&mut o).ok()?;
            Some(o)
        }
        "deflate" => {
            let mut o = Vec::new();
            if flate2::read::ZlibDecoder::new(data).read_to_end(&mut o).is_ok() {
                return Some(o);
            }
            o.clear();
            flate2::read::DeflateDecoder::new(data).read_to_end(&mut o).ok()?;
            Some(o)
        }
        "br" => {
            let mut o = Vec::new();
            brotli_decompressor::Decompressor::new(data, 4096)
                .read_to_end(&mut o)
                .ok()?;
            Some(o)
        }
        "zstd" => {
            let mut dec = ruzstd::StreamingDecoder::new(data).ok()?;
            let mut o = Vec::new();
            dec.read_to_end(&mut o).ok()?;
            Some(o)
        }
        _ => None,
    }
}

fn dechunk(data: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    let mut i = 0;
    while i < data.len() {
        let nl = match find_subseq(&data[i..], b"\r\n") {
            Some(p) => i + p,
            None => break,
        };
        let size_str = String::from_utf8_lossy(&data[i..nl]);
        let sz = usize::from_str_radix(size_str.trim().split(';').next().unwrap_or("0"), 16).unwrap_or(0);
        if sz == 0 {
            break;
        }
        let start = nl + 2;
        if start + sz > data.len() {
            break;
        }
        out.extend_from_slice(&data[start..start + sz]);
        i = start + sz + 2;
    }
    out
}

fn find_subseq(hay: &[u8], needle: &[u8]) -> Option<usize> {
    if needle.is_empty() || hay.len() < needle.len() {
        return None;
    }
    hay.windows(needle.len()).position(|w| w == needle)
}
