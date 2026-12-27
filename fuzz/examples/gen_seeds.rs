// SPDX-License-Identifier: MIT OR Apache-2.0
// Copyright (c) 2026 mp0rta
//! Writes the committed seed inputs in `fuzz/seeds/<target>/`.
//!
//! Regenerate with `cargo run --manifest-path fuzz/Cargo.toml --example gen_seeds`.
//!
//! `wire` and `api_ops` decode their input with `arbitrary` 1.4: `Enc` below writes that
//! format by hand, and every seed is decoded back and compared before it is written, so a
//! format change fails here instead of silently producing useless seeds.

use arbitrary::{Arbitrary, Unstructured};
use h3wire::FieldRef;
use h3wire_fuzz::{IDS, Op, WireOp};
use h3wire_masque::ip::{
    AssignedAddress, IpPrefix, IpRange, IpTemplate, RequestedAddress, encode_address_assign,
    encode_address_request, encode_routes,
};
use http::Uri;
use std::fmt::Debug;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::path::Path;

#[path = "../../h3wire-masque/tests/packets/mod.rs"]
mod packets;

/// The `arbitrary` 1.4 encoding of a value.
trait Enc {
    fn enc(&self, out: &mut Vec<u8>);
}

impl Enc for u8 {
    fn enc(&self, out: &mut Vec<u8>) {
        out.push(*self);
    }
}

impl Enc for u16 {
    fn enc(&self, out: &mut Vec<u8>) {
        out.extend(self.to_le_bytes());
    }
}

impl Enc for bool {
    fn enc(&self, out: &mut Vec<u8>) {
        out.push(u8::from(*self));
    }
}

/// Each element behind a "continue" byte, then a "stop" byte.
impl<T: Enc> Enc for Vec<T> {
    fn enc(&self, out: &mut Vec<u8>) {
        for x in self {
            out.push(1);
            x.enc(out);
        }
        out.push(0);
    }
}

impl<A: Enc, B: Enc, C: Enc> Enc for (A, B, C) {
    fn enc(&self, out: &mut Vec<u8>) {
        self.0.enc(out);
        self.1.enc(out);
        self.2.enc(out);
    }
}

/// Derived enums pick variant `(u32 * count) >> 32`.
fn variant(i: u64, count: u64, out: &mut Vec<u8>) {
    let v = (i << 32).div_ceil(count);
    out.extend((v as u32).to_le_bytes());
}

impl Enc for WireOp {
    fn enc(&self, out: &mut Vec<u8>) {
        match self {
            WireOp::Recv { stream, bytes, fin } => {
                variant(0, 4, out);
                (*stream, bytes.clone(), *fin).enc(out);
            }
            WireOp::Reset { stream, code } | WireOp::StopSending { stream, code } => {
                variant(
                    if matches!(self, WireOp::Reset { .. }) {
                        1
                    } else {
                        2
                    },
                    4,
                    out,
                );
                stream.enc(out);
                code.enc(out);
            }
            WireOp::Datagram(payload) => {
                variant(3, 4, out);
                payload.enc(out);
            }
        }
    }
}

impl Enc for Op {
    fn enc(&self, out: &mut Vec<u8>) {
        let v = |i, out: &mut Vec<u8>| variant(i, 13, out);
        match self {
            Op::Recv { stream, bytes, fin } => {
                v(0, out);
                (*stream, bytes.clone(), *fin).enc(out);
            }
            Op::Reset { stream, code } => {
                v(1, out);
                stream.enc(out);
                code.enc(out);
            }
            Op::StopSending { stream, code } => {
                v(2, out);
                stream.enc(out);
                code.enc(out);
            }
            Op::SendHeaders {
                stream,
                fields,
                end,
            } => {
                v(3, out);
                stream.enc(out);
                fields.enc(out);
                end.enc(out);
            }
            Op::SendData { stream, len, end } => {
                v(4, out);
                stream.enc(out);
                len.enc(out);
                end.enc(out);
            }
            Op::Sent { stream, n } => {
                v(5, out);
                stream.enc(out);
                n.enc(out);
            }
            Op::DataWritten { stream, n } => {
                v(6, out);
                stream.enc(out);
                n.enc(out);
            }
            Op::OpenUni(x) => {
                v(7, out);
                x.enc(out);
            }
            Op::Release(n) => {
                v(8, out);
                n.enc(out);
            }
            Op::Abort { stream, code } => {
                v(9, out);
                stream.enc(out);
                code.enc(out);
            }
            Op::StartShutdown => v(10, out),
            Op::FinishShutdown => v(11, out),
            Op::TransportClosed => v(12, out),
        }
    }
}

/// A top-level `Vec<T>` input (`arbitrary_take_rest`), checked by decoding it back.
fn ops<T>(list: &[T]) -> Vec<u8>
where
    T: Enc + Debug + for<'a> Arbitrary<'a>,
{
    let mut out = Vec::new();
    for op in list {
        out.push(1);
        op.enc(&mut out);
    }
    let back = Vec::<T>::arbitrary_take_rest(Unstructured::new(&out)).unwrap();
    assert_eq!(
        format!("{back:?}"),
        format!("{list:?}"),
        "arbitrary format changed"
    );
    out
}

/// Index into `IDS` of stream `id`.
fn s(id: u64) -> u8 {
    IDS.iter().position(|&x| x == id).unwrap() as u8
}

fn varint(v: u64) -> Vec<u8> {
    let mut out = Vec::new();
    h3wire::varint::encode(v, &mut out);
    out
}

fn frame(ty: u64, payload: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    h3wire::frame::encode_header(ty, payload.len() as u64, &mut out);
    out.extend_from_slice(payload);
    out
}

fn section(fields: &[(&str, &str)]) -> Vec<u8> {
    let refs: Vec<FieldRef> = fields
        .iter()
        .map(|(n, v)| FieldRef {
            name: n.as_bytes(),
            value: v.as_bytes(),
            never_index: n.starts_with("authorization"),
        })
        .collect();
    let mut out = Vec::new();
    h3wire::qpack::encoder::encode_field_section(&refs, &mut out);
    out
}

fn headers(fields: &[(&str, &str)]) -> Vec<u8> {
    frame(0x01, &section(fields))
}

const GET: [(&str, &str); 4] = [
    (":method", "GET"),
    (":scheme", "https"),
    (":authority", "example.com"),
    (":path", "/index.html"),
];

/// Control stream: type, then SETTINGS (connect protocol, datagrams, an unknown one).
fn control() -> Vec<u8> {
    let params: Vec<u8> = [(0x08, 1), (0x33, 1), (0x06, 16_384), (0x2b60_3742, 7)]
        .iter()
        .flat_map(|&(id, v)| [varint(id), varint(v)].concat())
        .collect();
    [vec![0x00], frame(0x04, &params)].concat()
}

fn response() -> Vec<u8> {
    [
        headers(&[(":status", "103"), ("link", "</a.css>; rel=preload")]),
        headers(&[
            (":status", "200"),
            ("content-type", "text/html"),
            ("content-length", "5"),
        ]),
        frame(0x00, b"hello"),
        headers(&[("x-checksum", "abc")]),
    ]
    .concat()
}

fn request() -> Vec<u8> {
    let post = [
        (":method", "POST"),
        (":scheme", "https"),
        (":authority", "example.com"),
        (":path", "/upload"),
        ("authorization", "secret"),
        ("content-length", "4"),
    ];
    [headers(&post), frame(0x00, b"da"), frame(0x00, b"ta")].concat()
}

fn connect_tunnel() -> Vec<u8> {
    let connect = [
        (":method", "CONNECT"),
        (":protocol", "connect-udp"),
        (":scheme", "https"),
        (":authority", "proxy.example"),
        (":path", "/.well-known/masque/udp/192.0.2.6/443/"),
    ];
    [
        frame(0x30, b"ext"),
        headers(&connect),
        frame(0x00, b"\x00\x04ping"),
    ]
    .concat()
}

fn recv(stream: u64, bytes: Vec<u8>, fin: bool) -> WireOp {
    WireOp::Recv {
        stream: s(stream),
        bytes,
        fin,
    }
}

fn wire_seeds() -> Vec<(&'static str, Vec<u8>)> {
    let client_streams = || {
        vec![
            recv(2, control(), false),
            recv(6, vec![0x02], false),
            recv(10, vec![0x03], false),
        ]
    };
    let server_streams = || {
        vec![
            recv(3, control(), false),
            recv(7, vec![0x02, 0x20], false),
            recv(11, vec![0x03], false),
        ]
    };
    let mut get_split = client_streams();
    let get = headers(&GET);
    for chunk in get.chunks(3) {
        get_split.push(recv(0, chunk.to_vec(), false));
    }
    get_split.push(recv(0, Vec::new(), true));
    let mut upload = client_streams();
    upload.extend([
        recv(4, request(), true),
        WireOp::Datagram(vec![0x01, 0xaa, 0xbb]),
        // First sight of a partial request.
        recv(8, headers(&GET)[..5].to_vec(), false),
    ]);
    // Client uni stream 10 carries the registered type 0x54 here.
    let mut tunnel = vec![recv(2, control(), false), recv(6, vec![0x02], false)];
    tunnel.extend([
        recv(0, connect_tunnel(), false),
        WireOp::Datagram(vec![0x00, 0x00, 0x01]),
        recv(10, [varint(0x54), b"raw".to_vec()].concat(), false),
        WireOp::StopSending {
            stream: s(0),
            code: 0x10c,
        },
        WireOp::Reset {
            stream: s(0),
            code: 0x10c,
        },
    ]);
    let mut response_side = server_streams();
    response_side.extend([
        recv(0, response(), true),
        recv(3, frame(0x07, &varint(4)), false),
        WireOp::Datagram(vec![0x02]),
    ]);
    let mut goaway = client_streams();
    goaway.extend([
        recv(0, headers(&GET), true),
        recv(
            2,
            [frame(0x0d, &varint(8)), frame(0x07, &varint(0))].concat(),
            false,
        ),
        recv(4, headers(&GET), false),
    ]);
    // Answers to the client's HEAD on 4 and CONNECT on 8 (wire.rs): no content after
    // HEAD, a tunnel after a 2xx to CONNECT, and an interim response then a 204 on 0.
    let mut answers = server_streams();
    answers.extend([
        recv(
            4,
            [
                headers(&[(":status", "200"), ("content-length", "5")]),
                frame(0x00, b"hello"),
            ]
            .concat(),
            true,
        ),
        recv(
            8,
            [headers(&[(":status", "200")]), frame(0x00, b"tunnel")].concat(),
            false,
        ),
        recv(8, headers(&[("x-late", "1")]), false),
        recv(
            0,
            [
                headers(&[(":status", "100")]),
                headers(&[(":status", "204")]),
                frame(0x00, b"x"),
            ]
            .concat(),
            true,
        ),
    ]);
    // Request fields with their own rules, a FIN before any HEADERS, then a
    // server-initiated bidirectional stream.
    let mut fields = client_streams();
    fields.extend([
        recv(
            0,
            headers(&[
                (":method", "GET"),
                (":scheme", "https"),
                (":authority", "example.com"),
                (":path", "/"),
                ("host", "example.com"),
                ("te", "trailers"),
            ]),
            true,
        ),
        recv(4, Vec::new(), true),
        recv(1, headers(&GET), false),
    ]);
    [
        ("get_split", get_split),
        ("upload", upload),
        ("tunnel", tunnel),
        ("response", response_side),
        ("goaway", goaway),
        ("answers", answers),
        ("fields", fields),
    ]
    .into_iter()
    .map(|(name, list)| (name, ops(&list)))
    .collect()
}

/// `OpenUni` ops binding all three local uni streams, for both roles.
fn bind_all() -> Vec<Op> {
    // Client ids 2, 6, 10; server ids 3, 7, 11. `OpenUni(x)`: kind `x % 3`, id `IDS[x / 3]`.
    [(2, 0), (6, 1), (10, 2), (3, 0), (7, 1), (11, 2)]
        .into_iter()
        .map(|(id, kind)| Op::OpenUni(s(id) * 3 + kind))
        .collect()
}

/// `Sent` ops that write exactly what is pending on `id`, if that is under 256 bytes: a
/// `Sent` larger than what is pending is refused, so descending powers of two drain it.
fn flush(id: u64) -> [Op; 8] {
    [128, 64, 32, 16, 8, 4, 2, 1].map(|n| Op::Sent { stream: s(id), n })
}

/// Write out everything pending on the local uni streams of either role.
fn flush_uni() -> Vec<Op> {
    [2, 6, 10, 3, 7, 11].into_iter().flat_map(flush).collect()
}

fn op_recv(stream: u64, bytes: Vec<u8>, fin: bool) -> Op {
    Op::Recv {
        stream: s(stream),
        bytes,
        fin,
    }
}

/// `SendHeaders` with fields (empty: the canned request or 200 response of `api_ops`).
fn send_headers(stream: u64, fields: &[(&str, &str)], end: bool) -> Op {
    Op::SendHeaders {
        stream: s(stream),
        fields: fields
            .iter()
            .map(|(n, v)| {
                let never_index = *n == "authorization";
                (n.as_bytes().to_vec(), v.as_bytes().to_vec(), never_index)
            })
            .collect(),
        end,
    }
}

/// `send_data` of `len` bytes and every byte of it written (prefix included).
fn send_body(stream: u64, len: u16, end: bool) -> [Op; 3] {
    let prefix = 1 + varint(len.into()).len() as u16;
    [
        Op::SendData {
            stream: s(stream),
            len,
            end,
        },
        Op::DataWritten {
            stream: s(stream),
            n: 1,
        },
        Op::DataWritten {
            stream: s(stream),
            n: prefix + len - 1,
        },
    ]
}

/// Both roles run every seed: the client's request is stream 0 and its peer input goes
/// there; the server's peer input arrives on stream 4 (or 8), which the client never
/// opened and ignores. The ops meant for one role are refused or harmless in the other.
fn api_seeds() -> Vec<(&'static str, Vec<u8>)> {
    let setup = || {
        [
            bind_all(),
            flush_uni(),
            vec![op_recv(3, control(), false), op_recv(2, control(), false)],
        ]
        .concat()
    };
    // A full exchange each way, the response with a 1xx, a body and trailers.
    let mut exchange = setup();
    exchange.push(send_headers(0, &[], false));
    exchange.extend(flush(0));
    exchange.extend(send_body(0, 5, true));
    exchange.push(op_recv(4, request(), true));
    exchange.push(send_headers(4, &[], false));
    exchange.extend(flush(4));
    exchange.extend(send_body(4, 5, true));
    exchange.extend([
        op_recv(0, headers(&[(":status", "103")]), false),
        Op::Release(0),
        op_recv(
            0,
            [
                headers(&[(":status", "200"), ("content-length", "5")]),
                frame(0x00, b"hello"),
            ]
            .concat(),
            false,
        ),
        Op::Release(1),
        op_recv(0, headers(&[("x-checksum", "abc")]), true),
        Op::Release(2),
    ]);
    // Custom fields with the 'N' bit, trailers, a send-side stop, an abort.
    let mut fields = setup();
    let custom: Vec<(&str, &str)> = GET
        .iter()
        .copied()
        .chain([("x-custom", "v"), ("authorization", "t")])
        .collect();
    fields.push(send_headers(0, &custom, false));
    fields.push(send_headers(0, &[("x-trailer", "1")], true));
    fields.extend(flush(0));
    fields.push(op_recv(8, request(), false));
    fields.push(send_headers(8, &[], false));
    fields.extend(flush(8));
    fields.extend([
        Op::StopSending {
            stream: s(8),
            code: 0x10c,
        },
        send_headers(8, &[("x-trailer", "1")], true),
        op_recv(0, headers(&[(":status", "204")]), true),
        Op::Release(0),
        Op::Abort {
            stream: s(8),
            code: 0x10c,
        },
    ]);
    // GOAWAY both ways, rejections, and a transport close.
    let mut shutdown = setup();
    shutdown.extend([
        op_recv(0, headers(&GET), false),
        op_recv(4, headers(&GET), false),
        Op::StartShutdown,
        Op::Reset {
            stream: s(8),
            code: 0x10b,
        },
        Op::FinishShutdown,
        op_recv(3, frame(0x07, &varint(4)), false),
        op_recv(2, frame(0x07, &varint(0)), false),
        send_headers(8, &[], true),
        Op::TransportClosed,
    ]);
    // Extended CONNECT: tunnel bytes both ways.
    let mut tunnel = setup();
    let connect = [
        (":method", "CONNECT"),
        (":protocol", "websocket"),
        (":scheme", "https"),
        (":authority", "example.com"),
        (":path", "/chat"),
    ];
    tunnel.push(send_headers(0, &connect, false));
    tunnel.extend(flush(0));
    tunnel.push(op_recv(4, connect_tunnel(), false));
    tunnel.push(send_headers(4, &[], false));
    tunnel.extend(flush(4));
    tunnel.extend(send_body(4, 300, false));
    tunnel.extend([
        op_recv(0, headers(&[(":status", "200")]), false),
        Op::Release(0),
        op_recv(
            0,
            [frame(0x30, b"x"), frame(0x00, b"tunnel")].concat(),
            false,
        ),
    ]);
    tunnel.extend(send_body(0, 300, false));
    [
        ("exchange", exchange),
        ("fields", fields),
        ("shutdown", shutdown),
        ("tunnel", tunnel),
    ]
    .into_iter()
    .map(|(name, list)| (name, ops(&list)))
    .collect()
}

fn frame_seeds() -> Vec<(&'static str, Vec<u8>)> {
    let headers_only = |frames: &[(u64, u64)]| -> Vec<u8> {
        let mut out = Vec::new();
        for &(ty, len) in frames {
            h3wire::frame::encode_header(ty, len, &mut out);
        }
        out
    };
    let mixed = headers_only(&[
        (0x00, 5),
        (0x01, 300),
        (0x04, 0),
        (0x07, 1),
        (0x21, 0),
        (0x2b60_3742, 1 << 20),
        ((1 << 62) - 1, (1 << 62) - 1),
    ]);
    // Non-minimal varints: an 8-byte type 0x01 and a 4-byte length.
    let non_minimal = [
        0xc0, 0, 0, 0, 0, 0, 0, 0x01, 0x80, 0, 0, 0x10, 0x40, 0x00, 0x40, 0x3f,
    ];
    vec![
        ("mixed_whole", [vec![0], mixed.clone()].concat()),
        ("mixed_split_1", [vec![1], mixed.clone()].concat()),
        ("mixed_split_5", [vec![5], mixed].concat()),
        ("non_minimal", [&[3][..], &non_minimal].concat()),
    ]
}

fn qpack_seeds() -> Vec<(&'static str, Vec<u8>)> {
    vec![
        ("get", section(&GET)),
        (
            "response_literals",
            section(&[
                (":status", "200"),
                ("content-type", "text/html; charset=utf-8"),
                ("x-unknown-name", "some value"),
                ("authorization", "secret"),
            ]),
        ),
        (
            "trailers",
            section(&[("x-checksum", "abc"), ("grpc-status", "0")]),
        ),
        // Section Acknowledgment, Stream Cancellation, Insert Count Increment.
        ("decoder_instructions", vec![0x80, 0xff, 0x05, 0x41, 0x01]),
        // Set Dynamic Table Capacity 0.
        ("encoder_set_capacity", vec![0x20]),
    ]
}

/// A capsule: type, length, value (varints per `varint`).
fn capsule(ty: u64, value: &[u8]) -> Vec<u8> {
    [varint(ty), varint(value.len() as u64), value.to_vec()].concat()
}

/// First byte: split size (0 = whole) and, with the head index, the action per capsule.
fn capsule_seeds() -> Vec<(&'static str, Vec<u8>)> {
    let valid = [
        capsule(0x00, b"\x00hello"),
        capsule(0x2a, &[9; 70]),
        capsule(0x00, b""),
        capsule(0x4040, b"\x41\x00tail"),
    ]
    .concat();
    // Non-minimal: 8-byte type 0x00 and 4-byte length 2, then a 2-byte leading varint.
    let non_minimal = [0xc0, 0, 0, 0, 0, 0, 0, 0x00, 0x80, 0, 0, 0x02, 0x40, 0x05];
    let truncated = [valid.clone(), capsule(0x2a, &[1; 100])[..40].to_vec()].concat();
    let with = |k: u8, b: &[u8]| [&[k][..], b].concat();
    vec![
        ("valid_whole", with(0, &valid)),
        ("valid_split_1", with(1, &valid)),
        ("valid_split_5", with(5, &valid)),
        ("split_head", with(1, &capsule(0x4040, &[0; 3]))),
        ("non_minimal", with(3, &non_minimal)),
        ("truncated", with(7, &truncated)),
    ]
}

/// `template`, a NUL byte, then a request URI.
fn template_seeds() -> Vec<(&'static str, Vec<u8>)> {
    let t = "https://proxy.example/.well-known/masque/udp/{target_host}/{target_port}/";
    let with = |tpl: &str, uri: &str| [tpl.as_bytes(), b"\0", uri.as_bytes()].concat();
    let p = "/.well-known/masque/udp";
    vec![
        ("default_ipv4", with(t, &format!("{p}/192.0.2.6/443/"))),
        (
            "default_ipv6",
            with(t, &format!("{p}/2001%3Adb8%3A%3A1/443/")),
        ),
        (
            "default_name",
            with(t, &format!("{p}/a%25b%2Fc.example/53/")),
        ),
        ("zone_id", with(t, &format!("{p}/fe80%3A%3A1%25eth0/80/"))),
        (
            "query",
            with("https://p/{target_port}/x/{target_host}?k=v", "/80/x/h?k=v"),
        ),
        (
            "reject_http",
            with("http://p/{target_host}/{target_port}/", "/h/80/"),
        ),
        (
            "reject_partial",
            with("https://p/x{target_host}/{target_port}/", "/xh/80/"),
        ),
        (
            "reject_expr",
            with("https://p/{+target_host}/{target_port}/", "/h/80/"),
        ),
    ]
}

fn ip(s: &str) -> IpAddr {
    s.parse().unwrap()
}

/// The value of the capsule an `encode_*` call appended (1-byte type, varint length).
fn value(f: impl FnOnce(&mut bytes::BytesMut)) -> Vec<u8> {
    let mut out = bytes::BytesMut::new();
    f(&mut out);
    let n = 1 << (out[1] >> 6);
    out[1 + n..].to_vec()
}

/// A selector byte (type mod 3), then a valid capsule value of each type.
fn ip_capsule_seeds() -> Vec<(&'static str, Vec<u8>)> {
    let p4 = IpPrefix::new(ip("192.0.2.0"), 24).unwrap();
    let p6 = IpPrefix::new(ip("2001:db8::"), 64).unwrap();
    let assign = value(|o| {
        let rejected = AssignedAddress::rejection(7.try_into().unwrap(), false);
        let list = [
            AssignedAddress {
                request_id: 0,
                prefix: p4,
            },
            AssignedAddress {
                request_id: 3,
                prefix: p6,
            },
            rejected,
        ];
        encode_address_assign(&list, o).unwrap();
    });
    let request = value(|o| {
        let list = [
            RequestedAddress {
                request_id: 1.try_into().unwrap(),
                prefix: p4,
            },
            RequestedAddress {
                request_id: 2.try_into().unwrap(),
                prefix: p6,
            },
        ];
        encode_address_request(&list, o).unwrap();
    });
    let routes = value(|o| {
        let r = |a, b, p| IpRange::new(ip(a), ip(b), p).unwrap();
        let list = [
            r("0.0.0.0", "255.255.255.255", 0),
            r("::", "ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff", 6),
        ];
        encode_routes(&list, o).unwrap();
    });
    let with = |k: u8, b: &[u8]| [&[k][..], b].concat();
    vec![
        ("assign", with(0, &assign)),
        ("request", with(1, &request)),
        ("routes", with(2, &routes)),
        ("assign_empty", with(0, &[])),
        ("routes_truncated", with(2, &routes[..routes.len() - 3])),
    ]
}

/// `template`, a NUL byte, then a request URI, for `ip_template`.
fn ip_template_seeds() -> Vec<(&'static str, Vec<u8>)> {
    let with = |tpl: &str, uri: &str| [tpl.as_bytes(), b"\0", uri.as_bytes()].concat();
    let default = "https://proxy.example/.well-known/masque/ip/{target}/{ipproto}/";
    let vpn = "https://proxy.example/vpn/{target}/{ipproto}";
    let p = "/.well-known/masque/ip";
    let seeds = vec![
        ("default_any", with(default, &format!("{p}/*/*/"))),
        (
            "default_prefix",
            with(default, &format!("{p}/192.0.2.0%2F24/6/")),
        ),
        (
            "default_v6",
            with(default, &format!("{p}/2001%3Adb8%3A%3A%2F32/58/")),
        ),
        (
            "default_host",
            with(default, &format!("{p}/host.example/17/")),
        ),
        ("vpn_any", with(vpn, "/vpn/*/*")),
        ("vpn_prefix", with(vpn, "/vpn/198.51.100.7/1")),
    ];
    // Every seed is meant to match: one that no longer parses or matches would be dead.
    for (name, bytes) in &seeds {
        let i = bytes.iter().position(|&b| b == 0).unwrap();
        let tpl = IpTemplate::parse(std::str::from_utf8(&bytes[..i]).unwrap());
        let uri = std::str::from_utf8(&bytes[i + 1..])
            .unwrap()
            .parse::<Uri>()
            .unwrap();
        let scope = tpl.unwrap().match_scope(&uri);
        println!("ip_template/{name}: parse ok, match {scope:?}");
        assert!(scope.is_ok(), "ip_template/{name} does not match");
    }
    seeds
}

/// `Input` of `ip_policy`: `arbitrary` 1.4 reads the lists and options from the front and
/// the packet (a `&[u8]`, last field) from the rest. Rules: both sides hold one host
/// prefix per family and a route over every address.
fn ip_policy_seeds() -> Vec<(&'static str, Vec<u8>)> {
    use packets::*;
    let (a, b) = (ip("192.0.2.1"), ip("198.51.100.9"));
    let (a6, b6) = (ip("2001:db8::1"), ip("2001:db8::2"));
    let (v6a, v6b) = (Ipv6Addr::LOCALHOST, Ipv6Addr::UNSPECIFIED);
    let (v4a, v4b) = (Ipv4Addr::new(10, 0, 0, 1), Ipv4Addr::new(10, 0, 0, 2));
    let tcp = packet(a, b, 6, &[0; 20]);
    let quote = packet(b, a, 6, &[0; 8]);
    let packets: Vec<(&str, Vec<u8>)> = vec![
        ("tcp", tcp.clone()),
        ("tcp_v6", packet(a6, b6, 6, &[0; 20])),
        ("fragment", ipv4_frag(v4a, v4b, 17, 8, &[0; 16])),
        ("fragment_v6", ipv6_fragment(v6a, v6b, 6, 1, &[0; 16])),
        (
            "ext_chain",
            ipv6_chain(v6a, v6b, &[0, 60, 51, 44], 6, &[0; 20]),
        ),
        ("icmp_error", unreachable(b, a, &quote)),
        ("icmp_error_cut", unreachable(b, a, &quote[..12])),
        (
            "icmp_error_v6",
            unreachable(b6, a6, &packet(a6, b6, 17, &[0; 8])),
        ),
        ("echo", echo_request(a, b)),
        ("truncated", tcp[..15].to_vec()),
    ];
    let addr = |v6: bool, bits: u128| [vec![u8::from(v6)], bits.to_le_bytes().to_vec()].concat();
    let host = |x: IpAddr| match x {
        IpAddr::V4(x) => [addr(false, u32::from(x).into()), vec![32]].concat(),
        IpAddr::V6(x) => [addr(true, x.into()), vec![128]].concat(),
    };
    let list = |items: Vec<Vec<u8>>| {
        let mut out: Vec<u8> = items
            .into_iter()
            .flat_map(|i| [vec![1], i].concat())
            .collect();
        out.push(0);
        out
    };
    let full = list(vec![
        [addr(false, 0), addr(false, u32::MAX.into()), vec![0]].concat(),
        [addr(true, 0), addr(true, u128::MAX), vec![0]].concat(),
    ]);
    let rules = [
        list(vec![host(a), host(a6)]),
        full.clone(),
        list(vec![host(b), host(b6)]),
        full,
        vec![0, 0, 0], // no target, no protocol, not the proxy
    ]
    .concat();
    packets
        .into_iter()
        .map(|(n, p)| (n, [rules.clone(), p].concat()))
        .collect()
}

fn main() {
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("seeds");
    let targets = [
        ("frame", frame_seeds()),
        ("qpack_decoder", qpack_seeds()),
        ("wire", wire_seeds()),
        ("api_ops", api_seeds()),
        ("capsule_decoder", capsule_seeds()),
        ("template_match", template_seeds()),
        ("ip_capsule", ip_capsule_seeds()),
        ("ip_template", ip_template_seeds()),
        ("ip_policy", ip_policy_seeds()),
    ];
    for (target, seeds) in targets {
        let dir = root.join(target);
        std::fs::create_dir_all(&dir).unwrap();
        for (name, bytes) in seeds {
            std::fs::write(dir.join(name), &bytes).unwrap();
            println!("{target}/{name}: {} bytes", bytes.len());
        }
    }
}
