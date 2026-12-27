// SPDX-License-Identifier: MIT OR Apache-2.0
// Copyright (c) 2026 mp0rta
#![no_main]

use h3wire::{Action, FieldRef, Role, StreamId};
use h3wire_fuzz::{Peer, WireOp, id};
use libfuzzer_sys::fuzz_target;

/// A connection whose local uni streams are bound, as a transport would do at startup.
/// The client has sent a GET on stream 0, a HEAD on 4 and a CONNECT on 8, so what the
/// peer sends there is a response.
fn peer(role: Role) -> Peer {
    let mut p = Peer::new(role, true);
    let mut next = match role {
        Role::Client => 2,
        Role::Server => 3,
    };
    while let Some(a) = p.conn.poll_action() {
        if let Action::OpenUni(kind) = a {
            p.conn.bind_uni(kind, StreamId(next)).unwrap();
            next += 4;
        }
    }
    if role == Role::Client {
        let f = |n: &'static str, v: &'static str| FieldRef::new(n.as_bytes(), v.as_bytes());
        for (s, method) in [(0, "GET"), (4, "HEAD")] {
            let req = [
                f(":method", method),
                f(":scheme", "https"),
                f(":authority", "a"),
                f(":path", "/"),
            ];
            p.conn.send_headers(StreamId(s), &req, true).unwrap();
        }
        let connect = [f(":method", "CONNECT"), f(":authority", "a:443")];
        p.conn.send_headers(StreamId(8), &connect, false).unwrap();
    }
    p
}

fuzz_target!(|ops: Vec<WireOp>| {
    for mut p in [peer(Role::Server), peer(Role::Client)] {
        for op in &ops {
            match op {
                WireOp::Recv { stream, bytes, fin } => p.recv(id(*stream), bytes, *fin),
                WireOp::Reset { stream, code } => p.reset(id(*stream), *code),
                WireOp::StopSending { stream, code } => p.stop_sending(id(*stream), *code),
                WireOp::Datagram(payload) => p.datagram(payload),
            }
        }
        p.check();
    }
});
