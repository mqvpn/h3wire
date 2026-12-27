// SPDX-License-Identifier: MIT OR Apache-2.0
// Copyright (c) 2026 mp0rta
#![no_main]
// The capsule carrier's receive path feeding a CONNECT-IP tunnel state: no panic, and the
// same result whatever the stream's split into reads.
use h3wire_masque::carrier_fuzz::run;
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let Some((&k, stream)) = data.split_first() else {
        return;
    };
    let (ip, proxy, chunk) = (k & 1 != 0, k & 2 != 0, usize::from(k >> 2) % 17 + 1);
    let whole = run(stream, stream.len(), ip, proxy);
    assert_eq!(run(stream, chunk, ip, proxy), whole);
});
