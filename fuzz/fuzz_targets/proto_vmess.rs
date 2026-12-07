#![no_main]

//! sail::fuzzing::vmess: VMess AEAD headers, chunked body stream, and XUDP.

use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    sail::fuzzing::vmess(data);
});
