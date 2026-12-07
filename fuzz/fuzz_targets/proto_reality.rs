#![no_main]

//! sail::fuzzing::reality: REALITY ClientHello/session-ID and reply shaping.

use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    sail::fuzzing::reality(data);
});
