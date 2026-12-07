#![no_main]

//! sail::fuzzing::sail: Sail/1 tokens, prelude, stream headers, and frames.

use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    sail::fuzzing::sail(data);
});
