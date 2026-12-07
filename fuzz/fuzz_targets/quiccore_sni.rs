#![no_main]

//! sail::fuzzing::quiccore_sni: quiccore RFC 6066 SNI extension parser.

use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    sail::fuzzing::quiccore_sni(data);
});
