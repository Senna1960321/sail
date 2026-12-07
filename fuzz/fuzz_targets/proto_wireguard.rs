#![no_main]

//! sail::fuzzing::wireguard: WireGuard wire messages and sans-IO device.

use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    sail::fuzzing::wireguard(data);
});
