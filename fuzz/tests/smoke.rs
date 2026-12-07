#[test]
fn new_protocol_fuzz_entry_points_handle_edge_inputs_without_panicking() {
    let valid_sni = [
        0x00, 0x10, // list len = 16
        0x00, // host_name
        0x00, 0x0d, // len = 13
        b'a', b'.', b'e', b'x', b'a', b'm', b'p', b'l', b'e', b'.', b'c', b'o', b'm',
    ];
    let ramp: Vec<u8> = (0u8..=255).collect();
    let samples: &[&[u8]] = &[
        b"",
        b"\x00",
        b"\x01\x00\x01\x00\x05hello",
        &valid_sni,
        &[0x16, 0x03, 0x01, 0x00, 0x05, 0x01, 0x00, 0x00, 0x01, 0x00],
        &ramp[..48],
        &ramp[..64],
        &ramp[..92],
        &ramp[..212],
        &ramp,
    ];
    for sample in samples {
        sail::fuzzing::sail(sample);
        sail::fuzzing::reality(sample);
        sail::fuzzing::wireguard(sample);
        sail::fuzzing::vmess(sample);
        sail::fuzzing::quiccore_sni(sample);
    }
}
