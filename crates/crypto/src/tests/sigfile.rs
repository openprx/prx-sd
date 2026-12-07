//! The strict decoders of the signature file.

use crate::sigfile::{base64_decode, hex32};

#[test]
fn base64_decoder_is_strict() {
    let cases: [(&str, &[u8]); 5] = [
        ("", b""),
        ("AA==", &[0]),
        ("AAE=", &[0, 1]),
        ("AAEC", &[0, 1, 2]),
        ("/+7d", &[0xff, 0xee, 0xdd]),
    ];
    for (text, bytes) in cases {
        assert_eq!(base64_decode(text).as_deref(), Some(bytes), "{text}");
    }
    for bad in [
        "A", "AAA", "A===", "AB==", "AAB=", "=AAA", "AA==AAAA", "AA*A", "AA A", "AA-_",
    ] {
        assert_eq!(base64_decode(bad), None, "{bad}");
    }
}

#[test]
fn key_id_hex_is_64_lower_case_characters() {
    let good = "00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff";
    let bytes = hex32(good).unwrap();
    assert_eq!(bytes.first(), Some(&0x00));
    assert_eq!(bytes.get(5), Some(&0x55));
    assert_eq!(bytes.last(), Some(&0xff));
    for bad in [
        &good[..62],
        &format!("{good}00"),
        &good.to_uppercase(),
        &good.replace('a', "g"),
        &good.replacen("00", "0 ", 1),
    ] {
        assert_eq!(hex32(bad), None, "{bad}");
    }
}
