//! Tests for the recovered `libpglarmor.so` surface.
//!
//! NOTE: written in write-only mode — not yet executed. Verification
//! status: UNVERIFIED — awaiting CI.

use pglarmor::base64::{base64_decode, base64_encode_no_wrap, Base64Error};
use pglarmor::xor::{urandom_path, xor_decode, URANDOM_CIPHER, URANDOM_KEY};
use pglarmor::{
    bc, cypher4_encrypt_bytes, BcError, BASE64_FAILED, COMPRESS_FAILED, CRYPT_OK, CYPHER_VERSION,
    DECRYPT_FAILED, ENCRYPT_FAILED, INPUT_INVALID, KEY_CYPHER, KEY_MESSAGE, LOAD_SO_FAILED,
    OP_DECRYPT, OP_ENCRYPT, UNKNOWN_ERR,
};

#[test]
fn op_codes_match_native_dispatch() {
    // The JNI shim at 0x3564 compares the code against 0x3F2 / 0x3F3.
    assert_eq!(OP_ENCRYPT, 0x3F2);
    assert_eq!(OP_DECRYPT, 0x3F3);
}

#[test]
fn java_result_code_constants() {
    // From the dex fields of PglCryptUtils.
    assert_eq!(CRYPT_OK, 0);
    assert_eq!(LOAD_SO_FAILED, 501);
    assert_eq!(INPUT_INVALID, 502);
    assert_eq!(COMPRESS_FAILED, 503);
    assert_eq!(BASE64_FAILED, 504);
    assert_eq!(ENCRYPT_FAILED, 505);
    assert_eq!(DECRYPT_FAILED, 506);
    assert_eq!(UNKNOWN_ERR, 507);
    assert_eq!(CYPHER_VERSION, 4);
    assert_eq!(KEY_MESSAGE, "message");
    assert_eq!(KEY_CYPHER, "cypher");
}

#[test]
fn bc_unknown_op_code_is_native_null() {
    assert_eq!(bc(0, b"data"), Err(BcError::UnknownOpCode(0)));
    assert_eq!(bc(1009, b"data"), Err(BcError::UnknownOpCode(1009)));
    assert_eq!(bc(1012, b"data"), Err(BcError::UnknownOpCode(1012)));
    assert_eq!(bc(-1, b"data"), Err(BcError::UnknownOpCode(-1)));
}

#[test]
fn bc_known_op_codes_run_the_recovered_transforms() {
    // Both core transforms are implemented (README §4c). Encrypt
    // produces a [0x04 ‖ body ‖ trailer] message longer than the
    // input; decrypt rejects a too-short input as malformed rather
    // than reading a garbage length the way the native program would.
    let out = bc(OP_ENCRYPT, b"hello").unwrap();
    assert_eq!(out[0], 4);
    assert_eq!(out.len(), 1 + 16 + 32);
    assert!(matches!(
        bc(OP_DECRYPT, b"hello"),
        Err(BcError::MalformedInput(_))
    ));
    assert_eq!(bc(OP_ENCRYPT, b""), Err(BcError::EmptyInput));
}

#[test]
fn xor_codec_recovers_urandom_path() {
    // The one statically observed decode in the binary.
    let plain = xor_decode(&URANDOM_CIPHER, &URANDOM_KEY);
    assert_eq!(plain, b"/dev/urandom");
    assert_eq!(urandom_path(), "/dev/urandom");
}

#[test]
fn xor_codec_is_its_own_inverse() {
    let key = b"armor-key-1234";
    let data = b"attack at dawn";
    let coded = xor_decode(data, key);
    assert_ne!(coded, data.to_vec());
    assert_eq!(xor_decode(&coded, key), data.to_vec());
}

#[test]
fn xor_codec_output_length_follows_key_not_source() {
    // Native loop runs while key[i] != 0: a short key truncates, and a
    // NUL inside the key ends the output there.
    assert_eq!(xor_decode(b"abcdefgh", b"xy"), vec![b'a' ^ b'x', b'b' ^ b'y']);
    assert_eq!(xor_decode(b"abcdefgh", b"x\0zzzz"), vec![b'a' ^ b'x']);
    // A key longer than the source stops at the source end (the port's
    // documented memory-safety deviation from the original).
    assert_eq!(xor_decode(b"ab", b"xyzw"), vec![b'a' ^ b'x', b'b' ^ b'y']);
}

#[test]
fn base64_rfc4648_vectors_no_wrap() {
    assert_eq!(base64_encode_no_wrap(b""), "");
    assert_eq!(base64_encode_no_wrap(b"f"), "Zg==");
    assert_eq!(base64_encode_no_wrap(b"fo"), "Zm8=");
    assert_eq!(base64_encode_no_wrap(b"foo"), "Zm9v");
    assert_eq!(base64_encode_no_wrap(b"foob"), "Zm9vYg==");
    assert_eq!(base64_encode_no_wrap(b"fooba"), "Zm9vYmE=");
    assert_eq!(base64_encode_no_wrap(b"foobar"), "Zm9vYmFy");
}

#[test]
fn base64_round_trip() {
    for len in 0..33usize {
        let data: Vec<u8> = (0..len).map(|i| (i * 37 + 11) as u8).collect();
        let coded = base64_encode_no_wrap(&data);
        assert!(!coded.contains('\n'));
        assert_eq!(base64_decode(&coded), Ok(data));
    }
}

#[test]
fn base64_decode_tolerates_whitespace_and_rejects_garbage() {
    assert_eq!(base64_decode("Zm9v\nYmFy"), Ok(b"foobar".to_vec()));
    assert_eq!(base64_decode("Zm9v YmFy"), Ok(b"foobar".to_vec()));
    assert_eq!(base64_decode(""), Ok(Vec::new()));
    assert_eq!(base64_decode("Zm9"), Err(Base64Error::InvalidLength));
    assert_eq!(base64_decode("Zm$v"), Err(Base64Error::InvalidByte(b'$')));
    assert_eq!(base64_decode("Zg==Zg=="), Err(Base64Error::InvalidLength));
}

#[test]
fn cypher4_encrypt_bytes_error_mapping() {
    // Library failed to load -> 501, before any input validation.
    assert_eq!(cypher4_encrypt_bytes(false, Some(b"x")), (LOAD_SO_FAILED, None));
    assert_eq!(cypher4_encrypt_bytes(false, None), (LOAD_SO_FAILED, None));
    // Null / empty input -> 502.
    assert_eq!(cypher4_encrypt_bytes(true, None), (INPUT_INVALID, None));
    assert_eq!(cypher4_encrypt_bytes(true, Some(b"")), (INPUT_INVALID, None));
    // Non-empty input reaches bc(1010, ..) and now succeeds: the
    // wrapper returns CRYPT_OK with the encrypted message.
    let (code, out) = cypher4_encrypt_bytes(true, Some(b"payload"));
    assert_eq!(code, CRYPT_OK);
    let out = out.expect("encrypted bytes present");
    assert_eq!(out[0], 4);
    assert_eq!(out.len(), 1 + 16 + 32);
}
