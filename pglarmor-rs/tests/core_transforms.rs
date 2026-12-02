//! Tests for the recovered `bc(1010)` / `bc(1011)` core transforms.
//!
//! NOTE: written in write-only mode — not yet executed. Verification
//! status: UNVERIFIED — awaiting CI.
//!
//! The known-answer vectors below were produced by an independent
//! Python model of the lifted VM programs and the decompiled native
//! cores (kept in the crate's `notes/` directory). The AES model was
//! anchored to the FIPS-197 AES-128 known answer at Nr = 10 before
//! the Nr = 6 vector was taken, and the TEA trailer was verified
//! byte-by-byte against the decompilation of the core at 0x3720.
//! No plaintext/ciphertext pair from the real library exists, so
//! these vectors pin the *recovered specification*, not the shipped
//! binary's output.

use pglarmor::aes::{Aes128, AES_NR};
use pglarmor::tea;
use pglarmor::{
    bc, decrypt_teacbc_message, encrypt_aesctr_message, BcError, OP_DECRYPT, OP_ENCRYPT,
};

fn hex(s: &str) -> Vec<u8> {
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
        .collect()
}

#[test]
fn aes_reduced_round_known_answer() {
    // Standard AES-128 with Nr = 6 (the native key expansion at
    // 0xEEBC, flag == 1). Same key/plaintext as the FIPS-197 example.
    let key: [u8; 16] = hex("000102030405060708090a0b0c0d0e0f").try_into().unwrap();
    let pt: [u8; 16] = hex("00112233445566778899aabbccddeeff").try_into().unwrap();
    let cipher = Aes128::new(&key, AES_NR);
    assert_eq!(
        cipher.encrypt_block(&pt).to_vec(),
        hex("b6e3b9ede3d146f398a2c823ede4c224")
    );
    // Sanity anchor: with Nr = 10 the same code is FIPS-197 AES-128.
    let cipher10 = Aes128::new(&key, 10);
    assert_eq!(
        cipher10.encrypt_block(&pt).to_vec(),
        hex("69c4e0d86a7b0430d8cdb78070b4c55a")
    );
}

#[test]
fn tea_core_known_answer() {
    // Deterministic core vector: IV head 11223344, key bytes
    // 000102...0f, sample indices with a duplicate (17 twice) to
    // exercise the dedup path of the mask loop.
    let block: Vec<u8> = (0x40u8..0x40 + 48).collect();
    let iv_rand4 = [0x11, 0x22, 0x33, 0x44];
    let rnd16: [u8; 16] = hex("000102030405060708090a0b0c0d0e0f").try_into().unwrap();
    let indices = [3u8, 41, 17, 17, 29, 5, 47, 0, 22, 9, 33, 12];
    let out = tea::core_encrypt(&block, &iv_rand4, &rnd16, &indices).unwrap();
    assert_eq!(
        out[..48].to_vec(),
        hex("677710aba7bafe89e925c88ba8adfdfe8d00dbfef62c24fd785ff98ebf176669df1b8295a191509959b81df8a4b62192")
    );
    // Trailer: indices with [5] swapped for rnd16[3] = 0x03, then the
    // key bytes (with [3] swapped for indices[5] = 5) masked by
    // xkey||xkey, then IV[0..4] masked by xkey[0..4].
    assert_eq!(
        out[48..].to_vec(),
        hex("032911111d032f001609210c117291122eabf3aa197a991c26a3fba20051a053")
    );
    // And the core inverse recovers the block exactly.
    let trailer: [u8; 32] = out[48..].try_into().unwrap();
    assert_eq!(tea::core_decrypt(&out[..48], &trailer).unwrap(), block);
}

#[test]
fn tea_block_assembly_layout() {
    // block_len = round_up_8(len + 8); payload_len = block_len - 8 - zpad.
    for (len, block_len, zpad) in [
        (1usize, 16usize, 7u8),
        (2, 16, 6),
        (7, 16, 1),
        (8, 16, 0),
        (9, 24, 7),
        (40, 48, 0),
        (41, 56, 7),
        (100, 112, 4),
    ] {
        let payload: Vec<u8> = (0..len).map(|i| (i as u8) ^ 0xa5).collect();
        let block = tea::assemble_block(&payload, &[0x5a; 10]);
        assert_eq!(block.len(), block_len, "len {len}");
        assert_eq!(block[0], zpad, "len {len}");
        assert_eq!(tea::disassemble_block(&block).unwrap(), &payload[..], "len {len}");
    }
}

#[test]
fn bc_encrypt_structure_and_teacbc_round_trip() {
    for len in [1usize, 2, 7, 8, 9, 16, 40, 41, 100, 255, 300] {
        let payload: Vec<u8> = (0..len).map(|i| (i * 31 + 7) as u8).collect();
        let msg = bc(OP_ENCRYPT, &payload).unwrap();
        assert_eq!(msg[0], 4, "version byte, len {len}");
        assert_eq!(msg.len(), 1 + ((len + 15) & !7) + 32, "len {len}");
        // bc(1011) is a different scheme; the inverse of bc(1010) is
        // the reconstructed server-side counterpart.
        assert_eq!(decrypt_teacbc_message(&msg).unwrap(), payload, "len {len}");
    }
}

#[test]
fn bc_encrypt_rejects_empty() {
    // The native transform returns null for empty input.
    assert_eq!(bc(OP_ENCRYPT, b""), Err(BcError::EmptyInput));
}

#[test]
fn bc_decrypt_known_answer() {
    // A bc(1011) message built to the recovered specification:
    // key 101112...1f, counter a0a1...af, plaintext 1..=40.
    let msg = hex("0415161718a0a1a2191a1b1c1d1e1fa3a4a5a6a7a8a9aaabacadaeaf1011121314dbf29461c6c1cc54ab5485f97ae2174ac14c8f069bd843fc85f8ae092e46400f064fbb2a3d97fb7fc1ee69609686537e");
    let pt: Vec<u8> = (1u8..=40).collect();
    assert_eq!(bc(OP_DECRYPT, &msg).unwrap(), pt);
}

#[test]
fn aesctr_message_round_trip_through_bc_decrypt() {
    let key: [u8; 16] = hex("2b7e151628aed2a6abf7158809cf4f3c").try_into().unwrap();
    let ctr: [u8; 16] = hex("f0f1f2f3f4f5f6f7f8f9fafbfcfdfeff").try_into().unwrap();
    for len in [0usize, 1, 15, 16, 17, 40, 64] {
        let pt: Vec<u8> = (0..len).map(|i| (i * 17 + 3) as u8).collect();
        let msg = encrypt_aesctr_message(&key, &ctr, &pt);
        assert_eq!(msg.len(), 1 + 32 + (len / 16 + 1) * 16, "len {len}");
        assert_eq!(bc(OP_DECRYPT, &msg).unwrap(), pt, "len {len}");
    }
}

#[test]
fn bc_decrypt_rejects_malformed() {
    // Shorter than the framing.
    assert!(matches!(
        bc(OP_DECRYPT, &[4u8; 33]),
        Err(BcError::MalformedInput(_))
    ));
    assert!(matches!(
        bc(OP_DECRYPT, b""),
        Err(BcError::MalformedInput(_))
    ));
    // A bc(1010) message is not a bc(1011) message: feeding one to
    // the decrypt op must not yield the payload (its "padding" is
    // essentially random; if it happens to parse, the content is
    // garbage, never the original).
    let payload = b"do not confuse the two schemes";
    let tea_msg = bc(OP_ENCRYPT, payload).unwrap();
    if let Ok(out) = bc(OP_DECRYPT, &tea_msg) {
        assert_ne!(out, payload.to_vec());
    }
    // Corrupt padding: build a valid AES message, then flip the last
    // byte's decrypted value by XORing the ciphertext tail — the pad
    // length becomes invalid (0x0f ^ 0xff = 0xf0 > 16).
    let key = [7u8; 16];
    let ctr = [9u8; 16];
    let mut msg = encrypt_aesctr_message(&key, &ctr, b"hello armor world");
    let last = msg.len() - 1;
    msg[last] ^= 0xff;
    assert!(matches!(
        bc(OP_DECRYPT, &msg),
        Err(BcError::MalformedInput(_))
    ));
}
