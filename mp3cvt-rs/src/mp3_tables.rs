//! MPEG-1 Layer III encoder tables.
//!
//! The Huffman code tables and the scalefactor-length tables are the
//! standard MPEG-1 Layer III tables as used by the Shine encoder
//! (`shine_slen1_tab`, `shine_slen2_tab`, and the `t*HB`/`t*l` arrays in
//! Shine's `huffman.c`); they are part of the MPEG specification's
//! normative Huffman code tables, reproduced here in Rust form.
//!
//! Only the tables this encoder uses are included: pair tables 1, 2, 3,
//! 5, 6, 7 and 10 (maximum absolute quantized value 7) and quadruple
//! table 32 (count1table_select = 0).

/// `slen1` values indexed by `scalefac_compress` (Shine `shine_slen1_tab`).
pub const SLEN1_TAB: [u8; 16] = [0, 0, 0, 0, 3, 1, 1, 1, 2, 2, 2, 3, 3, 3, 4, 4];

/// `slen2` values indexed by `scalefac_compress` (Shine `shine_slen2_tab`).
pub const SLEN2_TAB: [u8; 16] = [0, 1, 2, 3, 0, 1, 2, 3, 1, 2, 3, 1, 2, 3, 2, 3];

/// MPEG-1 long-block scalefactor band boundaries (22 entries: 21 bands
/// plus the granule size 576), indexed by samplerate index:
/// 0 = 44100 Hz, 1 = 48000 Hz, 2 = 32000 Hz.
pub const SFB_LONG: [[u16; 22]; 3] = [
    [
        0, 4, 8, 12, 16, 20, 24, 30, 36, 44, 52, 62, 74, 90, 110, 134, 162, 196, 238, 288, 342,
        418,
    ],
    [
        0, 4, 8, 12, 16, 20, 24, 30, 36, 42, 50, 60, 72, 88, 106, 128, 156, 190, 230, 276, 330,
        384,
    ],
    [
        0, 4, 8, 12, 16, 20, 24, 30, 36, 44, 54, 66, 82, 102, 126, 156, 194, 240, 296, 364, 448,
        550,
    ],
];

/// The final band boundary (granule size) appended to each SFB_LONG row.
pub const GRANULE_SIZE: u16 = 576;

/// One Huffman pair table: `codes[i]` is the code for the pair whose
/// index is `x * ylen + y`, `lens[i]` its length in bits. The tables
/// store magnitudes only; a sign bit follows each nonzero value.
pub struct PairTable {
    pub xlen: u8,
    pub ylen: u8,
    pub codes: &'static [u32],
    pub lens: &'static [u8],
}

/// Table 1: values 0..=1 (2x2).
pub const T1: PairTable = PairTable {
    xlen: 2,
    ylen: 2,
    codes: &[1, 1, 1, 0],
    lens: &[1, 3, 2, 3],
};

/// Table 2: values 0..=2 (3x3).
pub const T2: PairTable = PairTable {
    xlen: 3,
    ylen: 3,
    codes: &[1, 2, 1, 3, 1, 1, 3, 2, 0],
    lens: &[1, 3, 6, 3, 3, 5, 5, 5, 6],
};

/// Table 3: values 0..=2 (3x3).
pub const T3: PairTable = PairTable {
    xlen: 3,
    ylen: 3,
    codes: &[3, 2, 1, 1, 1, 1, 3, 2, 0],
    lens: &[2, 2, 6, 3, 2, 5, 5, 5, 6],
};

/// Table 5: values 0..=3 (4x4).
pub const T5: PairTable = PairTable {
    xlen: 4,
    ylen: 4,
    codes: &[1, 2, 6, 5, 3, 1, 4, 4, 7, 5, 7, 1, 6, 1, 1, 0],
    lens: &[1, 3, 6, 7, 3, 3, 6, 7, 6, 6, 7, 8, 7, 6, 7, 8],
};

/// Table 6: values 0..=3 (4x4).
pub const T6: PairTable = PairTable {
    xlen: 4,
    ylen: 4,
    codes: &[7, 3, 5, 1, 6, 2, 3, 2, 5, 4, 4, 1, 3, 3, 2, 0],
    lens: &[3, 3, 5, 7, 3, 2, 4, 5, 4, 4, 5, 6, 6, 5, 6, 7],
};

/// Table 7: values 0..=5 (6x6).
pub const T7: PairTable = PairTable {
    xlen: 6,
    ylen: 6,
    codes: &[
        1, 2, 10, 19, 16, 10, 3, 3, 7, 10, 5, 3, 11, 4, 13, 17, 8, 4, 12, 11, 18, 15, 11, 2, 7, 6,
        9, 14, 3, 1, 6, 4, 5, 3, 2, 0,
    ],
    lens: &[
        1, 3, 6, 8, 8, 9, 3, 4, 6, 7, 7, 8, 6, 5, 7, 8, 8, 9, 7, 7, 8, 9, 9, 9, 7, 7, 8, 9, 9, 10,
        8, 8, 9, 10, 10, 10,
    ],
};

/// Table 10: values 0..=7 (8x8).
pub const T10: PairTable = PairTable {
    xlen: 8,
    ylen: 8,
    codes: &[
        1, 2, 10, 23, 35, 30, 12, 17, 3, 3, 8, 12, 18, 21, 12, 7, 11, 9, 15, 21, 32, 40, 19, 6,
        14, 13, 22, 34, 46, 23, 18, 7, 20, 19, 33, 47, 27, 22, 9, 3, 31, 22, 41, 26, 21, 20, 5, 3,
        14, 13, 10, 11, 16, 6, 5, 1, 9, 8, 7, 8, 4, 4, 2, 0,
    ],
    lens: &[
        1, 3, 6, 8, 9, 9, 9, 10, 3, 4, 6, 7, 8, 9, 8, 8, 6, 6, 7, 8, 9, 10, 9, 9, 7, 7, 8, 9, 10,
        10, 9, 10, 8, 8, 9, 10, 10, 10, 10, 10, 9, 9, 10, 10, 11, 11, 10, 11, 8, 8, 9, 10, 10, 10,
        11, 11, 9, 8, 9, 10, 10, 11, 11, 11,
    ],
};

/// Quadruple table 32 (count1table_select = 0): index is
/// `v + 2*w + 4*x + 8*y` over the four magnitudes; a sign bit follows
/// each nonzero value.
pub const T32_CODES: [u32; 16] = [1, 5, 4, 5, 6, 5, 4, 4, 7, 3, 6, 0, 7, 2, 3, 1];
pub const T32_LENS: [u8; 16] = [1, 4, 4, 5, 4, 6, 5, 6, 4, 5, 5, 6, 5, 6, 6, 6];

/// MPEG-1 Layer III bitrates in kbps for bitrate indices 1..=14.
pub const BITRATES: [u32; 14] = [32, 40, 48, 56, 64, 80, 96, 112, 128, 160, 192, 224, 256, 320];

/// The pair tables this encoder can select, as (table_select index,
/// table). Ordered by ascending maximum value so the encoder can pick
/// the smallest table covering a region's maximum quantized magnitude.
pub const PAIR_TABLES: [(u8, &PairTable); 7] = [
    (1, &T1),
    (2, &T2),
    (3, &T3),
    (5, &T5),
    (6, &T6),
    (7, &T7),
    (10, &T10),
];
