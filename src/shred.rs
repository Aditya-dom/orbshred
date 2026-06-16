#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum ShredType {
    Data,
    Code,
}

impl std::fmt::Display for ShredType {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            ShredType::Data => write!(f, "data"),
            ShredType::Code => write!(f, "code"),
        }
    }
}

/// Common shred header (present on both data and coding shreds):
///   [0..64]  signature (Ed25519, 64 bytes) — leader's signature over the Merkle root
///   [64]     shred_variant byte
///   [65..73] slot (u64 LE)
///   [73..77] index (u32 LE)
///   [77..79] version (u16 LE)
///   [79..83] fec_set_index (u32 LE)
const SIZE_OF_COMMON_HEADER: usize = 83;
/// common header (83) + data shred header (parent_offset u16, flags u8, size u16 = 5)
const SIZE_OF_DATA_HEADERS: usize = 88;
/// common header (83) + coding shred header (num_data u16, num_coding u16, position u16 = 6)
const SIZE_OF_CODING_HEADERS: usize = 89;

/// Legacy bare `ShredType` marker bytes. Agave's `ShredVariant::try_from`
/// explicitly rejects these (they predate Merkle shreds and no longer appear
/// on mainnet). Kept named for faithful rejection.
const LEGACY_DATA_BYTE: u8 = 0b1010_0101; // 0xA5
const LEGACY_CODE_BYTE: u8 = 0b0101_1010; // 0x5A

/// Decoded shred variant. Mirrors agave `solana_ledger::shred::ShredVariant`
/// (chained-Merkle only on current mainnet). The low 4 bits are the Merkle
/// `proof_size`; the high 4 bits identify the variant:
///   0x60 MerkleCode            0x70 MerkleCode resigned
///   0x90 MerkleData            0xb0 MerkleData resigned
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ShredVariant {
    pub shred_type: ShredType,
    pub proof_size: u8,
    pub resigned: bool,
}

/// Decode a shred_variant byte. Byte-faithful port of agave
/// `impl TryFrom<u8> for ShredVariant`: rejects the legacy bare type markers
/// and any high-nibble outside the four chained-Merkle variants. Returns
/// `None` for an invalid variant — i.e. this packet is not a well-formed
/// current-format shred.
pub fn parse_variant(b: u8) -> Option<ShredVariant> {
    if b == LEGACY_DATA_BYTE || b == LEGACY_CODE_BYTE {
        return None;
    }
    let proof_size = b & 0x0F;
    let (shred_type, resigned) = match b & 0xF0 {
        0x60 => (ShredType::Code, false),
        0x70 => (ShredType::Code, true),
        0x90 => (ShredType::Data, false),
        0xb0 => (ShredType::Data, true),
        _ => return None,
    };
    Some(ShredVariant { shred_type, proof_size, resigned })
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct ShredKey {
    pub slot: u64,
    pub index: u32,
    pub shred_type: ShredType,
}

/// Per-arrival validity classification.
///
/// `Valid` means the shred passed every *enabled* check. With signature
/// verification off (default), that means "structurally a well-formed
/// current-format shred." With signature verification on (the `verify`
/// feature + a known slot leader), it additionally means the Ed25519
/// signature verifies against the leader's identity key.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Validity {
    Valid,
    /// Structurally well-formed but the leader signature failed to verify.
    /// Only ever produced when signature verification is enabled (the `verify`
    /// feature); hence `dead_code`-allowed in the structural-only default build.
    #[cfg_attr(not(feature = "verify"), allow(dead_code))]
    BadSignature,
}

/// Structural classification of a raw packet, dependency-free and faithful to
/// the first checks agave's `Shred::new_from_serialized_shred` performs
/// (`get_shred_variant` + minimum header length). Returns the identifying key
/// for a structurally well-formed shred, or `None` ("broken") otherwise.
///
/// This deliberately does NOT validate the Merkle proof or signature — that is
/// the job of the `verify` feature (see `crate::validate`). It catches the
/// common "garbage / wrong-format packet" class that previously counted as a
/// shred.
pub fn parse_shred_structural(buf: &[u8]) -> Option<ShredKey> {
    if buf.len() < SIZE_OF_COMMON_HEADER {
        return None;
    }
    let variant = parse_variant(buf[64])?;
    let min_len = match variant.shred_type {
        ShredType::Data => SIZE_OF_DATA_HEADERS,
        ShredType::Code => SIZE_OF_CODING_HEADERS,
    };
    if buf.len() < min_len {
        return None;
    }
    // No slot != 0 guard here: agave's structural parse does not reject slot 0,
    // so neither do we (faithfulness). All-zero garbage is already rejected by
    // the variant check above (byte 0x00 is not a valid variant). Genesis/slot-0
    // shreds, if they ever appeared, are excluded by the slot-range / leader
    // filter at the aggregator, not by the parser.
    let slot = u64::from_le_bytes(buf[65..73].try_into().ok()?);
    let index = u32::from_le_bytes(buf[73..77].try_into().ok()?);
    Some(ShredKey { slot, index, shred_type: variant.shred_type })
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Build a minimal structurally-valid shred buffer with the given variant
    /// byte, slot, index. Pads to `len` bytes.
    fn shred_buf(variant: u8, slot: u64, index: u32, len: usize) -> Vec<u8> {
        let mut b = vec![0u8; len.max(SIZE_OF_COMMON_HEADER)];
        b[64] = variant;
        b[65..73].copy_from_slice(&slot.to_le_bytes());
        b[73..77].copy_from_slice(&index.to_le_bytes());
        b
    }

    #[test]
    fn variant_accepts_all_four_chained_merkle_variants() {
        // proof_size 0..=15 with each high nibble
        for p in 0u8..=15 {
            assert_eq!(parse_variant(0x60 | p), Some(ShredVariant { shred_type: ShredType::Code, proof_size: p, resigned: false }));
            assert_eq!(parse_variant(0x70 | p), Some(ShredVariant { shred_type: ShredType::Code, proof_size: p, resigned: true }));
            assert_eq!(parse_variant(0x90 | p), Some(ShredVariant { shred_type: ShredType::Data, proof_size: p, resigned: false }));
            assert_eq!(parse_variant(0xb0 | p), Some(ShredVariant { shred_type: ShredType::Data, proof_size: p, resigned: true }));
        }
    }

    #[test]
    fn variant_rejects_legacy_and_unchained_and_garbage() {
        // legacy bare type bytes
        assert_eq!(parse_variant(LEGACY_DATA_BYTE), None);
        assert_eq!(parse_variant(LEGACY_CODE_BYTE), None);
        // unchained merkle variants (0x40 code / 0x80 data) — removed from mainnet, now invalid
        assert_eq!(parse_variant(0x40), None);
        assert_eq!(parse_variant(0x4f), None);
        assert_eq!(parse_variant(0x80), None);
        assert_eq!(parse_variant(0x8f), None);
        // arbitrary garbage high-nibbles
        for hi in [0x00u8, 0x10, 0x20, 0x30, 0x50, 0xa0, 0xc0, 0xd0, 0xe0, 0xf0] {
            assert_eq!(parse_variant(hi), None, "high nibble {hi:#x} must be invalid");
        }
    }

    #[test]
    fn structural_accepts_wellformed_data_shred() {
        let buf = shred_buf(0x90, 12345, 7, SIZE_OF_DATA_HEADERS);
        let key = parse_shred_structural(&buf).expect("should parse");
        assert_eq!(key, ShredKey { slot: 12345, index: 7, shred_type: ShredType::Data });
    }

    #[test]
    fn structural_accepts_wellformed_code_shred() {
        let buf = shred_buf(0x60, 999, 3, SIZE_OF_CODING_HEADERS);
        let key = parse_shred_structural(&buf).expect("should parse");
        assert_eq!(key, ShredKey { slot: 999, index: 3, shred_type: ShredType::Code });
    }

    #[test]
    fn structural_rejects_garbage_variant_even_if_long_enough() {
        // length is fine but variant byte is garbage → broken
        let buf = shred_buf(0x00, 12345, 7, 1200);
        assert_eq!(parse_shred_structural(&buf), None);
        let buf = shred_buf(LEGACY_DATA_BYTE, 12345, 7, 1200);
        assert_eq!(parse_shred_structural(&buf), None);
    }

    #[test]
    fn structural_rejects_too_short() {
        assert_eq!(parse_shred_structural(&[0u8; 82]), None);
        // valid data variant but shorter than the 88-byte data header
        let buf = shred_buf(0x90, 1, 0, 84);
        assert_eq!(parse_shred_structural(&buf), None);
    }

    #[test]
    fn structural_accepts_zero_slot_like_agave() {
        // agave's structural parse does not reject slot 0; faithfulness means
        // we accept it too. (Genesis shreds never appear on a live feed, and
        // the slot-range / leader filter excludes them downstream.)
        let buf = shred_buf(0x90, 0, 0, SIZE_OF_DATA_HEADERS);
        assert_eq!(
            parse_shred_structural(&buf),
            Some(ShredKey { slot: 0, index: 0, shred_type: ShredType::Data })
        );
    }
}
