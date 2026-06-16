//! Per-packet shred classification: structural validity (always) plus optional
//! cryptographic signature verification against the slot leader.
//!
//! Two tiers, matching the team's diagnostic question ("if you remove invalid
//! shreds, what's the win rate?"):
//!
//!   Tier 1 — structural (default, dependency-free): the packet decodes as a
//!     well-formed current-format (chained-Merkle) shred. This is the first
//!     check agave's `Shred::new_from_serialized_shred` performs, so it
//!     replicates the bulk of `shreds-monitor`'s "broken shred" classification.
//!
//!   Tier 2 — signature (`--features verify`): the shred additionally carries a
//!     valid Ed25519 signature from the slot leader. This is the definitive
//!     "is this genuinely the leader's shred, or relay garbage" check. It
//!     reuses the existing `leader_pubkey` config — in the diagnostic you
//!     filter to a single partner's leader slots, so every genuine shred must
//!     carry that partner's signature. Requires the `solana-ledger` dependency
//!     (the same crate `shreds-hub` already builds against), so it is gated.

use crate::shred::{parse_shred_structural, ShredKey, Validity};

/// Outcome of classifying one packet.
pub enum Outcome {
    /// Structurally not a current-format shred (wrong variant, too short,
    /// zero slot). Counted as "broken" for the source; never enters the
    /// arrival registry.
    Broken,
    /// A structurally well-formed shred, tagged with its validity.
    Shred { key: ShredKey, validity: Validity },
}

/// Cheap-to-clone classifier handed to each source. Holds the optional slot
/// leader for signature verification.
#[derive(Clone, Default)]
pub struct Classifier {
    #[cfg(feature = "verify")]
    leader: Option<solana_pubkey::Pubkey>,
    /// True when signature verification is active (feature on + leader known).
    verify_enabled: bool,
}

impl Classifier {
    /// Build a classifier. `leader_pubkey` is the base58 identity of the slot
    /// leader to verify signatures against. Signature verification is only
    /// active when the `verify` feature is compiled in AND a parseable leader
    /// pubkey is supplied; otherwise this is structural-only.
    pub fn new(leader_pubkey: Option<&str>) -> anyhow::Result<Self> {
        #[cfg(feature = "verify")]
        {
            if let Some(pk) = leader_pubkey.filter(|s| !s.is_empty()) {
                use std::str::FromStr;
                let leader = solana_pubkey::Pubkey::from_str(pk)
                    .map_err(|e| anyhow::anyhow!("invalid leader_pubkey for verify: {e}"))?;
                return Ok(Self { leader: Some(leader), verify_enabled: true });
            }
            return Ok(Self { leader: None, verify_enabled: false });
        }
        #[cfg(not(feature = "verify"))]
        {
            let _ = leader_pubkey;
            Ok(Self { verify_enabled: false })
        }
    }

    /// Whether this classifier performs signature verification.
    pub fn verify_enabled(&self) -> bool {
        self.verify_enabled
    }

    /// Classify one raw packet.
    #[inline]
    pub fn classify(&self, buf: &[u8]) -> Outcome {
        let Some(key) = parse_shred_structural(buf) else {
            return Outcome::Broken;
        };

        #[cfg(feature = "verify")]
        if let Some(leader) = self.leader {
            // Parse via the canonical shred decoder and verify the leader
            // signature over the (reconstructed) Merkle root. Anything that
            // fails to decode here but passed our structural check, or whose
            // signature does not verify, is BadSignature.
            let validity = match solana_ledger::shred::Shred::new_from_serialized_shred(buf.to_vec())
            {
                Ok(shred) if shred.verify(&leader) => Validity::Valid,
                _ => Validity::BadSignature,
            };
            return Outcome::Shred { key, validity };
        }

        Outcome::Shred { key, validity: Validity::Valid }
    }
}
