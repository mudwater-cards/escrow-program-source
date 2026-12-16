//! Shared by the on-chain verifier and the independent recorded-pack replay.
#[path = "editions.rs"]
mod editions;
use solana_keccak_hasher::hashv;
use solana_pubkey::{pubkey, Pubkey};

pub const ISSUER: Pubkey = pubkey!("bjZijVLWbQe315tf7q1dNbNx7JxEw4jyPpC3EQjMeSD");
pub const COLLECTION: Pubkey = pubkey!("2Qa62ZQoytj3TL4BtRpj8Eujta3zpG93gqXtBg7C5g3p");
pub const LOADER: Pubkey = pubkey!("BPFLoaderUpgradeab1e11111111111111111111111");
pub const RELEASE_SLOT: u64 = 471888211;
const RIP_JOB: [u8; 8] = [49, 123, 45, 90, 103, 97, 15, 197];
const DOMAIN: [u8; 32] = [
    0x1e, 0xc0, 0x97, 0xc6, 0x5e, 0x1d, 0x92, 0xaa, 0x82, 0x70, 0x4f, 0x44, 0x67, 0xa2, 0xdf, 0xf8,
    0x77, 0x25, 0xd1, 0xc5, 0xad, 0xa4, 0xb5, 0xda, 0x85, 0xd2, 0xe3, 0x08, 0x0d, 0x78, 0x71, 0x9a,
];

#[derive(Clone, Copy)]
pub struct Account<'a> {
    pub address: Pubkey,
    pub owner: Pubkey,
    pub data: &'a [u8],
}
#[derive(Clone, Copy)]
pub struct Proof {
    pub slot: u8,
    pub edition: u32,
    pub instance: u32,
    pub metadata: [u8; 32],
    pub media: [u8; 32],
    pub siblings: [[u8; 32]; 4],
}
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Identity {
    pub number: u16,
    pub finish: u8,
    pub instance: u32,
}

pub fn issuer_data_address() -> Pubkey {
    Pubkey::find_program_address(&[ISSUER.as_ref()], &LOADER).0
}

pub fn loader_slot(program_data: Account) -> Option<u64> {
    if program_data.owner != LOADER || program_data.address != issuer_data_address()
        || program_data.data.get(..4)? != 3u32.to_le_bytes() { return None; }
    Some(u64::from_le_bytes(program_data.data.get(4..12)?.try_into().ok()?))
}

#[allow(dead_code)]
pub fn identify(
    program_data: Account, receipt: Account, asset: Pubkey, collection: Pubkey, proof: &Proof,
) -> Option<Identity> {
    identify_at(RELEASE_SLOT, program_data, receipt, asset, collection, proof)
}

// The on-chain caller obtains the slot only from the compiled pin or the
// canonical program-owned review. A card proof cannot provide a release.
pub fn identify_at(
    approved_slot: u64,
    program_data: Account,
    receipt: Account,
    asset: Pubkey,
    collection: Pubkey,
    proof: &Proof,
) -> Option<Identity> {
    let d = receipt.data;
    if collection != COLLECTION
        || approved_slot < RELEASE_SLOT || loader_slot(program_data)? != approved_slot
        || receipt.owner != ISSUER
        || d.len() != 221
        || d[..8] != RIP_JOB
        || d[216..220] != [255, 3, 1, 1]
        || proof.slot >= 10
    {
        return None;
    }
    let (address, bump) = Pubkey::find_program_address(&[b"rip", &d[48..80]], &ISSUER);
    if address != receipt.address
        || d[220] != bump
        || asset
            != Pubkey::find_program_address(
                &[b"rip-card", address.as_ref(), &[proof.slot]],
                &ISSUER,
            )
            .0
    {
        return None;
    }
    let limit = *editions::LIMITS.get(proof.edition as usize)?;
    if proof.instance >= u32::from(limit) {
        return None;
    }
    let uri = format!(
        "https://assets.mudwater.bayc.com/m/c/{}-{}",
        proof.edition, proof.instance
    );
    let mut digest = hashv(&[
        b"MUDWATER_CARD_LEAF_V2",
        &DOMAIN,
        &d[112..120],
        &[proof.slot],
        &proof.edition.to_le_bytes(),
        &proof.instance.to_le_bytes(),
        &hashv(&[uri.as_bytes()]).to_bytes(),
        &proof.metadata,
        &proof.media,
    ])
    .to_bytes();
    for sibling in proof.siblings {
        let (l, r) = if digest < sibling {
            (digest, sibling)
        } else {
            (sibling, digest)
        };
        digest = hashv(&[&l, &r]).to_bytes();
    }
    if digest != d[152..184] {
        return None;
    }
    Some(Identity {
        number: (proof.edition % 120 + 1) as u16,
        finish: (proof.edition / 120 + 1) as u8,
        instance: proof.instance,
    })
}
