//! Private rehearsal issuer. Compiled only into the Devnet identity.
//! The existing catalog remains authoritative for all pre-upgrade copies.
use super::*;
use mpl_core::{instructions::CreateV2CpiBuilder, types::DataState};

const CARD_SEED: &[u8] = b"instant_test_card";
const RECEIPT_SEED: &[u8] = b"instant_test_receipt";

#[account]
pub struct DevnetMintReceipt {
    pub nonce: [u8; 32],
    pub number: u16,
    pub finish: u8,
}

#[derive(Accounts)]
#[instruction(nonce: [u8; 32], number: u16, finish: u8)]
pub struct MintDevnetCard<'info> {
    #[account(seeds = [b"market"], bump, has_one = admin)]
    pub market: Account<'info, MarketConfig>,
    #[account(seeds = [b"instant_policy", market.key().as_ref()], bump)]
    pub policy: Account<'info, InstantPolicy>,
    #[account(mut)]
    pub admin: Signer<'info>,
    /// CHECK: The issuer explicitly chooses the recipient. No authority is delegated.
    pub recipient: SystemAccount<'info>,
    /// CHECK: The market pins the Core collection, validated before use.
    #[account(mut, address = market.collection)]
    pub collection: UncheckedAccount<'info>,
    #[account(init, payer = admin, space = 8 + 32 + 2 + 1,
        seeds = [RECEIPT_SEED, market.key().as_ref(), &nonce], bump)]
    pub receipt: Account<'info, DevnetMintReceipt>,
    /// CHECK: A fresh, program-derived address. Core creates and owns the asset.
    #[account(mut, seeds = [CARD_SEED, market.key().as_ref(), collection.key().as_ref(),
        &number.to_le_bytes(), &[finish], &nonce], bump)]
    pub asset: UncheckedAccount<'info>,
    /// CHECK: Only the canonical Core program may create the card.
    #[account(address = mpl_core::ID, executable)]
    pub core_program: UncheckedAccount<'info>,
    pub system_program: Program<'info, System>,
}

pub fn issue(ctx: Context<MintDevnetCard>, nonce: [u8; 32], number: u16, finish: u8) -> Result<()> {
    market::top_level()?;
    let a = ctx.accounts;
    instant::check_admission(&a.market, &a.policy)?;
    instant::check_collection(&a.collection)?;
    require!((1..=120).contains(&number) && (1..=3).contains(&finish), InstantError::Catalog);
    require!(a.recipient.key() != Pubkey::default() && ctx.remaining_accounts.is_empty(), SwapError::Accounts);
    let market = a.market.key();
    let seed: &[&[u8]] = &[CARD_SEED, market.as_ref(), a.collection.key.as_ref(),
        &number.to_le_bytes(), &[finish], &nonce, &[ctx.bumps.asset]];
    CreateV2CpiBuilder::new(&a.core_program)
        .asset(&a.asset)
        .collection(Some(&a.collection))
        .authority(Some(&a.admin.to_account_info()))
        .payer(&a.admin.to_account_info())
        .owner(Some(&a.recipient.to_account_info()))
        .system_program(&a.system_program.to_account_info())
        .data_state(DataState::AccountState)
        .name(format!("Mudwater Devnet #{} {}", number, ["", "Base", "Foil", "Serialized"][finish as usize]))
        .uri(String::new())
        .invoke_signed(&[seed])?;
    a.receipt.set_inner(DevnetMintReceipt { nonce, number, finish });
    Ok(())
}

// A proof with one node can still be a legacy Merkle proof. Only fall back
// to this check after the ordinary proof fails. No name or URI is trusted.
pub fn matches_devnet(market: Pubkey, collection: Pubkey, asset: Pubkey, number: u16, finish: u8, proof: &[[u8; 32]]) -> bool {
    let [nonce] = proof else { return false; };
    let seeds: &[&[u8]] = &[CARD_SEED, market.as_ref(), collection.as_ref(), &number.to_le_bytes(), &[finish], nonce];
    Pubkey::find_program_address(seeds, &crate::ID).0 == asset
}
