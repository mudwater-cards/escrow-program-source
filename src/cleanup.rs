//! A current owner's transaction may release an obsolete approval without
//! changing a past listing's history. Never revoke a live or foreign delegate.
use super::*;

#[derive(Accounts)]
pub struct ReleaseEndedApproval<'info> {
    #[account(seeds = [b"market"], bump)]
    pub market: Account<'info, MarketConfig>,
    #[account(mut)]
    pub owner: Signer<'info>,
    /// CHECK: Current ownership and the exact delegate are checked below.
    #[account(mut)]
    pub asset: UncheckedAccount<'info>,
    /// CHECK: Discriminator, PDA, owner, asset, market and expiry are checked below.
    #[account(owner = crate::ID, constraint = !previous.executable)]
    pub previous: UncheckedAccount<'info>,
    /// CHECK: Fixed collection, verified below.
    #[account(mut, address = market.collection, constraint = !collection.executable)]
    pub collection: UncheckedAccount<'info>,
    /// CHECK: Canonical Core program only.
    #[account(address = mpl_core::ID, executable)]
    pub core_program: UncheckedAccount<'info>,
    pub system_program: Program<'info, System>,
}

pub fn release(ctx: Context<ReleaseEndedApproval>) -> Result<()> {
    market::top_level()?;
    require!(ctx.remaining_accounts.is_empty(), SwapError::Accounts);
    let a = ctx.accounts;
    instant::check_collection(&a.collection)?;
    let delegate = instant::check_asset(&a.asset, a.asset.key(), a.owner.key(), a.collection.key())?;
    require!(delegate == Some(PluginAuthority::Address { address: a.previous.key() }), InstantError::Delegate);
    let now = Clock::get()?.unix_timestamp;
    let owner = a.owner.key();
    let data = a.previous.try_borrow_data()?;
    let (seed, nonce) = if Sale::valid_size(data.len()) {
        let sale = Sale::try_deserialize(&mut data.as_ref())?;
        require!(sale.market == a.market.key() && sale.seller == owner && sale.terms.asset == a.asset.key()
            && sale.ended(now),
            InstantError::Delegate);
        (b"sale".as_slice(), sale.nonce)
    } else {
        let old = InstantListing::try_deserialize(&mut data.as_ref())?;
        require!(old.market == a.market.key() && old.maker == owner
            && instant::ended_approval(&old, &data, a.asset.key(), now), InstantError::Delegate);
        (b"instant_listing".as_slice(), old.nonce)
    };
    require_keys_eq!(a.previous.key(), Pubkey::find_program_address(
        &[seed, owner.as_ref(), &nonce.to_le_bytes()], &crate::ID).0, InstantError::Delegate);
    drop(data);
    instant::remove_delegate(&a.core_program, &a.asset, &a.collection, &a.owner, &a.system_program)
}
