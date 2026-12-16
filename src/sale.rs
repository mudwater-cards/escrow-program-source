//! A public, single-copy, fixed-price sale. No program
//! arguments, accounts or optional fees are added to either card exchange.
use super::*;

// Six calendar months can span 184 days. Trade and rotation windows stay seven days.
const MAX_SALE_LIFETIME: i64 = 184 * 24 * 60 * 60;
const POLICY: &[u8] = b"sale_policy";
const LISTING: &[u8] = b"sale";
const ACTIVE: u8 = 1;
const CANCELLED: u8 = 2;
const SOLD: u8 = 3;
// The state byte binds the price convention for the lifetime of the record.
// Never reinterpret a pre-upgrade seller signature. Keep the 224-byte prefix.
const INCLUDED_ACTIVE: u8 = 4;
const INCLUDED_CANCELLED: u8 = 5;
const INCLUDED_SOLD: u8 = 6;

#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum Pricing { Legacy, Included }

impl Pricing {
    fn active(self) -> u8 {
        match self { Self::Legacy => ACTIVE, Self::Included => INCLUDED_ACTIVE }
    }
    fn sold(self) -> u8 {
        match self { Self::Legacy => SOLD, Self::Included => INCLUDED_SOLD }
    }
}

const MAX_FEE_BPS: u16 = 500;
const MAX_ROYALTY_BPS: u16 = 1_000;

#[account]
pub struct SalePolicy {
    pub version: u64,
    pub fee_bps: u16,
    pub paused: bool,
    // Last change to the mandatory platform fee, independent of pause state.
    pub fee_version: u64,
}

impl SalePolicy {
    const SPACE: usize = 8 + 8 + 2 + 1 + 8;

    fn change(&mut self, expected_version: u64, fee_bps: u16, paused: bool) -> Result<()> {
        require!(expected_version == self.version, SaleError::Changed);
        require!(fee_bps <= MAX_FEE_BPS, SaleError::Payment);
        self.version = self.version.checked_add(1).ok_or(SwapError::Overflow)?;
        // The first configuration establishes the launch fee, even if zero.
        // Switching to fees and back must not revive an old tip-only quote.
        if self.fee_version == 1 || self.fee_bps != fee_bps {
            self.fee_version = self.version;
        }
        self.fee_bps = fee_bps;
        self.paused = paused;
        Ok(())
    }
}

// Both parties sign these fields. The collection and market independently
// determine the accepted payout destinations and rates at execution.
#[derive(AnchorSerialize, AnchorDeserialize, Clone, Debug, PartialEq, Eq)]
pub struct SaleTerms {
    pub asset: Pubkey,
    pub number: u16,
    pub finish: u8,
    pub price: u64,
    pub expires_at: i64,
    pub creator: Pubkey,
    pub royalty_bps: u16,
    pub fee_bps: u16,
    pub treasury: Pubkey,
    // Preserve wire order, pin the revisions of the agreed payout terms.
    pub policy_version: u64, // SalePolicy.fee_version
    pub market_version: u64, // MarketControls.treasury_version
}

#[account]
pub struct Sale {
    pub market: Pubkey,
    pub seller: Pubkey,
    pub nonce: u64,
    pub revision: u64,
    pub state: u8,
    pub terms: SaleTerms,
}

impl Sale {
    const SPACE: usize = 8 + 64 + 8 + 8 + 1 + (32 + 2 + 1 + 8 + 8 + 32 + 2 + 2 + 32 + 8 + 8);

    // Devnet accepts a replaceable test catalogue. Pin its root on new sales
    // so a seven-day rotation cannot carry an old proof into a new catalogue.
    // Mainnet requires issuer identities and never accepts catalogue proofs.
    const LIST_SPACE: usize = Self::SPACE + if cfg!(feature = "devnet-program") { 32 } else { 0 };

    pub(crate) fn valid_size(len: usize) -> bool {
        len == Self::SPACE || len == Self::LIST_SPACE
    }

    #[cfg(feature = "devnet-program")]
    fn check_catalog(data: &[u8], root: &[u8; 32], expires_at: i64, now: i64) -> Result<()> {
        if data.len() == Self::SPACE {
            // Pre-upgrade sales have no root. They can still settle or edit
            // within the old window, but must expire before a root change.
            require!(expires_at <= now.checked_add(MAX_LIFETIME).ok_or(SwapError::Overflow)?,
                SwapError::Expired);
        } else {
            require!(data.get(Self::SPACE..) == Some(root.as_slice()), InstantError::Catalog);
        }
        Ok(())
    }

    pub(crate) fn ended(&self, now: i64) -> bool {
        match self.state {
            CANCELLED | SOLD | INCLUDED_CANCELLED | INCLUDED_SOLD => true,
            ACTIVE | INCLUDED_ACTIVE => now >= self.terms.expires_at,
            _ => false,
        }
    }

    fn require_pricing(&self, pricing: Pricing) -> Result<()> {
        require!(self.state == pricing.active(), SaleError::Changed);
        Ok(())
    }

    fn cancel(&mut self, cleanup: bool) -> Result<()> {
        self.state = match self.state {
            ACTIVE => CANCELLED,
            INCLUDED_ACTIVE => INCLUDED_CANCELLED,
            CANCELLED | INCLUDED_CANCELLED if cleanup => self.state,
            _ => return err!(SaleError::Closed),
        };
        Ok(())
    }

    fn current(&self, expected_revision: u64, now: i64) -> Result<()> {
        require!(matches!(self.state, ACTIVE | INCLUDED_ACTIVE), SaleError::Closed);
        require!(self.revision == expected_revision, SaleError::Changed);
        require!(now < self.terms.expires_at, SwapError::Expired);
        Ok(())
    }

    fn compare(&self, expected_revision: u64, terms: &SaleTerms, now: i64) -> Result<()> {
        self.current(expected_revision, now)?;
        require!(self.terms == *terms, SaleError::Changed);
        Ok(())
    }

    fn revise(&mut self, expected_revision: u64, terms: SaleTerms, now: i64) -> Result<()> {
        self.current(expected_revision, now)?;
        require!(terms.asset == self.terms.asset && terms.number == self.terms.number
            && terms.finish == self.terms.finish, SaleError::Changed);
        self.revision = self.revision.checked_add(1).ok_or(SwapError::Overflow)?;
        self.terms = terms;
        Ok(())
    }
}

#[derive(Accounts)]
pub struct InitializeSalePolicy<'info> {
    #[account(seeds = [b"market"], bump, has_one = admin)]
    pub market: Account<'info, MarketConfig>,
    #[account(mut)]
    pub admin: Signer<'info>,
    #[account(init, payer = admin, space = SalePolicy::SPACE, seeds = [POLICY, market.key().as_ref()], bump)]
    pub sale_policy: Account<'info, SalePolicy>,
    pub system_program: Program<'info, System>,
}

#[derive(Accounts)]
pub struct ConfigureSalePolicy<'info> {
    #[account(seeds = [b"market"], bump, has_one = admin)]
    pub market: Account<'info, MarketConfig>,
    pub admin: Signer<'info>,
    #[account(mut, seeds = [POLICY, market.key().as_ref()], bump)]
    pub sale_policy: Account<'info, SalePolicy>,
}

#[derive(Accounts)]
#[instruction(nonce: u64)]
pub struct ListSale<'info> {
    #[account(seeds = [b"market"], bump)]
    pub market: Account<'info, MarketConfig>,
    #[account(seeds = [b"instant_policy", market.key().as_ref()], bump)]
    pub instant_policy: Account<'info, InstantPolicy>,
    #[account(seeds = [POLICY, market.key().as_ref()], bump)]
    pub sale_policy: Account<'info, SalePolicy>,
    #[account(mut, owner = anchor_lang::system_program::ID)]
    pub seller: Signer<'info>,
    #[account(init, payer = seller, space = Sale::LIST_SPACE,
        seeds = [LISTING, seller.key().as_ref(), &nonce.to_le_bytes()], bump)]
    pub sale: Account<'info, Sale>,
    /// CHECK: Exact address, ownership, collection, approval and catalog identity checked in list.
    #[account(mut)]
    pub asset: UncheckedAccount<'info>,
    /// CHECK: Check collection identity, supported plugin and payout against the signed terms.
    #[account(mut, address = market.collection, owner = mpl_core::ID)]
    pub collection: UncheckedAccount<'info>,
    /// CHECK: Canonical executable Core program only.
    #[account(address = mpl_core::ID, executable)]
    pub core_program: UncheckedAccount<'info>,
    pub system_program: Program<'info, System>,
}

#[derive(Accounts)]
pub struct EditSale<'info> {
    #[account(seeds = [b"market"], bump)]
    pub market: Account<'info, MarketConfig>,
    #[account(seeds = [b"instant_policy", market.key().as_ref()], bump)]
    pub instant_policy: Account<'info, InstantPolicy>,
    #[account(seeds = [POLICY, market.key().as_ref()], bump)]
    pub sale_policy: Account<'info, SalePolicy>,
    #[account(owner = anchor_lang::system_program::ID)]
    pub seller: Signer<'info>,
    #[account(mut, has_one = seller, has_one = market,
        seeds = [LISTING, seller.key().as_ref(), &sale.nonce.to_le_bytes()], bump)]
    pub sale: Account<'info, Sale>,
    /// CHECK: The same exact copy and approval must remain with the seller.
    #[account(address = sale.terms.asset)]
    pub asset: UncheckedAccount<'info>,
    /// CHECK: Check royalty metadata against the seller's new terms.
    #[account(address = market.collection, owner = mpl_core::ID)]
    pub collection: UncheckedAccount<'info>,
}

#[derive(Accounts)]
pub struct BuySale<'info> {
    #[account(seeds = [b"market"], bump)]
    pub market: Account<'info, MarketConfig>,
    #[account(seeds = [b"instant_policy", market.key().as_ref()], bump)]
    pub instant_policy: Account<'info, InstantPolicy>,
    #[account(seeds = [POLICY, market.key().as_ref()], bump)]
    pub sale_policy: Account<'info, SalePolicy>,
    #[account(mut, owner = anchor_lang::system_program::ID)]
    pub buyer: Signer<'info>,
    #[account(mut)]
    pub seller: SystemAccount<'info>,
    #[account(mut, has_one = seller, has_one = market,
        seeds = [LISTING, seller.key().as_ref(), &sale.nonce.to_le_bytes()], bump)]
    pub sale: Account<'info, Sale>,
    /// CHECK: Exact address, ownership, collection and approval verified again at settlement.
    #[account(mut, address = sale.terms.asset)]
    pub asset: UncheckedAccount<'info>,
    /// CHECK: Check royalty metadata against both parties' agreed terms.
    #[account(mut, address = market.collection, owner = mpl_core::ID)]
    pub collection: UncheckedAccount<'info>,
    #[account(mut, address = sale.terms.creator)]
    pub creator: SystemAccount<'info>,
    #[account(mut, address = market.treasury)]
    pub treasury: SystemAccount<'info>,
    /// CHECK: Canonical executable Core program only.
    #[account(address = mpl_core::ID, executable)]
    pub core_program: UncheckedAccount<'info>,
    pub system_program: Program<'info, System>,
}

#[derive(Accounts)]
pub struct CancelSale<'info> {
    #[account(seeds = [b"market"], bump)]
    pub market: Account<'info, MarketConfig>,
    #[account(mut)]
    pub seller: Signer<'info>,
    #[account(mut, has_one = seller, has_one = market,
        seeds = [LISTING, seller.key().as_ref(), &sale.nonce.to_le_bytes()], bump)]
    pub sale: Account<'info, Sale>,
    /// CHECK: Check ownership and approval only when removing the delegate.
    #[account(mut, address = sale.terms.asset)]
    pub asset: UncheckedAccount<'info>,
    /// CHECK: Pinned identity. A changed collection cannot block cancellation.
    #[account(mut, address = market.collection)]
    pub collection: UncheckedAccount<'info>,
    /// CHECK: Canonical executable Core program only.
    #[account(address = mpl_core::ID, executable)]
    pub core_program: UncheckedAccount<'info>,
    pub system_program: Program<'info, System>,
}

pub fn initialize_sales(ctx: Context<InitializeSalePolicy>) -> Result<()> {
    market::top_level()?;
    require!(ctx.remaining_accounts.is_empty(), SwapError::Accounts);
    #[cfg(feature = "mainnet-program")]
    require_keys_eq!(ctx.accounts.market.collection, issuer::COLLECTION, SwapError::Collection);
    market::treasury_version(&ctx.accounts.market)?;
    ctx.accounts.sale_policy.set_inner(SalePolicy { version: 1, fee_bps: 0, paused: true, fee_version: 1 });
    Ok(())
}

pub fn configure_sales(ctx: Context<ConfigureSalePolicy>, expected_version: u64, fee_bps: u16, paused: bool) -> Result<()> {
    market::top_level()?;
    #[cfg(feature = "mainnet-program")]
    if !paused {
        roles::check(&ctx.accounts.market, ctx.remaining_accounts)?;
    }
    if paused || !cfg!(feature = "mainnet-program") {
        require!(ctx.remaining_accounts.is_empty(), SwapError::Accounts);
    }
    ctx.accounts.sale_policy.change(expected_version, fee_bps, paused)
}

#[derive(Debug, PartialEq, Eq)]
struct Payout {
    seller: u64,
    creator: u64,
    platform: u64,
    total: u64,
}

// All amounts are lamports. Round percentage legs down once, but a nonzero
// royalty or mandatory fee may never become a zero payment.
fn portion(price: u64, bps: u16) -> Result<u64> {
    let amount = u64::try_from(u128::from(price) * u128::from(bps) / 10_000)
        .map_err(|_| SwapError::Overflow)?;
    require!(bps == 0 || amount > 0, SaleError::Payment);
    Ok(amount)
}

fn payout(terms: &SaleTerms, tip: u64, market: &MarketConfig, pricing: Pricing) -> Result<Payout> {
    require!(terms.price > 0 && terms.fee_bps <= MAX_FEE_BPS
        && (1..=MAX_ROYALTY_BPS).contains(&terms.royalty_bps), SaleError::Payment);
    require!(terms.fee_bps == 0 || tip == 0, SaleError::Payment);
    market::validate_tip(tip, &market.presets, market.max_tip)?;
    let creator = portion(terms.price, terms.royalty_bps)?;
    let fee = portion(terms.price, terms.fee_bps)?;
    let net = terms.price.checked_sub(fee).ok_or(SwapError::Overflow)?;
    let (seller, subtotal) = match pricing {
        Pricing::Legacy => (net, terms.price.checked_add(creator).ok_or(SwapError::Overflow)?),
        Pricing::Included => (net.checked_sub(creator).ok_or(SwapError::Overflow)?, terms.price),
    };
    let platform = fee.checked_add(tip).ok_or(SwapError::Overflow)?;
    let total = subtotal.checked_add(tip).ok_or(SwapError::Overflow)?;
    require!(seller > 0, SaleError::Payment);
    Ok(Payout { seller, creator, platform, total })
}

fn check_terms(
    terms: &SaleTerms, seller: Pubkey, market: &MarketConfig, policy: &SalePolicy,
    treasury_version: u64, royalty: Option<(Pubkey, u16)>, now: i64,
) -> Result<()> {
    require!(!policy.paused, SwapError::Paused);
    require!(terms.expires_at > now
        && terms.expires_at <= now.checked_add(MAX_SALE_LIFETIME).ok_or(SwapError::Overflow)?, SwapError::Expired);
    require!(terms.market_version == treasury_version && terms.treasury == market.treasury
        && terms.policy_version == policy.fee_version && terms.fee_bps == policy.fee_bps, SaleError::Changed);
    require!(royalty == Some((terms.creator, terms.royalty_bps)), SaleError::Royalty);
    require!(terms.creator != Pubkey::default() && terms.treasury != Pubkey::default()
        && seller != terms.creator && seller != terms.treasury && terms.treasury != terms.creator, SwapError::Accounts);
    Ok(())
}

fn check_quote(
    terms: &SaleTerms, seller: Pubkey, market: &Account<MarketConfig>, instant_policy: &InstantPolicy,
    policy: &SalePolicy, collection: &AccountInfo, now: i64, tip: u64, pricing: Pricing,
) -> Result<Payout> {
    instant::check_admission(market, instant_policy)?;
    require!(!collection.executable, SwapError::Collection);
    let royalty = collection_royalties(&collection.try_borrow_data()?)?;
    check_terms(terms, seller, market, policy, market::treasury_version(market)?, royalty, now)?;
    payout(terms, tip, market, pricing)
}

fn check_delegation(sale: &Account<Sale>, asset: &AccountInfo, collection: Pubkey) -> Result<()> {
    require!(instant::check_asset(asset, sale.terms.asset, sale.seller, collection)?
        == Some(PluginAuthority::Address { address: sale.key() }), InstantError::Delegate);
    Ok(())
}

pub fn list(ctx: Context<ListSale>, nonce: u64, terms: SaleTerms, proof: Vec<[u8; 32]>) -> Result<()> {
    market::top_level()?;
    let a = ctx.accounts;
    market::check_new_business(&a.market)?;
    check_quote(&terms, a.seller.key(), &a.market, &a.instant_policy, &a.sale_policy,
        &a.collection, Clock::get()?.unix_timestamp, 0, Pricing::Included)?;
    instant::check_catalog_card(a.market.key(), a.collection.key(), terms.asset,
        terms.number, terms.finish, &proof, a.instant_policy.catalog_root, ctx.remaining_accounts)?;
    #[cfg(feature = "devnet-program")]
    a.sale.to_account_info().try_borrow_mut_data()?[Sale::SPACE..]
        .copy_from_slice(&a.instant_policy.catalog_root);
    // An owner marker may be left after a transfer. Never take over an
    // outstanding delegate. An ended approval can be revoked in this transaction.
    match instant::check_asset(&a.asset, terms.asset, a.seller.key(), a.collection.key())? {
        None => {},
        Some(PluginAuthority::Owner) =>
            instant::remove_delegate(&a.core_program, &a.asset, &a.collection, &a.seller, &a.system_program)?,
        Some(_) => return err!(InstantError::Delegate),
    }
    instant::add_delegate(&a.core_program, &a.asset, &a.collection, &a.seller, &a.system_program, a.sale.key())?;
    a.sale.set_inner(Sale {
        market: a.market.key(), seller: a.seller.key(), nonce, revision: 1, state: INCLUDED_ACTIVE, terms,
    });
    check_delegation(&a.sale, &a.asset, a.collection.key())
}

pub(crate) fn revise_sale(ctx: Context<EditSale>, expected_revision: u64, terms: SaleTerms, pricing: Pricing) -> Result<()> {
    market::top_level()?;
    require!(ctx.remaining_accounts.is_empty(), SwapError::Accounts);
    let a = ctx.accounts;
    a.sale.require_pricing(pricing)?;
    market::check_new_business(&a.market)?;
    let now = Clock::get()?.unix_timestamp;
    check_quote(&terms, a.seller.key(), &a.market, &a.instant_policy, &a.sale_policy, &a.collection, now, 0, pricing)?;
    check_delegation(&a.sale, &a.asset, a.collection.key())?;
    #[cfg(feature = "devnet-program")]
    Sale::check_catalog(&a.sale.to_account_info().try_borrow_data()?,
        &a.instant_policy.catalog_root, terms.expires_at, now)?;
    a.sale.revise(expected_revision, terms, now)
}

#[event]
pub struct SaleSettled {
    pub sale: Pubkey,
    pub revision: u64,
    pub buyer: Pubkey,
    pub proceeds: u64,
    pub royalty: u64,
    pub fee: u64,
    pub tip: u64,
}

pub(crate) fn buy(ctx: Context<BuySale>, expected_revision: u64, terms: SaleTerms, tip: u64, pricing: Pricing) -> Result<()> {
    market::top_level()?;
    require!(ctx.remaining_accounts.is_empty(), SwapError::Accounts);
    let a = ctx.accounts;
    a.sale.require_pricing(pricing)?;
    let now = Clock::get()?.unix_timestamp;
    a.sale.compare(expected_revision, &terms, now)?;
    #[cfg(feature = "devnet-program")]
    Sale::check_catalog(&a.sale.to_account_info().try_borrow_data()?,
        &a.instant_policy.catalog_root, terms.expires_at, now)?;
    let payment = check_quote(&terms, a.seller.key(), &a.market, &a.instant_policy,
        &a.sale_policy, &a.collection, now, tip, pricing)?;
    require!(a.buyer.key() != a.seller.key() && a.buyer.key() != terms.creator
        && a.buyer.key() != terms.treasury, SwapError::Accounts);
    check_delegation(&a.sale, &a.asset, a.collection.key())?;
    require!(a.buyer.lamports() >= payment.total, SaleError::Payment);
    // Mark consumed before any external call. Every leg, including cleanup,
    // is in this instruction and rolls back if any recipient or transfer fails.
    a.sale.state = pricing.sold();
    a.sale.exit(&crate::ID)?;
    let rent = Rent::get()?;
    for (recipient, amount) in [
        (&a.seller, payment.seller), (&a.creator, payment.creator), (&a.treasury, payment.platform),
    ] {
        if amount == 0 { continue; }
        let balance = recipient.lamports().checked_add(amount).ok_or(SwapError::Overflow)?;
        require!(rent.is_exempt(balance, recipient.data_len()), SaleError::Payment);
        transfer(CpiContext::new(a.system_program.to_account_info(), Transfer {
            from: a.buyer.to_account_info(), to: recipient.to_account_info(),
        }), amount)?;
    }
    let nonce = a.sale.nonce.to_le_bytes();
    let seed: &[&[u8]] = &[LISTING, a.sale.seller.as_ref(), &nonce, &[ctx.bumps.sale]];
    move_asset(&a.core_program, &a.asset, &a.collection, &a.buyer, &a.sale.to_account_info(),
        &a.buyer, &a.system_program, &[seed])?;
    instant::remove_delegate(&a.core_program, &a.asset, &a.collection, &a.buyer, &a.system_program)?;
    emit!(SaleSettled {
        sale: a.sale.key(), revision: expected_revision, buyer: a.buyer.key(),
        proceeds: payment.seller, royalty: payment.creator, fee: payment.platform - tip, tip,
    });
    Ok(())
}

pub fn cancel_offer(ctx: Context<CancelSale>, expected_revision: u64, cleanup: bool) -> Result<()> {
    market::top_level()?;
    require!(ctx.remaining_accounts.is_empty(), SwapError::Accounts);
    let a = ctx.accounts;
    require!(a.sale.revision == expected_revision, SaleError::Changed);
    a.sale.cancel(cleanup)?;
    if cleanup {
        // Only a delegate belonging to this exact sale can be removed. Even if
        // the asset left the wallet, cancellation alone always remains available.
        instant::check_collection(&a.collection)?;
        check_delegation(&a.sale, &a.asset, a.collection.key())?;
        instant::remove_delegate(&a.core_program, &a.asset, &a.collection, &a.seller, &a.system_program)?;
    }
    Ok(())
}

#[error_code(offset = 6400)]
pub enum SaleError {
    #[msg("Sale terms or fees changed. Review the listing again.")]
    Changed,
    #[msg("This sale is no longer available.")]
    Closed,
    #[msg("Check the sale price, royalty and fee amounts.")]
    Payment,
    #[msg("The collection's royalty details could not be verified.")]
    Royalty,
}

#[cfg(test)]
mod tests {
    use super::*;

    fn fixture() -> (MarketConfig, SalePolicy, Sale) {
        let config = MarketConfig {
            admin: Pubkey::new_unique(), treasury: Pubkey::new_unique(), collection: Pubkey::new_unique(),
            presets: [50, 100, 300], max_tip: 500, paused: false, version: 3,
        };
        let policy = SalePolicy { version: 2, fee_bps: 0, paused: false, fee_version: 2 };
        let sale = Sale {
            market: Pubkey::new_unique(), seller: Pubkey::new_unique(),
            nonce: 7, revision: 1, state: ACTIVE,
            terms: SaleTerms {
                asset: Pubkey::new_unique(), number: 65, finish: 3, price: 1_000_000_000,
                expires_at: 1234, creator: Pubkey::new_unique(), royalty_bps: 500, fee_bps: 0,
                treasury: config.treasury, policy_version: policy.version, market_version: config.version,
            },
        };
        (config, policy, sale)
    }

    #[test]
    fn sale_window_is_independent_from_card_trades() {
        let (market, policy, mut sale) = fixture();
        let now = 100;
        let royalty = Some((sale.terms.creator, 500));
        assert_eq!(MAX_LIFETIME, 7 * 86400);
        for days in [28, 31, 89, 92, 181, 184] {
            sale.terms.expires_at = now + days * 86400;
            check_terms(&sale.terms, sale.seller, &market, &policy, 3, royalty, now).unwrap();
        }
        for expiry in [now, now + 184 * 86400 + 1, i64::MAX] {
            sale.terms.expires_at = expiry;
            assert!(check_terms(&sale.terms, sale.seller, &market, &policy, 3, royalty, now).is_err());
        }
    }

    #[cfg(feature = "devnet-program")]
    #[test]
    fn long_sales_require_the_original_catalog_root() {
        let mut bytes = vec![0; Sale::SPACE];
        let root = [42; 32];
        let now = 100;
        let end = now + MAX_SALE_LIFETIME;
        Sale::check_catalog(&bytes, &root, now + MAX_LIFETIME, now).unwrap();
        assert!(Sale::check_catalog(&bytes, &root, now + MAX_LIFETIME + 1, now).is_err());
        bytes.extend(root);
        assert_eq!(bytes.len(), Sale::LIST_SPACE);
        Sale::check_catalog(&bytes, &root, end, now).unwrap();
        assert!(Sale::check_catalog(&bytes, &[43; 32], now + 1, now).is_err());
        assert!(Sale::check_catalog(&bytes[1..], &root, end, now).is_err());
    }

    #[test]
    fn sale_accounts_fit_exact_spaces_and_keep_state_offset() {
        let (_, policy, sale) = fixture();
        let mut bytes = Vec::new();
        sale.try_serialize(&mut bytes).unwrap();
        assert_eq!(bytes.len(), Sale::SPACE);
        assert_eq!(bytes[88], ACTIVE);
        bytes.clear();
        policy.try_serialize(&mut bytes).unwrap();
        assert_eq!(bytes.len(), SalePolicy::SPACE);
    }

    #[test]
    fn platform_fee_is_seller_paid_and_excludes_optional_tips() {
        let (market, _, sale) = fixture();
        let mut terms = sale.terms;
        assert_eq!(payout(&terms, 0, &market, Pricing::Legacy).unwrap(), Payout {
            seller: 1_000_000_000, creator: 50_000_000, platform: 0, total: 1_050_000_000,
        });
        for tip in [1, 49, 501, u64::MAX] {
            assert!(payout(&terms, tip, &market, Pricing::Legacy).is_err());
        }
        for tip in [50, 77, 100, 300, 500] {
            assert_eq!(payout(&terms, tip, &market, Pricing::Legacy).unwrap(), Payout {
                seller: 1_000_000_000, creator: 50_000_000, platform: tip, total: 1_050_000_000 + tip,
            });
        }
        terms.fee_bps = 100;
        assert_eq!(payout(&terms, 0, &market, Pricing::Legacy).unwrap(), Payout {
            seller: 990_000_000, creator: 50_000_000, platform: 10_000_000, total: 1_050_000_000,
        });
        assert!(payout(&terms, 50, &market, Pricing::Legacy).is_err());
    }

    #[test]
    fn zero_royalty_dust_overflow_and_excessive_fees_fail_closed() {
        let (market, _, sale) = fixture();
        let mut terms = sale.terms;
        for (price, royalty_bps, fee_bps) in [
            (0, 500, 0), (19, 500, 0), (1_000, 0, 0), (1_000, MAX_ROYALTY_BPS + 1, 0),
            (1_000, 500, MAX_FEE_BPS + 1), (99, 500, 100), (u64::MAX, 500, 0),
        ] {
            terms.price = price;
            terms.fee_bps = fee_bps;
            terms.royalty_bps = royalty_bps;
            assert!(payout(&terms, 0, &market, Pricing::Legacy).is_err());
        }
        terms.price = 101;
        terms.fee_bps = 100;
        assert_eq!(payout(&terms, 0, &market, Pricing::Legacy).unwrap(), Payout {
            seller: 100, creator: 5, platform: 1, total: 106,
        });
    }

    #[test]
    fn stale_or_aliased_destinations_and_paused_admission_are_refused() {
        let (mut market, mut policy, sale) = fixture();
        let terms = &sale.terms;
        let actual = Some((terms.creator, 500));
        let validate = |seller, royalty, config: &MarketConfig, fees: &SalePolicy| {
            check_terms(terms, seller, config, fees, 3, royalty, 100)
        };
        assert!(validate(sale.seller, actual, &market, &policy).is_ok());
        for royalty in [None, Some((terms.creator, 400)), Some((Pubkey::new_unique(), 500))] {
            assert!(validate(sale.seller, royalty, &market, &policy).is_err());
        }
        for seller in [terms.treasury, terms.creator] {
            assert!(validate(seller, actual, &market, &policy).is_err());
        }
        policy.paused = true;
        assert!(validate(sale.seller, actual, &market, &policy).is_err());
        policy.paused = false;
        market.treasury = Pubkey::new_unique();
        assert!(validate(sale.seller, actual, &market, &policy).is_err());
        market.treasury = terms.treasury;
        market.version += 1;
        assert!(validate(sale.seller, actual, &market, &policy).is_ok());
        assert!(check_terms(terms, sale.seller, &market, &policy, 4, actual, 100).is_err());
    }

    #[test]
    fn pause_and_unrelated_changes_keep_terms_but_fee_round_trips_do_not() {
        let (mut config, mut policy, sale) = fixture();
        let terms = &sale.terms;
        let royalty = Some((terms.creator, terms.royalty_bps));
        config.admin = Pubkey::new_unique();
        config.presets = [75, 100, 200];
        config.version += 2;
        policy.change(2, 0, true).unwrap();
        assert!(check_terms(terms, sale.seller, &config, &policy, 3, royalty, 100).is_err());
        policy.change(3, 0, false).unwrap();
        assert_eq!(policy.fee_version, 2);
        assert!(check_terms(terms, sale.seller, &config, &policy, 3, royalty, 100).is_ok());
        assert!(payout(terms, 50, &config, Pricing::Legacy).is_err());
        assert!(payout(terms, 75, &config, Pricing::Legacy).is_ok());
        policy.change(4, 100, false).unwrap();
        policy.change(5, 0, false).unwrap();
        assert_eq!(policy.fee_version, 6);
        assert!(check_terms(terms, sale.seller, &config, &policy, 3, royalty, 100).is_err());
    }

    #[test]
    fn changed_fees_require_seller_consent_and_a_fresh_buyer_review() {
        let (config, mut policy, mut sale) = fixture();
        let old = sale.terms.clone();
        let actual = Some((old.creator, old.royalty_bps));
        assert!(policy.change(1, 100, false).is_err());
        assert!(policy.change(2, MAX_FEE_BPS + 1, false).is_err());
        assert_eq!(policy.version, 2);
        policy.change(2, 100, false).unwrap();
        assert!(check_terms(&old, sale.seller, &config, &policy, 3, actual, 100).is_err());
        let mut fresh = old.clone();
        fresh.policy_version = policy.version;
        assert!(check_terms(&fresh, sale.seller, &config, &policy, 3, actual, 100).is_err());
        fresh.fee_bps = policy.fee_bps;
        assert!(check_terms(&fresh, sale.seller, &config, &policy, 3, actual, 100).is_ok());
        assert!(sale.compare(1, &fresh, 100).is_err());
        sale.revise(1, fresh.clone(), 100).unwrap();
        assert!(sale.compare(1, &fresh, 100).is_err());
        assert!(sale.compare(2, &old, 100).is_err());
        assert!(sale.compare(2, &fresh, 100).is_ok());
        policy.version = u64::MAX;
        assert!(policy.change(u64::MAX, 100, false).is_err());
    }

    #[test]
    fn edits_preserve_proven_copy_and_expired_or_closed_sales_cannot_revive() {
        let (_, _, mut sale) = fixture();
        let old = sale.terms.clone();
        for terms in [
            SaleTerms { asset: Pubkey::new_unique(), ..old.clone() },
            SaleTerms { number: 66, ..old.clone() },
            SaleTerms { finish: 1, ..old.clone() },
        ] {
            assert!(sale.revise(1, terms, 100).is_err());
        }
        let new = SaleTerms { price: old.price + 1, expires_at: old.expires_at + 1, ..old.clone() };
        assert!(sale.revise(1, new.clone(), old.expires_at).is_err());
        sale.revise(1, new.clone(), 100).unwrap();
        assert!(sale.revise(1, old.clone(), 100).is_err());
        assert!(sale.compare(2, &new, new.expires_at).is_err());
        for state in [CANCELLED, SOLD] {
            sale.state = state;
            assert!(sale.revise(2, old.clone(), 100).is_err());
            assert!(sale.compare(2, &new, 100).is_err());
        }
    }

    #[test]
    fn inclusive_proceeds_and_legacy_consent() {
        let (market, _, mut sale) = fixture();
        sale.terms.price = 1_200_000_000;
        assert!(sale.require_pricing(Pricing::Included).is_err());
        sale.require_pricing(Pricing::Legacy).unwrap();
        let old = payout(&sale.terms, 0, &market, Pricing::Legacy).unwrap();
        assert_eq!((old.seller, old.total), (1_200_000_000, 1_260_000_000));
        sale.state = INCLUDED_ACTIVE;
        assert!(sale.require_pricing(Pricing::Legacy).is_err());
        sale.require_pricing(Pricing::Included).unwrap();
        assert!(!sale.ended(100));
        assert!(sale.ended(sale.terms.expires_at));
        let terms = &mut sale.terms;
        for tip in [0, 50, 77, 500] {
            assert_eq!(payout(terms, tip, &market, Pricing::Included).unwrap(), Payout {
                seller: 1_140_000_000, creator: 60_000_000, platform: tip, total: 1_200_000_000 + tip,
            });
        }
        terms.fee_bps = 100;
        assert!(payout(terms, 50, &market, Pricing::Included).is_err());
        assert_eq!(payout(terms, 0, &market, Pricing::Included).unwrap(), Payout {
            seller: 1_128_000_000, creator: 60_000_000, platform: 12_000_000, total: 1_200_000_000,
        });
        terms.fee_bps = 0;
        terms.price = u64::MAX;
        assert!(payout(terms, 50, &market, Pricing::Included).is_err());
        terms.price = 19;
        assert!(payout(terms, 0, &market, Pricing::Included).is_err());
        sale.cancel(false).unwrap();
        assert_eq!(sale.state, INCLUDED_CANCELLED);
        assert!(sale.ended(0));
        assert!(sale.cancel(false).is_err());
        sale.cancel(true).unwrap();
        for state in [SOLD, INCLUDED_SOLD, 0, 255] {
            sale.state = state;
            assert!(sale.cancel(true).is_err());
            assert_eq!(sale.ended(0), matches!(state, SOLD | INCLUDED_SOLD));
        }
    }

    proptest::proptest! {
        #[test]
        fn settlement_conserves_lamports(price in 10_000u64..=u64::MAX / 2,
            royalty in 1u16..=MAX_ROYALTY_BPS, fee in 0u16..=MAX_FEE_BPS) {
            let (market, _, sale) = fixture();
            let terms = SaleTerms { price, royalty_bps: royalty, fee_bps: fee, ..sale.terms };
            let result = payout(&terms, 0, &market, Pricing::Legacy).unwrap();
            assert_eq!(result.seller + result.creator + result.platform, result.total);
            assert_eq!(result.seller + result.platform, price);
            assert!(result.creator > 0);
            let included = payout(&terms, 0, &market, Pricing::Included).unwrap();
            assert_eq!(included.total, price);
            assert_eq!(included.seller + included.creator + included.platform, price);
            assert_eq!(included.creator, result.creator);
            assert_eq!(included.platform, result.platform);
        }
    }
}
