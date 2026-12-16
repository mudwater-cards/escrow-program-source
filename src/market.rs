//! Offer creation, settlement, refunds, and market administration for digital card trades.
// - register_market_recovery and replace_market_recovery manage the backup
//   signer. rotate_market_admin transfers settings control to a new signer.
//! Exact-card escrow. The market build authenticates a single market at initialization.
use super::*;

const MARKET_SEED: &[u8] = b"market";
const OFFER_SEED: &[u8] = b"offer";
// Keep the backup signer in a separate account beside the existing market.
const ADMIN_RECOVERY_SEED: &[u8] = b"market_admin_recovery";
pub const MAX_CARDS_PER_SIDE: usize = 5;
pub const MAX_CARDS_TOTAL: usize = 6;
pub const TIP_CAP: u64 = 1_000_000_000;
pub const OPEN: u8 = 0;
pub const FULFILLED: u8 = 1;
pub const WITHDRAWN: u8 = 2;
pub const REJECTED: u8 = 3;
pub const RETURNED_EXPIRED: u8 = 4;

#[derive(AnchorSerialize, AnchorDeserialize, Clone, Debug)]
pub struct TradeTerms {
    pub taker: Pubkey,
    pub give: Vec<AssetSpec>,
    pub receive: Vec<AssetSpec>,
    pub give_lamports: u64,
    pub receive_lamports: u64,
    pub maker_tip: u64,
    pub expires_at: i64,
    pub config_version: u64,
}

#[account]
pub struct MarketConfig {
    pub admin: Pubkey,
    pub treasury: Pubkey,
    pub collection: Pubkey,
    pub presets: [u64; 3],
    pub max_tip: u64,
    pub paused: bool,
    pub version: u64,
}
impl MarketConfig {
    pub const SPACE: usize = 8 + 96 + 24 + 8 + 1 + 8;
    const EXTENDED_SPACE: usize = Self::SPACE + 1 + 8;
}

// The admin explicitly opts the original market into these controls. Anchor
// continues to serialize exactly the original prefix, including on recovery.
// No extra account can be omitted by a client to avoid an admission stop.
#[derive(AnchorSerialize, AnchorDeserialize, Debug, PartialEq)]
struct MarketControls {
    admissions_stopped: bool,
    treasury_version: u64,
}

impl MarketControls {
    fn read(data: &[u8], version: u64) -> Result<Option<Self>> {
        if data.len() == MarketConfig::SPACE { return Ok(None); }
        require!(data.len() == MarketConfig::EXTENDED_SPACE, SwapError::Accounts);
        let controls = Self::try_from_slice(&data[MarketConfig::SPACE..])
            .map_err(|_| error!(SwapError::Accounts))?;
        require!(controls.treasury_version > 0 && controls.treasury_version <= version, SwapError::Accounts);
        Ok(Some(controls))
    }

    fn store(&self, market: &AccountInfo) -> Result<()> {
        let mut data = market.try_borrow_mut_data()?;
        require!(data.len() == MarketConfig::EXTENDED_SPACE, SwapError::Accounts);
        self.serialize(&mut &mut data[MarketConfig::SPACE..])?;
        Ok(())
    }

    fn current(config: &Account<MarketConfig>) -> Result<Option<Self>> {
        Self::read(&config.to_account_info().try_borrow_data()?, config.version)
    }
}

pub(crate) fn check_new_business(config: &Account<MarketConfig>) -> Result<()> {
    require!(!MarketControls::current(config)?.is_some_and(|c| c.admissions_stopped), MarketError::Maintenance);
    Ok(())
}

// Sale quotes cannot be issued until the separate treasury revision exists.
#[cfg(any(feature = "devnet-program", feature = "mainnet-program"))]
pub(crate) fn treasury_version(config: &Account<MarketConfig>) -> Result<u64> {
    Ok(MarketControls::current(config)?.ok_or(MarketError::Maintenance)?.treasury_version)
}

#[derive(Accounts)]
pub struct ConfigureAdmissions<'info> {
    #[account(mut, has_one = admin, seeds = [MARKET_SEED], bump,
        realloc = MarketConfig::EXTENDED_SPACE, realloc::payer = admin, realloc::zero = true)]
    pub config: Account<'info, MarketConfig>,
    #[account(mut)]
    pub admin: Signer<'info>,
    pub system_program: Program<'info, System>,
}

pub fn set_admissions(ctx: Context<ConfigureAdmissions>, expected_version: u64, stopped: bool) -> Result<()> {
    top_level()?;
    #[cfg(feature = "mainnet-program")]
    if !stopped {
        roles::check(&ctx.accounts.config, ctx.remaining_accounts)?;
    }
    if stopped || !cfg!(feature = "mainnet-program") {
        require!(ctx.remaining_accounts.is_empty(), SwapError::Accounts);
    }
    let cfg = &mut ctx.accounts.config;
    let account = cfg.to_account_info();
    // Anchor zero-initializes the extension on its first allocation.
    let first = account.try_borrow_data()?[MarketConfig::SPACE..].iter().all(|b| *b == 0);
    let previous = if first { None } else { MarketControls::current(cfg)? };
    advance_market_version(cfg, expected_version)?;
    MarketControls {
        admissions_stopped: stopped,
        treasury_version: previous.map_or(cfg.version, |c| c.treasury_version),
    }.store(&account)
}


// Store admin recovery separately so existing markets keep their account layout.
#[account]
pub struct MarketAdminRecovery {
    // This signer can authorize a handoff when the market admin is unavailable.
    pub recovery: Pubkey,
}
impl MarketAdminRecovery {
    // Anchor's account discriminator followed by the recovery wallet's public key.
    const SPACE: usize = 8 + 32;
}

/// Terminal records retain their rent deposit so missing accounts never imply fulfillment.
#[account]
pub struct TradeOffer {
    pub maker: Pubkey,
    pub taker: Pubkey,
    pub config: Pubkey,
    pub treasury: Pubkey,
    pub collection: Pubkey,
    pub nonce: u64,
    pub bump: u8,
    pub status: u8,
    pub settled_at: i64,
    pub taker_tip: u64,
    pub presets: [u64; 3],
    pub max_tip: u64,
    pub terms: TradeTerms,
}
impl TradeOffer {
    pub const SPACE: usize = 8 + 160 + 8 + 1 + 1 + 8 + 8 + 24 + 8 + 32 + 8 + MAX_CARDS_TOTAL * 33 + 40;
}

// Disallow CPI entry, including self-recursion. Only the pinned asset program and System program
// are invoked below; no user-selected programs, plugins or instruction-data dispatch are used.
pub(crate) fn top_level() -> Result<()> {
    require!(anchor_lang::solana_program::instruction::get_stack_height() == 1, TradeError::Nested);
    Ok(())
}
pub fn validate_policy(presets: &[u64; 3], max_tip: u64) -> Result<()> {
    require!(presets[0] > 0 && presets[0] < presets[1] && presets[1] < presets[2]
        && presets[2] <= max_tip && max_tip <= TIP_CAP, TradeError::Tip);
    Ok(())
}
pub fn validate_tip(tip: u64, presets: &[u64; 3], max_tip: u64) -> Result<()> {
    require!(tip == 0 || (tip >= presets[0] && tip <= max_tip), TradeError::Tip);
    Ok(())
}
pub fn validate_trade(terms: &TradeTerms, maker: &Pubkey, now: i64) -> Result<()> {
    require!(terms.taker != *maker && terms.taker != Pubkey::default(), SwapError::Accounts);
    require!(!terms.give.is_empty() && !terms.receive.is_empty()
        && terms.give.len() <= MAX_CARDS_PER_SIDE && terms.receive.len() <= MAX_CARDS_PER_SIDE
        && terms.give.len() + terms.receive.len() <= MAX_CARDS_TOTAL, SwapError::Bundle);
    require!(terms.expires_at > now && terms.expires_at <= now.checked_add(MAX_LIFETIME).ok_or(SwapError::Overflow)?, SwapError::Expired);
    let mut seen = Vec::with_capacity(MAX_CARDS_TOTAL);
    for spec in terms.give.iter().chain(&terms.receive) {
        require!(spec.kind == 0 && spec.asset != Pubkey::default(), SwapError::Asset);
        require!(!seen.contains(&spec.asset), SwapError::Duplicate);
        seen.push(spec.asset);
    }
    terms.give_lamports.checked_add(terms.maker_tip).ok_or(SwapError::Overflow)?;
    Ok(())
}
pub fn initialize_market_config(ctx: Context<InitializeMarket>, presets: [u64; 3], max_tip: u64) -> Result<()> {
    // The loader authority can be a governance PDA signing through CPI.
    validate_policy(&presets, max_tip)?;
    let collection = &ctx.accounts.collection;
    verify_core_collection(&collection.try_borrow_data()?)?;
    require_keys_neq!(ctx.accounts.treasury.key(), Pubkey::default(), SwapError::Accounts);
    require_keys_neq!(ctx.accounts.treasury.key(), ctx.accounts.config.key(), SwapError::Accounts);
    let cfg = &mut ctx.accounts.config;
    cfg.admin = ctx.accounts.admin.key();
    cfg.treasury = ctx.accounts.treasury.key();
    cfg.collection = collection.key();
    cfg.presets = presets;
    cfg.max_tip = max_tip;
    cfg.paused = true;
    cfg.version = 1;
    Ok(())
}
// Advance the market version and apply the reviewed treasury, tip policy, and pause state.
pub fn apply_market_settings(ctx: Context<ConfigureMarket>, presets: [u64; 3], max_tip: u64, paused: bool, expected_version: u64) -> Result<()> {
    top_level()?;
    validate_policy(&presets, max_tip)?;
    require_keys_neq!(ctx.accounts.treasury.key(), Pubkey::default(), SwapError::Accounts);
    let cfg = &mut ctx.accounts.config;
    let controls = MarketControls::current(cfg)?;
    advance_market_version(cfg, expected_version)?;
    if let Some(mut controls) = controls {
        // A -> B -> A must still require fresh consent. Every other settings
        // change leaves the last payout revision intact.
        if cfg.treasury != ctx.accounts.treasury.key() {
            controls.treasury_version = cfg.version;
            controls.store(&cfg.to_account_info())?;
        }
    }
    #[cfg(feature = "mainnet-program")]
    if cfg.to_account_info().data_len() == MarketConfig::EXTENDED_SPACE
        && cfg.treasury != ctx.accounts.treasury.key() {
        cfg.treasury = ctx.accounts.treasury.key();
        roles::check(cfg, ctx.remaining_accounts)?;
    }
    cfg.treasury = ctx.accounts.treasury.key();
    cfg.presets = presets;
    cfg.max_tip = max_tip;
    cfg.paused = paused;
    Ok(())
}

// Check that the signer reviewed the current settings before changing an authority.
fn advance_market_version(config: &mut MarketConfig, expected_version: u64) -> Result<()> {
    require_eq!(config.version, expected_version, TradeError::Changed);
    config.version = config.version.checked_add(1).ok_or(SwapError::Overflow)?;
    Ok(())
}

// The current admin establishes the recovery authority before a handoff is needed.
pub fn register_recovery(ctx: Context<RegisterMarketRecovery>, expected_version: u64) -> Result<()> {
    top_level()?;
    let recovery = ctx.accounts.new_recovery.key();
    require_keys_neq!(recovery, ctx.accounts.admin.key(), MarketError::DistinctAuthority);
    advance_market_version(&mut ctx.accounts.config, expected_version)?;
    ctx.accounts.recovery_record.recovery = recovery;
    #[cfg(feature = "mainnet-program")]
    if ctx.accounts.config.to_account_info().data_len() == MarketConfig::EXTENDED_SPACE {
        let [loader] = ctx.remaining_accounts else { return err!(SwapError::Accounts) };
        roles::check_loader(&ctx.accounts.config, recovery, loader)?;
    }
    Ok(())
}

// Changing the backup requires both current authorities and the signing replacement.
pub fn replace_recovery(ctx: Context<ReplaceMarketRecovery>, expected_version: u64) -> Result<()> {
    top_level()?;
    let recovery = ctx.accounts.new_recovery.key();
    require_keys_neq!(recovery, ctx.accounts.admin.key(), MarketError::DistinctAuthority);
    require_keys_neq!(recovery, ctx.accounts.recovery_record.recovery, MarketError::DistinctAuthority);
    advance_market_version(&mut ctx.accounts.config, expected_version)?;
    ctx.accounts.recovery_record.recovery = recovery;
    #[cfg(feature = "mainnet-program")]
    if ctx.accounts.config.to_account_info().data_len() == MarketConfig::EXTENDED_SPACE {
        let [loader] = ctx.remaining_accounts else { return err!(SwapError::Accounts) };
        roles::check_loader(&ctx.accounts.config, recovery, loader)?;
    }
    Ok(())
}

// Accept a direct, atomic handoff from either registered authority to a distinct new admin.
pub fn rotate_admin(ctx: Context<RotateMarketAdmin>, expected_version: u64) -> Result<()> {
    top_level()?;
    let config = &mut ctx.accounts.config;
    let authority = ctx.accounts.authority.key();
    let recovery = ctx.accounts.recovery_record.recovery;
    let new_admin = ctx.accounts.new_admin.key();
    require!(authority == config.admin || authority == recovery, MarketError::RotationAuthority);
    require!(new_admin != config.admin && new_admin != recovery, MarketError::DistinctAuthority);
    let previous_admin = config.admin;
    advance_market_version(config, expected_version)?;
    config.admin = new_admin;
    #[cfg(feature = "mainnet-program")]
    if config.to_account_info().data_len() == MarketConfig::EXTENDED_SPACE {
        let [loader] = ctx.remaining_accounts else { return err!(SwapError::Accounts) };
        roles::check_loader(config, recovery, loader)?;
    }
    emit!(MarketAdminChanged { previous_admin, new_admin, authority, version: config.version });
    Ok(())
}

// Pin the exact offer terms, transfer the sender’s assets, and advance the wallet counter.
pub fn open_offer<'info>(ctx: Context<'_, '_, '_, 'info, OpenOffer<'info>>, nonce: u64, terms: TradeTerms) -> Result<()> {
    top_level()?;
    let now = Clock::get()?.unix_timestamp;
    let cfg = &ctx.accounts.config;
    require!(!cfg.paused, SwapError::Paused);
    check_new_business(cfg)?;
    validate_trade(&terms, &ctx.accounts.maker.key(), now)?;
    validate_tip(terms.maker_tip, &cfg.presets, cfg.max_tip)?;
    require!(terms.config_version == cfg.version, TradeError::Changed);
    require!(nonce == ctx.accounts.trader.next_nonce, SwapError::Replay);
    require_keys_eq!(terms.taker, ctx.accounts.taker.key(), SwapError::Owner);
    require!(cfg.treasury != terms.taker && cfg.treasury != ctx.accounts.maker.key()
        && terms.taker != ctx.accounts.offer.key(), SwapError::Accounts);
    require!(cfg.treasury != ctx.accounts.offer.key() && cfg.treasury != ctx.accounts.trader.key(), SwapError::Accounts);
    require!(ctx.remaining_accounts.len() == (terms.give.len() + terms.receive.len()) * 2, SwapError::Accounts);
    let (give, receive) = ctx.remaining_accounts.split_at(terms.give.len() * 2);
    for (items, records, owner) in [(&terms.give, give, ctx.accounts.maker.key()), (&terms.receive, receive, terms.taker)] {
        for (spec, accounts) in items.iter().zip(records.chunks_exact(2)) {
            if owner == terms.taker {
                // The requested card stays with the taker until settlement,
                // which must still verify a clean card after atomic cleanup.
                super::verify_request(spec, &accounts[0], &accounts[1], &owner, cfg.collection)?;
                continue;
            }
            verify_asset(spec, &accounts[0], &accounts[1], &owner, &[cfg.collection])?;
        }
    }
    let offer = &mut ctx.accounts.offer;
    offer.maker = ctx.accounts.maker.key();
    offer.taker = terms.taker;
    offer.config = cfg.key();
    offer.treasury = cfg.treasury;
    offer.collection = cfg.collection;
    offer.nonce = nonce;
    offer.bump = ctx.bumps.offer;
    offer.status = OPEN;
    offer.settled_at = 0;
    offer.taker_tip = 0;
    offer.presets = cfg.presets;
    offer.max_tip = cfg.max_tip;
    offer.terms = terms;
    offer.exit(&crate::ID)?;
    for accounts in give.chunks_exact(2) {
        move_asset(&ctx.accounts.core_program, &accounts[0], &accounts[1], &ctx.accounts.maker,
            &ctx.accounts.maker, &offer.to_account_info(), &ctx.accounts.system_program, &[])?;
    }
    let deposit = offer.terms.give_lamports.checked_add(offer.terms.maker_tip).ok_or(SwapError::Overflow)?;
    if deposit > 0 {
        transfer(CpiContext::new(ctx.accounts.system_program.to_account_info(), Transfer {
            from: ctx.accounts.maker.to_account_info(), to: offer.to_account_info(),
        }), deposit)?;
    }
    ctx.accounts.trader.next_nonce = nonce.checked_add(1).ok_or(SwapError::Overflow)?;
    emit!(TradeChanged { offer: offer.key(), status: OPEN, at: now });
    Ok(())
}

// Release the requested amount while preserving the offer account’s storage balance.
fn release_sol<'info>(offer: &Account<'info, TradeOffer>, recipient: &AccountInfo<'info>, amount: u64) -> Result<()> {
    let required = Rent::get()?.minimum_balance(offer.to_account_info().data_len()).checked_add(amount).ok_or(SwapError::Overflow)?;
    require!(offer.to_account_info().lamports() >= required, TradeError::Balance);
    offer.sub_lamports(amount)?;
    recipient.add_lamports(amount)?;
    Ok(())
}
// Return the remaining refundable balance to the saved sender.
fn refund_surplus<'info>(offer: &Account<'info, TradeOffer>, maker: &AccountInfo<'info>) -> Result<()> {
    require_keys_eq!(offer.maker, maker.key(), SwapError::Owner);
    let balance = offer.to_account_info().lamports();
    let rent = Rent::get()?.minimum_balance(offer.to_account_info().data_len());
    release_sol(offer, maker, balance.checked_sub(rent).ok_or(TradeError::Balance)?)
}
// Exchange the exact cards and agreed SOL in one transaction and record the result.
pub fn settle_offer<'info>(ctx: Context<'_, '_, '_, 'info, AcceptOffer<'info>>, tip: u64) -> Result<()> {
    top_level()?;
    let offer = &mut ctx.accounts.offer;
    let now = Clock::get()?.unix_timestamp;
    require!(offer.status == OPEN, TradeError::Closed);
    require!(!ctx.accounts.config.paused, SwapError::Paused);
    require!(now < offer.terms.expires_at, SwapError::Expired);
    validate_tip(tip, &offer.presets, offer.max_tip)?;
    offer.terms.receive_lamports.checked_add(tip).ok_or(SwapError::Overflow)?;
    require!(ctx.remaining_accounts.len() == (offer.terms.give.len() + offer.terms.receive.len()) * 2, SwapError::Accounts);
    let (give, receive) = ctx.remaining_accounts.split_at(offer.terms.give.len() * 2);
    for (items, records, owner) in [(&offer.terms.give, give, offer.key()), (&offer.terms.receive, receive, offer.taker)] {
        for (spec, accounts) in items.iter().zip(records.chunks_exact(2)) {
            verify_asset(spec, &accounts[0], &accounts[1], &owner, &[offer.collection])?;
        }
    }
    // Serialize the terminal state before external execution. Failed CPIs revert it with all transfers.
    offer.status = FULFILLED;
    offer.settled_at = now;
    offer.taker_tip = tip;
    offer.exit(&crate::ID)?;
    let nonce = offer.nonce.to_le_bytes();
    let bump = [offer.bump];
    let seeds: &[&[u8]] = &[OFFER_SEED, offer.maker.as_ref(), &nonce, &bump];
    for accounts in give.chunks_exact(2) {
        move_asset(&ctx.accounts.core_program, &accounts[0], &accounts[1], &ctx.accounts.taker,
            &offer.to_account_info(), &ctx.accounts.taker, &ctx.accounts.system_program, &[seeds])?;
    }
    for accounts in receive.chunks_exact(2) {
        move_asset(&ctx.accounts.core_program, &accounts[0], &accounts[1], &ctx.accounts.taker,
            &ctx.accounts.taker, &ctx.accounts.maker, &ctx.accounts.system_program, &[])?;
    }
    for (recipient, amount) in [(ctx.accounts.maker.to_account_info(), offer.terms.receive_lamports), (ctx.accounts.treasury.to_account_info(), tip)] {
        if amount > 0 {
            transfer(CpiContext::new(ctx.accounts.system_program.to_account_info(), Transfer {
                from: ctx.accounts.taker.to_account_info(), to: recipient,
            }), amount)?;
        }
    }
    release_sol(offer, &ctx.accounts.taker, offer.terms.give_lamports)?;
    release_sol(offer, &ctx.accounts.treasury, offer.terms.maker_tip)?;
    refund_surplus(offer, &ctx.accounts.maker)?;
    emit!(TradeChanged { offer: offer.key(), status: FULFILLED, at: now });
    Ok(())
}
// Authorize the selected return outcome and refund the original sender.
pub fn return_assets<'info>(ctx: Context<'_, '_, '_, 'info, ReturnOffer<'info>>, outcome: u8) -> Result<()> {
    top_level()?;
    let offer = &mut ctx.accounts.offer;
    let now = Clock::get()?.unix_timestamp;
    require!(offer.status == OPEN, TradeError::Closed);
    match outcome {
        WITHDRAWN => require_keys_eq!(ctx.accounts.caller.key(), offer.maker, SwapError::Owner),
        REJECTED => require_keys_eq!(ctx.accounts.caller.key(), offer.taker, SwapError::Owner),
        RETURNED_EXPIRED => require!(now >= offer.terms.expires_at, TradeError::NotExpired),
        _ => return err!(TradeError::Outcome),
    }
    require!(ctx.remaining_accounts.len() == offer.terms.give.len() * 2, SwapError::Accounts);
    offer.status = outcome;
    offer.settled_at = now;
    offer.exit(&crate::ID)?;
    let nonce = offer.nonce.to_le_bytes();
    let bump = [offer.bump];
    let seeds: &[&[u8]] = &[OFFER_SEED, offer.maker.as_ref(), &nonce, &bump];
    for (spec, accounts) in offer.terms.give.iter().zip(ctx.remaining_accounts.chunks_exact(2)) {
        require_keys_eq!(accounts[0].key(), spec.asset, SwapError::Asset);
        require_keys_eq!(accounts[1].key(), offer.collection, SwapError::Collection);
        // Refunds bypass new admission policy; the pinned asset program still enforces ownership.
        move_asset(&ctx.accounts.core_program, &accounts[0], &accounts[1], &ctx.accounts.caller,
            &offer.to_account_info(), &ctx.accounts.maker, &ctx.accounts.system_program, &[seeds])?;
    }
    refund_surplus(offer, &ctx.accounts.maker)?;
    emit!(TradeChanged { offer: offer.key(), status: outcome, at: now });
    Ok(())
}

#[derive(Accounts)]
pub struct InitializeMarket<'info> {
    #[account(mut)] pub admin: Signer<'info>,
    pub upgrade_authority: Signer<'info>,
    #[account(constraint = program.programdata_address()? == Some(program_data.key()) @ MarketError::Authority)]
    pub program: Program<'info, crate::program::MudwaterDigitalSwaps>,
    #[account(constraint = program_data.upgrade_authority_address == Some(upgrade_authority.key()) @ MarketError::Authority)]
    pub program_data: Account<'info, ProgramData>,
    #[account(owner = mpl_core::ID, constraint = !collection.executable @ SwapError::Collection)]
    /// CHECK: The handler verifies the Core collection discriminator.
    pub collection: UncheckedAccount<'info>,
    pub treasury: SystemAccount<'info>,
    #[account(init, payer = admin, space = MarketConfig::SPACE, seeds = [MARKET_SEED], bump)]
    pub config: Account<'info, MarketConfig>,
    pub system_program: Program<'info, System>,
}
#[derive(Accounts)]
pub struct ConfigureMarket<'info> {
    pub admin: Signer<'info>,
    pub treasury: SystemAccount<'info>,
    #[account(mut, has_one = admin, seeds = [MARKET_SEED], bump)]
    pub config: Account<'info, MarketConfig>,
}

// A signing admin pays for the one recovery record and the new backup co-signs.
#[derive(Accounts)]
pub struct RegisterMarketRecovery<'info> {
    #[account(mut)]
    pub admin: Signer<'info>,
    pub new_recovery: Signer<'info>,
    #[account(mut, has_one = admin, seeds = [MARKET_SEED], bump)]
    pub config: Account<'info, MarketConfig>,
    #[account(init, payer = admin, space = MarketAdminRecovery::SPACE, seeds = [ADMIN_RECOVERY_SEED], bump)]
    pub recovery_record: Account<'info, MarketAdminRecovery>,
    pub system_program: Program<'info, System>,
}

// Neither the administrator nor the recovery signer can change the backup alone.
#[derive(Accounts)]
pub struct ReplaceMarketRecovery<'info> {
    pub admin: Signer<'info>,
    pub recovery: Signer<'info>,
    pub new_recovery: Signer<'info>,
    #[account(mut, has_one = admin, seeds = [MARKET_SEED], bump)]
    pub config: Account<'info, MarketConfig>,
    #[account(mut, has_one = recovery, seeds = [ADMIN_RECOVERY_SEED], bump)]
    pub recovery_record: Account<'info, MarketAdminRecovery>,
}

// The signer must match the current admin or the one canonical recovery record.
#[derive(Accounts)]
pub struct RotateMarketAdmin<'info> {
    pub authority: Signer<'info>,
    pub new_admin: Signer<'info>,
    #[account(mut, seeds = [MARKET_SEED], bump)]
    pub config: Account<'info, MarketConfig>,
    #[account(seeds = [ADMIN_RECOVERY_SEED], bump)]
    pub recovery_record: Account<'info, MarketAdminRecovery>,
}

// Publish the new and previous admin keys with the signer and resulting settings revision.
#[event]
pub struct MarketAdminChanged {
    pub previous_admin: Pubkey,
    pub new_admin: Pubkey,
    pub authority: Pubkey,
    pub version: u64,
}
#[derive(Accounts)]
#[instruction(nonce: u64)]
pub struct OpenOffer<'info> {
    #[account(mut, owner = anchor_lang::system_program::ID)] pub maker: Signer<'info>,
    pub taker: SystemAccount<'info>,
    #[account(mut, seeds = [b"trader", maker.key().as_ref()], bump, has_one = maker)]
    pub trader: Account<'info, Trader>,
    #[account(seeds = [MARKET_SEED], bump)]
    pub config: Account<'info, MarketConfig>,
    #[account(init, payer = maker, space = TradeOffer::SPACE, seeds = [OFFER_SEED, maker.key().as_ref(), &nonce.to_le_bytes()], bump)]
    pub offer: Account<'info, TradeOffer>,
    /// CHECK: Only the executable asset program may perform card transfers.
    #[account(address = mpl_core::ID, executable)] pub core_program: AccountInfo<'info>,
    pub system_program: Program<'info, System>,
}
#[derive(Accounts)]
pub struct AcceptOffer<'info> {
    #[account(mut, owner = anchor_lang::system_program::ID)] pub taker: Signer<'info>,
    #[account(mut)] pub maker: SystemAccount<'info>,
    #[account(mut)] pub treasury: SystemAccount<'info>,
    #[account(seeds = [MARKET_SEED], bump)]
    pub config: Account<'info, MarketConfig>,
    #[account(mut, has_one = maker, has_one = taker, has_one = treasury, has_one = config,
        seeds = [OFFER_SEED, offer.maker.as_ref(), &offer.nonce.to_le_bytes()], bump = offer.bump)]
    pub offer: Account<'info, TradeOffer>,
    /// CHECK: Pinned executable asset program, not a caller-selected invocation target.
    #[account(address = mpl_core::ID, executable)] pub core_program: AccountInfo<'info>,
    pub system_program: Program<'info, System>,
}
#[derive(Accounts)]
pub struct ReturnOffer<'info> {
    #[account(mut, owner = anchor_lang::system_program::ID)] pub caller: Signer<'info>,
    #[account(mut)] pub maker: SystemAccount<'info>,
    #[account(mut, has_one = maker,
        seeds = [OFFER_SEED, offer.maker.as_ref(), &offer.nonce.to_le_bytes()], bump = offer.bump)]
    pub offer: Account<'info, TradeOffer>,
    /// CHECK: Pinned executable asset program. Recovery does not require current config availability.
    #[account(address = mpl_core::ID, executable)] pub core_program: AccountInfo<'info>,
    pub system_program: Program<'info, System>,
}
#[event]
pub struct TradeChanged { pub offer: Pubkey, pub status: u8, pub at: i64 }
#[error_code(offset = 6100)]
pub enum TradeError {
    #[msg("Trade instructions must be submitted directly")] Nested,
    #[msg("Choose no tip or an amount within the reviewed limits")] Tip,
    #[msg("The settings changed. Review the trade again")] Changed,
    #[msg("The escrow balance does not cover the agreed amounts")] Balance,
    #[msg("This trade has already closed")] Closed,
    #[msg("This trade has not expired yet")] NotExpired,
    #[msg("Unsupported recovery action")] Outcome,
}

#[error_code(offset = 6200)]
pub enum MarketError {
    #[msg("Only the deployed program's upgrade authority may initialize this market")] Authority,
    #[msg("Only the current market admin or its recovery wallet may authorize an admin handoff")]
    RotationAuthority,
    #[msg("Use a distinct wallet for the replacement or recovery authority")]
    DistinctAuthority,
    #[msg("New offers and listings are temporarily paused")]
    Maintenance,
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn market_controls_accept_legacy_and_validate_exact_trailer() {
        let mut bytes = vec![0u8; MarketConfig::SPACE];
        assert_eq!(MarketControls::read(&bytes, 7).unwrap(), None);
        bytes.push(1);
        assert!(MarketControls::read(&bytes, 7).is_err());
        bytes.extend_from_slice(&6u64.to_le_bytes());
        assert_eq!(MarketControls::read(&bytes, 7).unwrap(),
            Some(MarketControls { admissions_stopped: true, treasury_version: 6 }));
        assert!(MarketControls::read(&bytes, 5).is_err());
        bytes[MarketConfig::SPACE] = 2;
        assert!(MarketControls::read(&bytes, 7).is_err());
        bytes[MarketConfig::SPACE] = 0;
        bytes[MarketConfig::SPACE + 1] = 0;
        assert!(MarketControls::read(&bytes, 7).is_err());
        bytes[MarketConfig::SPACE + 1] = 5;
        bytes.push(0);
        assert!(MarketControls::read(&bytes, 7).is_err());
    }

    fn terms() -> TradeTerms { TradeTerms { taker: Pubkey::new_unique(), give: vec![AssetSpec { asset: Pubkey::new_unique(), kind: 0 }], receive: vec![AssetSpec { asset: Pubkey::new_unique(), kind: 0 }], give_lamports: 0, receive_lamports: 0, maker_tip: 0, expires_at: 101, config_version: 1 } }
    #[test] fn supports_five_for_one_but_not_six_for_one() {
        let mut t = terms();
        for _ in 0..4 { t.give.push(AssetSpec { asset: Pubkey::new_unique(), kind: 0 }); }
        assert!(validate_trade(&t, &Pubkey::new_unique(), 100).is_ok());
        t.give.push(AssetSpec { asset: Pubkey::new_unique(), kind: 0 });
        assert!(validate_trade(&t, &Pubkey::new_unique(), 100).is_err());
    }
    #[test] fn tips_are_optional_and_bounded() {
        let p = [50_000_000,100_000_000,300_000_000];
        assert!(validate_policy(&p,TIP_CAP).is_ok());
        for n in [0,50_000_000,90_000_000,TIP_CAP] { assert!(validate_tip(n,&p,TIP_CAP).is_ok()); }
        for n in [1,49_999_999,TIP_CAP+1,u64::MAX] { assert!(validate_tip(n,&p,TIP_CAP).is_err()); }
        assert!(validate_policy(&[0,1,2],2).is_err());
        assert!(validate_policy(&[1,1,2],2).is_err());
    }
    #[test] fn immutable_terms_reject_invalid_inputs() {
        let mut t = terms();
        assert!(validate_trade(&t, &t.taker, 100).is_err());
        assert!(validate_trade(&t, &Pubkey::new_unique(),101).is_err());
        t.receive[0].asset = t.give[0].asset;
        assert!(validate_trade(&t, &Pubkey::new_unique(),100).is_err());
        t = terms(); t.give_lamports = u64::MAX; t.maker_tip = 1;
        assert!(validate_trade(&t, &Pubkey::new_unique(),100).is_err());
    }
    #[test] fn serialized_record_fits_reserved_rent_space() {
        let mut t = terms(); for _ in 0..4 { t.give.push(AssetSpec {asset:Pubkey::new_unique(),kind:0}); }
        assert_eq!(t.try_to_vec().unwrap().len(),32+8+6*33+40);
    }
}
