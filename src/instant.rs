//! Escrowless listings use their own accounts and instruction set. Direct offers
//! keep the existing market, account layouts, and recovery instructions.
use super::*;
use mpl_core::{
    instructions::{AddPluginV1CpiBuilder, RemovePluginV1CpiBuilder},
    types::{Plugin, TransferDelegate},
};
use solana_sha256_hasher::hashv;

const POLICY_SEED: &[u8] = b"instant_policy";
const LISTING_SEED: &[u8] = b"instant_listing";
// Six calendar months at the longest UTC month boundary. Direct trades keep MAX_LIFETIME.
// A catalog must outlive every listing relying on its proofs.
const MAX_INSTANT_LIFETIME: i64 = 184 * 24 * 60 * 60;
const MAX_POOL: usize = 20;
const MAX_PICK: usize = MAX_CARDS_PER_SIDE;
const MAX_APPROVAL_BATCH: usize = 5;
const MAX_PROOF_DEPTH: usize = 20;
const ANY_FINISH: u8 = 0;
const LAST_FINISH: u8 = 3;
const DRAFT: u8 = 0;
const ACTIVE: u8 = 1;
const CANCELLED: u8 = 2;
const FILLED: u8 = 3;
// A legacy executable must never accept a revised listing as a legacy fill.
const ACTIVE_EDITED: u8 = 4;
const REVISION_TAG: &[u8; 4] = b"MWR1";

#[derive(AnchorSerialize, AnchorDeserialize, Clone)]
pub struct InstantTerms {
    pub wanted_number: u16,
    pub wanted_finish: u8,
    pub picks: u8,
    pub expires_at: i64,
    pub pool: Vec<Pubkey>,
}

#[account]
pub struct InstantPolicy {
    pub catalog_root: [u8; 32],
    pub paused: bool,
}

impl InstantPolicy {
    const SPACE: usize = 8 + 32 + 1;
    const ROTATION_SPACE: usize = Self::SPACE + 8;
}

#[account]
pub struct InstantListing {
    pub maker: Pubkey,
    pub market: Pubkey,
    pub nonce: u64,
    pub approved: u32,
    pub state: u8,
    pub terms: InstantTerms,
}

impl InstantListing {
    const SPACE: usize = 8 + 64 + 8 + 4 + 1 + 2 + 1 + 1 + 8 + 4 + 32 * MAX_POOL;
    // The extension starts after the largest possible pool, independent of Vec length.
    const EDITED_SPACE: usize = Self::SPACE + 8;
}

#[derive(Accounts)]
pub struct InitializeInstant<'info> {
    #[account(seeds = [b"market"], bump, has_one = admin)]
    pub market: Account<'info, MarketConfig>,
    #[account(mut)]
    pub admin: Signer<'info>,
    #[account(init, payer = admin, space = InstantPolicy::SPACE,
        seeds = [POLICY_SEED, market.key().as_ref()], bump)]
    pub policy: Account<'info, InstantPolicy>,
    pub system_program: Program<'info, System>,
}

#[derive(Accounts)]
pub struct ConfigureInstant<'info> {
    #[account(seeds = [b"market"], bump, has_one = admin)]
    pub market: Account<'info, MarketConfig>,
    pub admin: Signer<'info>,
    #[account(mut, seeds = [POLICY_SEED, market.key().as_ref()], bump)]
    pub policy: Account<'info, InstantPolicy>,
}

#[derive(Accounts)]
pub struct StageInstantCatalog<'info> {
    #[account(seeds = [b"market"], bump, has_one = admin)]
    pub market: Account<'info, MarketConfig>,
    #[account(mut)]
    pub admin: Signer<'info>,
    #[account(mut, seeds = [POLICY_SEED, market.key().as_ref()], bump,
        realloc = InstantPolicy::ROTATION_SPACE, realloc::payer = admin, realloc::zero = true)]
    pub policy: Account<'info, InstantPolicy>,
    pub system_program: Program<'info, System>,
}

#[derive(Accounts)]
#[instruction(nonce: u64)]
pub struct OpenInstant<'info> {
    #[account(seeds = [b"market"], bump)]
    pub market: Account<'info, MarketConfig>,
    #[account(seeds = [POLICY_SEED, market.key().as_ref()], bump)]
    pub policy: Account<'info, InstantPolicy>,
    #[account(mut)]
    pub maker: Signer<'info>,
    #[account(init, payer = maker, space = InstantListing::SPACE,
        seeds = [LISTING_SEED, maker.key().as_ref(), &nonce.to_le_bytes()], bump)]
    pub listing: Box<Account<'info, InstantListing>>,
    pub system_program: Program<'info, System>,
}

#[derive(Accounts)]
pub struct ApproveInstant<'info> {
    #[account(seeds = [b"market"], bump)]
    pub market: Account<'info, MarketConfig>,
    #[account(seeds = [POLICY_SEED, market.key().as_ref()], bump)]
    pub policy: Account<'info, InstantPolicy>,
    #[account(mut)]
    pub maker: Signer<'info>,
    #[account(mut, has_one = maker, has_one = market,
        seeds = [LISTING_SEED, maker.key().as_ref(), &listing.nonce.to_le_bytes()], bump)]
    pub listing: Box<Account<'info, InstantListing>>,
    /// CHECK: The pinned collection is validated against its owner and layout before use.
    #[account(mut, address = market.collection)]
    pub collection: UncheckedAccount<'info>,
    /// CHECK: Fixed Metaplex Core program.
    #[account(address = mpl_core::ID, executable)]
    pub core_program: UncheckedAccount<'info>,
    pub system_program: Program<'info, System>,
}

#[derive(Accounts)]
pub struct FillInstant<'info> {
    #[account(seeds = [b"market"], bump)]
    pub market: Account<'info, MarketConfig>,
    #[account(seeds = [POLICY_SEED, market.key().as_ref()], bump)]
    pub policy: Account<'info, InstantPolicy>,
    #[account(mut)]
    pub taker: Signer<'info>,
    /// CHECK: This destination is the maker fixed at listing creation.
    #[account(address = listing.maker)]
    pub maker: UncheckedAccount<'info>,
    #[account(mut, has_one = market,
        seeds = [LISTING_SEED, maker.key().as_ref(), &listing.nonce.to_le_bytes()], bump)]
    pub listing: Box<Account<'info, InstantListing>>,
    /// CHECK: The pinned collection is validated against its owner and layout before use.
    #[account(mut, address = market.collection)]
    pub collection: UncheckedAccount<'info>,
    /// CHECK: Fixed Metaplex Core program.
    #[account(address = mpl_core::ID, executable)]
    pub core_program: UncheckedAccount<'info>,
    pub system_program: Program<'info, System>,
}

#[derive(Accounts)]
pub struct CancelInstant<'info> {
    pub maker: Signer<'info>,
    #[account(mut, has_one = maker,
        seeds = [LISTING_SEED, maker.key().as_ref(), &listing.nonce.to_le_bytes()], bump)]
    pub listing: Box<Account<'info, InstantListing>>,
}

#[derive(Accounts)]
pub struct RevokeInstant<'info> {
    #[account(seeds = [b"market"], bump)]
    pub market: Account<'info, MarketConfig>,
    #[account(mut)]
    pub maker: Signer<'info>,
    #[account(mut, has_one = maker, has_one = market,
        seeds = [LISTING_SEED, maker.key().as_ref(), &listing.nonce.to_le_bytes()], bump)]
    pub listing: Box<Account<'info, InstantListing>>,
    /// CHECK: The pinned collection is validated against its owner and layout before use.
    #[account(mut, address = market.collection)]
    pub collection: UncheckedAccount<'info>,
    /// CHECK: Fixed Metaplex Core program.
    #[account(address = mpl_core::ID, executable)]
    pub core_program: UncheckedAccount<'info>,
    pub system_program: Program<'info, System>,
}

#[derive(Accounts)]
pub struct ClearInstantTransferMarker<'info> {
    #[account(seeds = [b"market"], bump)]
    pub market: Account<'info, MarketConfig>,
    #[account(mut)]
    pub owner: Signer<'info>,
    /// CHECK: Identity, owner, collection and the exact plugin layout are checked.
    #[account(mut)]
    pub asset: UncheckedAccount<'info>,
    /// CHECK: The pinned collection layout is checked before removal.
    #[account(mut, address = market.collection)]
    pub collection: UncheckedAccount<'info>,
    /// CHECK: Fixed Metaplex Core program.
    #[account(address = mpl_core::ID, executable)]
    pub core_program: UncheckedAccount<'info>,
    pub system_program: Program<'info, System>,
}

pub fn initialize(ctx: Context<InitializeInstant>, catalog_root: [u8; 32]) -> Result<()> {
    market::top_level()?;
    require!(catalog_root != [0; 32], InstantError::Catalog);
    #[cfg(feature = "mainnet-program")]
    {
        require_keys_eq!(ctx.accounts.market.collection, issuer::COLLECTION, SwapError::Collection);
        // The legacy market must explicitly enroll in admission controls first.
        market::treasury_version(&ctx.accounts.market)?;
    }
    ctx.accounts.policy.catalog_root = catalog_root;
    ctx.accounts.policy.paused = true;
    Ok(())
}

pub fn configure(ctx: Context<ConfigureInstant>, paused: bool) -> Result<()> {
    market::top_level()?;
    #[cfg(feature = "mainnet-program")]
    if !paused {
        roles::check(&ctx.accounts.market, ctx.remaining_accounts)?;
    }
    let policy = &mut ctx.accounts.policy;
    if !paused && policy.to_account_info().data_len() == InstantPolicy::ROTATION_SPACE {
        write_rotation_time(&policy.to_account_info(), 0)?;
    }
    policy.paused = paused;
    Ok(())
}

// The original Anchor prefix retains its layout. The timestamp is appended
// only when the admin stages a rotation of an existing policy.
fn write_rotation_time(info: &AccountInfo, time: i64) -> Result<()> {
    let mut data = info.try_borrow_mut_data()?;
    let tail = data.get_mut(InstantPolicy::SPACE..InstantPolicy::ROTATION_SPACE)
        .ok_or(InstantError::CatalogRotation)?;
    tail.copy_from_slice(&time.to_le_bytes());
    Ok(())
}

pub fn stage_catalog(ctx: Context<StageInstantCatalog>, expected_root: [u8; 32]) -> Result<()> {
    market::top_level()?;
    let policy = &mut ctx.accounts.policy;
    require!(policy.catalog_root == expected_root, InstantError::Catalog);
    policy.paused = true;
    write_rotation_time(&policy.to_account_info(), Clock::get()?.unix_timestamp)
}

fn rotation_ready(paused: bool, staged_at: i64, now: i64) -> bool {
    paused && staged_at > 0 && staged_at.checked_add(MAX_INSTANT_LIFETIME).is_some_and(|end| now >= end)
}

pub fn rotate_catalog(ctx: Context<ConfigureInstant>, expected_root: [u8; 32], new_root: [u8; 32]) -> Result<()> {
    market::top_level()?;
    let policy = &mut ctx.accounts.policy;
    require!(policy.catalog_root == expected_root && new_root != expected_root
        && new_root != [0; 32], InstantError::Catalog);
    let info = policy.to_account_info();
    let staged_at = {
        let data = info.try_borrow_data()?;
        let tail = data.get(InstantPolicy::SPACE..InstantPolicy::ROTATION_SPACE)
            .ok_or(InstantError::CatalogRotation)?;
        i64::from_le_bytes(tail.try_into().map_err(|_| InstantError::CatalogRotation)?)
    };
    require!(rotation_ready(policy.paused, staged_at, Clock::get()?.unix_timestamp), InstantError::CatalogRotation);
    // Old trade listings have expired. Longer Devnet sales check their pinned root.
    // Keep the policy paused until the app has the replacement catalog.
    policy.catalog_root = new_root;
    write_rotation_time(&info, 0)
}

pub(crate) fn check_admission(market: &MarketConfig, policy: &InstantPolicy) -> Result<()> {
    require!(!market.paused && !policy.paused, InstantError::Paused);
    Ok(())
}

fn check_terms(terms: &InstantTerms, now: i64) -> Result<()> {
    let picks = usize::from(terms.picks);
    require!(picks > 0 && picks <= MAX_PICK && picks <= terms.pool.len()
        && terms.pool.len() <= MAX_POOL, InstantError::Selection);
    require!((1..=120).contains(&terms.wanted_number)
        && terms.wanted_finish <= LAST_FINISH, InstantError::Catalog);
    require!(terms.expires_at > now
        && terms.expires_at <= now.checked_add(MAX_INSTANT_LIFETIME).ok_or(SwapError::Overflow)?,
        InstantError::Expired);
    for (index, asset) in terms.pool.iter().enumerate() {
        require!(*asset != Pubkey::default() && !terms.pool[..index].contains(asset),
            InstantError::Selection);
    }
    Ok(())
}

pub fn open(ctx: Context<OpenInstant>, nonce: u64, terms: InstantTerms) -> Result<()> {
    market::top_level()?;
    check_admission(&ctx.accounts.market, &ctx.accounts.policy)?;
    market::check_new_business(&ctx.accounts.market)?;
    check_terms(&terms, Clock::get()?.unix_timestamp)?;
    let listing = &mut ctx.accounts.listing;
    listing.maker = ctx.accounts.maker.key();
    listing.market = ctx.accounts.market.key();
    listing.nonce = nonce;
    listing.approved = 0;
    listing.state = DRAFT;
    listing.terms = terms;
    Ok(())
}

fn indices_mask(pool_len: usize, indices: &[u8], expected: usize, limit: usize) -> Result<u32> {
    require!(!indices.is_empty() && indices.len() == expected && expected <= limit,
        InstantError::Selection);
    let mut mask = 0;
    for index in indices {
        require!(usize::from(*index) < pool_len, InstantError::Selection);
        let bit = 1_u32 << index;
        require!(mask & bit == 0, InstantError::Selection);
        mask |= bit;
    }
    Ok(mask)
}

pub(crate) fn check_collection(collection: &AccountInfo) -> Result<()> {
    require_keys_eq!(*collection.owner, mpl_core::ID, SwapError::Collection);
    verify_core_collection(&collection.try_borrow_data()?)
}

// Accept only an unmodified asset, or exactly the owner's transfer-delegate plugin.
// A custom or additional plugin can alter Core behavior and remains out of scope.
fn read_delegate(bytes: &[u8], data_len: usize) -> Result<Option<PluginAuthority>> {
    let Some((mut plugin, mut registry)) = asset_plugin_registry(bytes, data_len)? else {
        return Ok(None);
    };
    let offset = data_len - bytes.len() + PluginHeaderV1::LEN;
    match u32::deserialize(&mut registry).map_err(|_| SwapError::Plugins)? {
        0 => {
            require!(plugin.is_empty() && u32::deserialize(&mut registry).ok() == Some(0)
                && supported_registry_padding(registry), SwapError::Plugins);
            return Ok(None);
        },
        1 => {},
        _ => return err!(SwapError::Plugins),
    }
    let entry = RegistryRecord::deserialize(&mut registry).map_err(|_| SwapError::Plugins)?;
    require!(entry.plugin_type == PluginType::TransferDelegate
        && entry.offset == offset as u64, SwapError::Plugins);
    require!(u32::deserialize(&mut registry).ok() == Some(0) && supported_registry_padding(registry)
        && PluginType::deserialize(&mut plugin).ok() == Some(PluginType::TransferDelegate)
        && plugin.is_empty(), SwapError::Plugins);
    Ok(Some(entry.authority))
}

pub(crate) fn check_asset(
    asset: &AccountInfo,
    key: Pubkey,
    owner: Pubkey,
    collection: Pubkey,
) -> Result<Option<PluginAuthority>> {
    require_keys_eq!(asset.key(), key, SwapError::Asset);
    require_keys_eq!(*asset.owner, mpl_core::ID, SwapError::Asset);
    require!(!asset.executable, SwapError::Asset);
    let data = asset.try_borrow_data()?;
    let mut bytes = data.as_ref();
    let (asset_owner, update_authority) = read_core_asset(&mut bytes).map_err(|_| SwapError::Asset)?;
    require_keys_eq!(asset_owner, owner, SwapError::Owner);
    require!(update_authority == UpdateAuthority::Collection(collection), SwapError::Collection);
    read_delegate(bytes, data.len())
}

pub(crate) fn add_delegate<'info>(
    core: &AccountInfo<'info>, asset: &AccountInfo<'info>, collection: &AccountInfo<'info>,
    owner: &AccountInfo<'info>, system: &AccountInfo<'info>, delegate: Pubkey,
) -> Result<()> {
    AddPluginV1CpiBuilder::new(core)
        .asset(asset)
        .collection(Some(collection))
        .payer(owner)
        .authority(Some(owner))
        .system_program(system)
        .plugin(Plugin::TransferDelegate(TransferDelegate {}))
        .init_authority(PluginAuthority::Address { address: delegate })
        .invoke()?;
    Ok(())
}

pub fn approve<'info>(
    ctx: Context<'_, '_, '_, 'info, ApproveInstant<'info>>,
    indices: Vec<u8>,
) -> Result<()> {
    market::top_level()?;
    check_admission(&ctx.accounts.market, &ctx.accounts.policy)?;
    market::check_new_business(&ctx.accounts.market)?;
    let listing = &mut ctx.accounts.listing;
    checked_listing(listing, None)?;
    require!(listing.state == DRAFT, InstantError::State);
    require!(Clock::get()?.unix_timestamp < listing.terms.expires_at, InstantError::Expired);
    let mask = indices_mask(listing.terms.pool.len(), &indices,
        ctx.remaining_accounts.len(), MAX_APPROVAL_BATCH)?;
    let accounts = &ctx.accounts.collection;
    check_collection(accounts)?;
    let maker = &ctx.accounts.maker;
    let delegate = PluginAuthority::Address { address: listing.key() };
    for (index, asset) in indices.iter().zip(ctx.remaining_accounts) {
        require!(asset.is_writable, SwapError::Accounts);
        let selected = listing.terms.pool[usize::from(*index)];
        match check_asset(asset, selected, maker.key(), accounts.key())? {
            None => add_delegate(&ctx.accounts.core_program, asset, accounts,
                maker, &ctx.accounts.system_program, listing.key())?,
            Some(authority) => require!(authority == delegate, InstantError::Delegate),
        }
    }
    listing.approved |= mask;
    Ok(())
}

pub fn activate<'info>(ctx: Context<'_, '_, '_, 'info, ApproveInstant<'info>>) -> Result<()> {
    market::top_level()?;
    check_admission(&ctx.accounts.market, &ctx.accounts.policy)?;
    market::check_new_business(&ctx.accounts.market)?;
    let listing = &mut ctx.accounts.listing;
    checked_listing(listing, None)?;
    require!(listing.state == DRAFT, InstantError::State);
    require!(Clock::get()?.unix_timestamp < listing.terms.expires_at, InstantError::Expired);
    let pool = &listing.terms.pool;
    require!(listing.approved == (1_u32 << pool.len()) - 1
        && ctx.remaining_accounts.len() == pool.len(), InstantError::Delegate);
    let collection = &ctx.accounts.collection;
    check_collection(collection)?;
    let delegate = PluginAuthority::Address { address: listing.key() };
    for (asset, key) in ctx.remaining_accounts.iter().zip(pool) {
        require!(check_asset(asset, *key, listing.maker, collection.key())? == Some(delegate.clone()),
            InstantError::Delegate);
    }
    listing.state = ACTIVE;
    Ok(())
}

pub(crate) fn catalog_leaf(market: Pubkey, collection: Pubkey, asset: Pubkey, number: u16, finish: u8) -> [u8; 32] {
    hashv(&[b"mudwater-instant-catalog-v1", market.as_ref(), collection.as_ref(),
        asset.as_ref(), &number.to_le_bytes(), &[finish]]).to_bytes()
}

pub(crate) fn catalog_node(first: &[u8; 32], second: &[u8; 32]) -> [u8; 32] {
    let (left, right) = if first <= second { (first, second) } else { (second, first) };
    hashv(&[b"mudwater-instant-branch-v1", left, right]).to_bytes()
}

fn check_match(
    listing: &InstantListing, collection: Pubkey, asset: Pubkey, finish: u8,
    proof: &[[u8; 32]], root: [u8; 32], identity: &[AccountInfo],
) -> Result<()> {
    let terms = &listing.terms;
    require!(terms.wanted_finish == ANY_FINISH || terms.wanted_finish == finish, InstantError::Catalog);
    check_catalog_card(listing.market, collection, asset, terms.wanted_number, finish, proof, root, identity)
}

pub(crate) fn check_catalog_card(
    market: Pubkey, collection: Pubkey, asset: Pubkey, number: u16, finish: u8,
    proof: &[[u8; 32]], root: [u8; 32], identity: &[AccountInfo],
) -> Result<()> {
    require!((1..=120).contains(&number) && (1..=LAST_FINISH).contains(&finish)
        && proof.len() <= MAX_PROOF_DEPTH, InstantError::Catalog);
    // Real Mudwater cards have exactly one source of identity. Neither an
    // administrator-supplied root nor a fixture can override an issuer receipt.
    if collection == issuer::COLLECTION {
        require!(proof.is_empty(), InstantError::Catalog);
        return issuer::matches(identity, asset, number, finish);
    }
    require!(!cfg!(feature = "mainnet-program") && identity.is_empty(), InstantError::Catalog);
    let leaf = catalog_leaf(market, collection, asset, number, finish);
    let verified = proof.iter().fold(leaf, |node, sibling| catalog_node(&node, sibling)) == root;
    #[cfg(feature = "devnet-program")]
    let verified = verified || devnet_mint::matches_devnet(market, collection, asset, number, finish, proof);
    require!(verified, InstantError::Catalog);
    Ok(())
}

// Legacy instructions sign no revision. Never interpret a missing or malformed
// extension as revision zero. The closed states retain the same trailer, so
// an old revoke cannot target a different pool after a later cancellation.
fn checked_state(bytes: &[u8], state: u8, expected: Option<u32>) -> Result<u8> {
    match expected {
        None => {
            require!(bytes.len() == InstantListing::SPACE
                && matches!(state, DRAFT | ACTIVE | CANCELLED | FILLED), InstantError::Revision);
            Ok(ACTIVE)
        }
        Some(revision) => {
            require!(cfg!(any(feature = "devnet-program", feature = "mainnet-program")) && revision > 0
                && bytes.len() == InstantListing::EDITED_SPACE
                && matches!(state, ACTIVE_EDITED | CANCELLED | FILLED), InstantError::Revision);
            let tail = &bytes[InstantListing::SPACE..];
            require!(&tail[..4] == REVISION_TAG && tail[4..] == revision.to_le_bytes(),
                InstantError::Revision);
            Ok(ACTIVE_EDITED)
        }
    }
}

#[cfg(any(feature = "devnet-program", feature = "mainnet-program"))]
pub(crate) fn ended_approval(old: &InstantListing, data: &[u8], asset: Pubkey, now: i64) -> bool {
    let Some(i) = old.terms.pool.iter().position(|key| *key == asset) else { return false; };
    let revision = data.get(InstantListing::SPACE + 4..).and_then(|r| r.try_into().ok()).map(u32::from_le_bytes);
    checked_state(data, old.state, revision).is_ok() && i < MAX_POOL && old.approved & (1 << i) != 0
        && (matches!(old.state, FILLED | CANCELLED) || now >= old.terms.expires_at)
}

fn checked_listing(listing: &Account<InstantListing>, revision: Option<u32>) -> Result<u8> {
    checked_state(&listing.to_account_info().try_borrow_data()?, listing.state, revision)
}

#[cfg(any(feature = "devnet-program", feature = "mainnet-program"))]
fn edit_revision(raw: &[u8], listing: &InstantListing, expected: u32, now: i64) -> Result<u32> {
    let active = checked_state(raw, listing.state, (expected != 0).then_some(expected))?;
    require!(listing.state == active, InstantError::State);
    check_terms(&listing.terms, now)?;
    require!(listing.approved == (1u32 << listing.terms.pool.len()) - 1, InstantError::Delegate);
    expected.checked_add(1).ok_or_else(|| error!(InstantError::Revision))
}

#[cfg(any(feature = "devnet-program", feature = "mainnet-program"))]
fn check_edit_pool(
    old: &[Pubkey], new: &[Pubkey], removed: impl ExactSizeIterator<Item = Pubkey>,
) -> Result<()> {
    require!(removed.len() <= MAX_APPROVAL_BATCH
        && new.iter().filter(|key| !old.contains(key)).count() <= MAX_APPROVAL_BATCH,
        InstantError::Selection);
    // The caller signs the exact new pool followed by dropped copies in original
    // order. No omitted, duplicate, or unrelated cleanup account is accepted.
    require!(old.iter().filter(|key| !new.contains(key)).copied().eq(removed), SwapError::Accounts);
    Ok(())
}

#[cfg(any(feature = "devnet-program", feature = "mainnet-program"))]
fn dropping_delegate(
    asset: &AccountInfo, maker: Pubkey, collection: Pubkey, delegate: &PluginAuthority,
) -> Result<bool> {
    // Only clean up our own approval. A copy may have left the wallet or
    // received a different delegate since publication.
    require_keys_eq!(*asset.owner, mpl_core::ID, SwapError::Asset);
    require!(!asset.executable, SwapError::Asset);
    let data = asset.try_borrow_data()?;
    let mut bytes = data.as_ref();
    let (owner, update) = read_core_asset(&mut bytes).map_err(|_| SwapError::Asset)?;
    require!(update == UpdateAuthority::Collection(collection), SwapError::Collection);
    if owner != maker {
        return Ok(false);
    }
    Ok(read_delegate(bytes, data.len())?.as_ref() == Some(delegate))
}

#[cfg(any(feature = "devnet-program", feature = "mainnet-program"))]
fn store_revision<'info>(
    account: &AccountInfo<'info>, payer: &AccountInfo<'info>, system: &AccountInfo<'info>,
    revision: u32, pool_len: usize,
) -> Result<()> {
    if account.data_len() == InstantListing::SPACE {
        let rent = Rent::get()?.minimum_balance(InstantListing::EDITED_SPACE);
        let top_up = rent.saturating_sub(account.lamports());
        if top_up != 0 {
            transfer(CpiContext::new(system.clone(), Transfer {
                from: payer.clone(), to: account.clone(),
            }), top_up)?;
        }
        account.resize(InstantListing::EDITED_SPACE)?;
    }
    encode_revision(&mut account.try_borrow_mut_data()?, revision, pool_len)
}

#[cfg(any(feature = "devnet-program", feature = "mainnet-program"))]
fn encode_revision(data: &mut [u8], revision: u32, pool_len: usize) -> Result<()> {
    require!(data.len() == InstantListing::EDITED_SPACE && revision > 0
        && (1..=MAX_POOL).contains(&pool_len), InstantError::Revision);
    // Anchor writes just the variable-length prefix on exit. Clear unused
    // pool slots so a shorter listing does not retain stale addresses.
    let end = InstantListing::SPACE;
    data[end - 32 * (MAX_POOL - pool_len)..end].fill(0);
    data[end..end + 4].copy_from_slice(REVISION_TAG);
    data[end + 4..].copy_from_slice(&revision.to_le_bytes());
    Ok(())
}

#[cfg(any(feature = "devnet-program", feature = "mainnet-program"))]
pub fn edit_listing<'info>(
    ctx: Context<'_, '_, '_, 'info, ApproveInstant<'info>>,
    expected_revision: u32, wanted_number: u16, wanted_finish: u8, picks: u8,
    expires_at: i64, pool_len: u8,
) -> Result<()> {
    market::top_level()?;
    let accounts = ctx.accounts;
    check_admission(&accounts.market, &accounts.policy)?;
    market::check_new_business(&accounts.market)?;
    check_collection(&accounts.collection)?;
    let listing = &mut accounts.listing;
    let now = Clock::get()?.unix_timestamp;
    let record = listing.to_account_info();
    let next = edit_revision(&record.try_borrow_data()?, listing, expected_revision, now)?;
    let count = usize::from(pool_len);
    require!((1..=MAX_POOL).contains(&count) && count <= ctx.remaining_accounts.len()
        && ctx.remaining_accounts.iter().all(|asset| asset.is_writable), SwapError::Accounts);
    let (offered, removed) = ctx.remaining_accounts.split_at(count);
    let terms = InstantTerms {
        wanted_number, wanted_finish, picks, expires_at,
        pool: offered.iter().map(|asset| asset.key()).collect(),
    };
    check_terms(&terms, now)?;
    let old = &listing.terms.pool;
    check_edit_pool(old, &terms.pool, removed.iter().map(|asset| asset.key()))?;
    let maker = &accounts.maker;
    let collection = &accounts.collection;
    let delegate = PluginAuthority::Address { address: listing.key() };
    let core = &accounts.core_program;
    let system = &accounts.system_program;
    for asset in offered {
        let authority = check_asset(asset, asset.key(), maker.key(), collection.key())?;
        if old.contains(asset.key) {
            require!(authority.as_ref() == Some(&delegate), InstantError::Delegate);
        } else {
            require!(authority.is_none(), InstantError::Delegate);
        }
    }
    for asset in removed {
        if dropping_delegate(asset, maker.key(), collection.key(), &delegate)? {
            remove_delegate(core, asset, collection, maker, system)?;
        }
    }
    for asset in offered.iter().filter(|asset| !old.contains(asset.key)) {
        add_delegate(core, asset, collection, maker, system, listing.key())?;
        require!(check_asset(asset, asset.key(), maker.key(), collection.key())?.as_ref()
            == Some(&delegate), InstantError::Delegate);
    }
    store_revision(&record, maker, system, next, count)?;
    listing.terms = terms;
    listing.approved = (1u32 << count) - 1;
    listing.state = ACTIVE_EDITED;
    Ok(())
}

pub fn fill<'info>(
    ctx: Context<'_, '_, '_, 'info, FillInstant<'info>>,
    indices: Vec<u8>, finish: u8, proof: Vec<[u8; 32]>, revision: Option<u32>,
) -> Result<()> {
    market::top_level()?;
    check_admission(&ctx.accounts.market, &ctx.accounts.policy)?;
    let listing = &mut ctx.accounts.listing;
    let active = checked_listing(listing, revision)?;
    require!(listing.state == active, InstantError::State);
    require!(Clock::get()?.unix_timestamp < listing.terms.expires_at, InstantError::Expired);
    let maker = &ctx.accounts.maker;
    let taker = &ctx.accounts.taker;
    require!(taker.key() != maker.key(), SwapError::Owner);
    let picked = indices_mask(listing.terms.pool.len(), &indices, usize::from(listing.terms.picks), MAX_PICK)?;
    let (wanted, offered) = ctx.remaining_accounts.split_first().ok_or(SwapError::Accounts)?;
    let (offered, identity) = offered.split_at_checked(indices.len()).ok_or(SwapError::Accounts)?;
    let collection = &ctx.accounts.collection;
    check_collection(collection)?;
    require!(wanted.is_writable && !listing.terms.pool.contains(&wanted.key()), SwapError::Accounts);
    let clear_wanted_delegate = match check_asset(wanted, wanted.key(), taker.key(), collection.key())? {
        None => false,
        Some(PluginAuthority::Owner) => true,
        // Mainnet clients prepend release_ended_approval in this same transaction.
        // Never silently displace a live sale or an external delegate.
        Some(PluginAuthority::Address { .. }) if !cfg!(feature = "mainnet-program") => true,
        _ => return err!(SwapError::Plugins),
    };
    check_match(listing, collection.key(), wanted.key(), finish, &proof, ctx.accounts.policy.catalog_root, identity)?;

    let delegate = PluginAuthority::Address { address: listing.key() };
    for (asset, index) in offered.iter().zip(&indices) {
        require!(asset.is_writable, SwapError::Accounts);
        let key = listing.terms.pool[usize::from(*index)];
        require!(check_asset(asset, key, maker.key(), collection.key())? == Some(delegate.clone()),
            InstantError::Delegate);
    }
    listing.state = FILLED;
    listing.approved &= !picked;
    let core = &ctx.accounts.core_program;
    let system = &ctx.accounts.system_program;
    let nonce = listing.nonce.to_le_bytes();
    let seed: &[&[u8]] = &[LISTING_SEED, listing.maker.as_ref(), &nonce, &[ctx.bumps.listing]];
    // The taker signs as the current owner. Clear the temporary plugin inside
    // settlement so the recipient gets a clean card. Retain the old listing record.
    if clear_wanted_delegate {
        remove_delegate(core, wanted, collection, taker, system)?;
    }
    move_asset(core, wanted, collection, taker, taker, maker, system, &[])?;
    for asset in offered {
        move_asset(core, asset, collection, taker, &listing.to_account_info(), taker, system, &[seed])?;
        // Core resets the delegate on transfer. The new owner already signed this
        // transaction, so remove the plugin as that owner in the same settlement.
        remove_delegate(core, asset, collection, taker, system)?;
    }
    Ok(())
}

pub fn cancel(ctx: Context<CancelInstant>, revision: Option<u32>) -> Result<()> {
    market::top_level()?;
    let listing = &mut ctx.accounts.listing;
    let active = checked_listing(listing, revision)?;
    require!(listing.state == DRAFT || listing.state == active || listing.state == CANCELLED,
        InstantError::State);
    listing.state = CANCELLED;
    Ok(())
}

pub(crate) fn remove_delegate<'info>(
    core: &AccountInfo<'info>, asset: &AccountInfo<'info>, collection: &AccountInfo<'info>,
    owner: &AccountInfo<'info>, system: &AccountInfo<'info>,
) -> Result<()> {
    RemovePluginV1CpiBuilder::new(core)
        .asset(asset)
        .collection(Some(collection))
        .payer(owner)
        .authority(Some(owner))
        .system_program(system)
        .plugin_type(PluginType::TransferDelegate)
        .invoke()?;
    Ok(())
}

pub fn clear_transfer_marker(ctx: Context<ClearInstantTransferMarker>) -> Result<()> {
    market::top_level()?;
    let accounts = &ctx.accounts;
    check_collection(&accounts.collection)?;
    require!(check_asset(&accounts.asset, accounts.asset.key(), accounts.owner.key(), accounts.collection.key())?
        == Some(PluginAuthority::Owner), InstantError::Delegate);
    remove_delegate(&accounts.core_program, &accounts.asset, &accounts.collection,
        &accounts.owner, &accounts.system_program)
}

pub fn revoke<'info>(
    ctx: Context<'_, '_, '_, 'info, RevokeInstant<'info>>,
    indices: Vec<u8>, revision: Option<u32>,
) -> Result<()> {
    market::top_level()?;
    let listing = &mut ctx.accounts.listing;
    let active = checked_listing(listing, revision)?;
    let mask = indices_mask(listing.terms.pool.len(), &indices,
        ctx.remaining_accounts.len(), MAX_APPROVAL_BATCH)?;
    let collection = &ctx.accounts.collection;
    check_collection(collection)?;
    let maker = &ctx.accounts.maker;
    let delegate = PluginAuthority::Address { address: listing.key() };
    for (index, asset) in indices.iter().zip(ctx.remaining_accounts) {
        require!(asset.is_writable, SwapError::Accounts);
        let selected = listing.terms.pool[usize::from(*index)];
        match check_asset(asset, selected, maker.key(), collection.key())? {
            Some(authority) => {
                require!(authority == delegate, InstantError::Delegate);
                remove_delegate(&ctx.accounts.core_program, asset, collection,
                    maker, &ctx.accounts.system_program)?;
            },
            None => {},
        }
    }
    // The first revocation closes admission for all other cards in the pool.
    if listing.state == DRAFT || listing.state == active {
        listing.state = CANCELLED;
    }
    listing.approved &= !mask;
    Ok(())
}

#[error_code(offset = 6300)]
pub enum InstantError {
    #[msg("Instant listings are paused")]
    Paused,
    #[msg("Invalid pool or card selection")]
    Selection,
    #[msg("The requested card or finish could not be verified")]
    Catalog,
    #[msg("Listing expired or invalid deadline")]
    Expired,
    #[msg("This listing cannot perform that action")]
    State,
    #[msg("A card does not have the approval for this listing")]
    Delegate,
    #[msg("Pause listings for their maximum lifetime before changing the catalog")]
    CatalogRotation,
    #[msg("The listing changed. Review the latest terms.")]
    Revision,
}

#[cfg(test)]
mod test {
    use super::*;

    #[test]
    fn long_instant_terms_do_not_extend_direct_trades() {
        let now = 100;
        assert_eq!(MAX_LIFETIME, 7 * 86400);
        assert_eq!(MAX_INSTANT_LIFETIME, 184 * 86400);
        let mut terms = InstantTerms {
            wanted_number: 1, wanted_finish: 0, picks: 1,
            expires_at: now + MAX_INSTANT_LIFETIME, pool: vec![Pubkey::new_unique()],
        };
        check_terms(&terms, now).unwrap();
        terms.expires_at += 1;
        assert!(check_terms(&terms, now).is_err());
        terms.expires_at = now;
        assert!(check_terms(&terms, now).is_err());
    }

    #[test]
    fn root_rotation_waits_until_every_previous_listing_can_no_longer_fill() {
        assert!(!rotation_ready(true, 100, 100 + MAX_LIFETIME));
        assert!(!rotation_ready(false, 100, 100 + MAX_INSTANT_LIFETIME));
        assert!(!rotation_ready(true, 0, MAX_INSTANT_LIFETIME));
        assert!(!rotation_ready(true, 100, 99 + MAX_INSTANT_LIFETIME));
        assert!(rotation_ready(true, 100, 100 + MAX_INSTANT_LIFETIME));
    }

    #[test]
    fn delegate_registry_accepts_only_exact_supported_layouts() {
        let owner = Pubkey::new_unique();
        let delegate = PluginAuthority::Address { address: owner };
        let records = |kind: PluginType, offset: u64, count: u32, external: u32| {
            let mut bytes = vec![CoreKey::PluginHeaderV1 as u8];
            bytes.extend((PluginHeaderV1::LEN as u64 + 1).to_le_bytes());
            bytes.push(kind.clone() as u8);
            bytes.push(CoreKey::PluginRegistryV1 as u8);
            bytes.extend(count.to_le_bytes());
            RegistryRecord { plugin_type: kind, authority: delegate.clone(), offset }.serialize(&mut bytes).unwrap();
            bytes.extend(external.to_le_bytes());
            bytes
        };
        let decode = |bytes: Vec<u8>| read_delegate(&bytes, bytes.len());
        assert_eq!(decode(vec![]).unwrap(), None);
        let valid = records(PluginType::TransferDelegate, PluginHeaderV1::LEN as u64, 1, 0);
        assert_eq!(decode(valid.clone()).unwrap(), Some(delegate.clone()));
        for invalid in [
            records(PluginType::FreezeDelegate, PluginHeaderV1::LEN as u64, 1, 0),
            records(PluginType::TransferDelegate, 0, 1, 0),
            records(PluginType::TransferDelegate, PluginHeaderV1::LEN as u64, 2, 0),
            records(PluginType::TransferDelegate, PluginHeaderV1::LEN as u64, 1, 1),
        ] {
            assert!(decode(invalid).is_err());
        }
        let mut empty = vec![CoreKey::PluginHeaderV1 as u8];
        empty.extend((PluginHeaderV1::LEN as u64).to_le_bytes());
        empty.push(CoreKey::PluginRegistryV1 as u8);
        empty.extend([0; 8]);
        assert_eq!(decode(empty.clone()).unwrap(), None);
        empty.extend([0xaa; 32]);
        assert_eq!(decode(empty.clone()).unwrap(), None);
        empty.push(0);
        assert!(decode(empty).is_err());
    }

    fn terms(count: usize, picks: u8) -> InstantTerms {
        InstantTerms {
            wanted_number: 5, wanted_finish: 1, picks, expires_at: 10,
            pool: (0..count).map(|_| Pubkey::new_unique()).collect(),
        }
    }

    #[test]
    fn original_listings_retain_their_layout_and_lifecycle() {
        assert_eq!(InstantListing::SPACE, 741);
        let raw = [0u8; InstantListing::SPACE];
        for state in [DRAFT, ACTIVE, CANCELLED, FILLED] {
            assert_eq!(checked_state(&raw, state, None).unwrap(), ACTIVE);
            assert!(checked_state(&raw, state, Some(0)).is_err());
            assert!(checked_state(&raw, state, Some(1)).is_err());
        }
        assert!(checked_state(&raw, ACTIVE_EDITED, None).is_err());
        assert!(checked_state(&raw[..raw.len() - 1], ACTIVE, None).is_err());
    }

    #[cfg(any(feature = "devnet-program", feature = "mainnet-program"))]
    #[test]
    fn only_an_active_unexpired_listing_at_the_reviewed_revision_can_change() {
        let mut listing = InstantListing {
            maker: Pubkey::new_unique(), market: Pubkey::new_unique(), nonce: 11,
            approved: 3, state: ACTIVE, terms: terms(2, 1),
        };
        let legacy = [0u8; InstantListing::SPACE];
        assert_eq!(edit_revision(&legacy, &listing, 0, 1).unwrap(), 1);
        assert!(edit_revision(&legacy, &listing, 1, 1).is_err());
        assert!(edit_revision(&legacy, &listing, 0, 10).is_err());
        listing.approved = 1;
        assert!(edit_revision(&legacy, &listing, 0, 1).is_err());
        listing.approved = 3;
        let mut extended = [0u8; InstantListing::EDITED_SPACE];
        encode_revision(&mut extended, 31, 2).unwrap();
        for state in [DRAFT, ACTIVE, FILLED, CANCELLED] {
            listing.state = state;
            assert!(edit_revision(&extended, &listing, 31, 1).is_err());
        }
        listing.state = ACTIVE_EDITED;
        assert_eq!(edit_revision(&extended, &listing, 31, 1).unwrap(), 32);
        assert!(edit_revision(&extended, &listing, 30, 1).is_err());
        assert!(edit_revision(&extended, &listing, 0, 1).is_err());
        encode_revision(&mut extended, u32::MAX, 2).unwrap();
        assert!(edit_revision(&extended, &listing, u32::MAX, 1).is_err());
        assert!(checked_state(&extended, ACTIVE_EDITED, Some(u32::MAX)).is_ok());
    }

    #[cfg(any(feature = "devnet-program", feature = "mainnet-program"))]
    #[test]
    fn edited_record_keeps_its_revision_after_anchor_serialization_and_cleanup() {
        let mut raw = [0u8; InstantListing::EDITED_SPACE];
        assert_eq!(raw.len(), 749);
        for (size, revision, state) in [(20, 1, ACTIVE_EDITED), (1, 2, ACTIVE_EDITED),
                                        (1, 2, CANCELLED), (1, 2, FILLED)] {
            let listing = InstantListing {
                maker: Pubkey::new_unique(), market: Pubkey::new_unique(), nonce: 21,
                approved: (1u32 << size) - 1, state, terms: terms(size, 1),
            };
            encode_revision(&mut raw, revision, size).unwrap();
            listing.try_serialize(&mut &mut raw[..]).unwrap();
            assert_eq!(&raw[741..745], b"MWR1");
            assert_eq!(&raw[745..], &revision.to_le_bytes());
            assert!(raw[101 + size * 32..741].iter().all(|byte| *byte == 0));
            let decoded = InstantListing::try_deserialize(&mut &raw[..]).unwrap();
            assert_eq!(decoded.terms.pool, listing.terms.pool);
            assert!(checked_state(&raw, state, None).is_err());
            assert!(checked_state(&raw, state, Some(revision - 1)).is_err());
            assert_eq!(checked_state(&raw, state, Some(revision)).unwrap(), ACTIVE_EDITED);
        }
        assert!(checked_state(&raw[..748], FILLED, Some(2)).is_err());
        raw[741] = 0;
        assert!(checked_state(&raw, FILLED, Some(2)).is_err());
    }

    #[cfg(any(feature = "devnet-program", feature = "mainnet-program"))]
    #[test]
    fn edits_bind_changed_copies_and_allow_full_size_pools() {
        let pool = terms(20, 1).pool;
        let extra = terms(6, 1).pool;
        let mut updated = pool[5..].to_vec();
        updated.extend_from_slice(&extra[..5]);
        assert!(check_edit_pool(&pool, &pool, std::iter::empty()).is_ok());
        assert!(check_edit_pool(&pool, &updated, pool[..5].iter().copied()).is_ok());
        assert!(check_edit_pool(&pool, &updated, pool[..4].iter().copied()).is_err());
        assert!(check_edit_pool(&pool, &updated, pool[..5].iter().rev().copied()).is_err());
        assert!(check_edit_pool(&pool, &pool[6..], pool[..6].iter().copied()).is_err());
        assert!(check_edit_pool(&pool[..1], &extra, pool[..1].iter().copied()).is_err());
    }

    #[test]
    fn full_pool_and_pick_limits() {
        assert!(check_terms(&terms(20, 1), 1).is_ok());
        assert!(check_terms(&terms(20, MAX_PICK as u8), 1).is_ok());
        assert!(check_terms(&terms(21, 1), 1).is_err());
        assert!(check_terms(&terms(20, 0), 1).is_err());
        assert!(check_terms(&terms(20, MAX_PICK as u8 + 1), 1).is_err());
        assert!(check_terms(&terms(1, 2), 1).is_err());
        assert!(check_terms(&terms(1, 1), 10).is_err());
        let mut duplicate = terms(2, 1);
        duplicate.pool[1] = duplicate.pool[0];
        assert!(check_terms(&duplicate, 1).is_err());
    }

    #[test]
    fn selection_uses_exact_count_and_distinct_pool_positions() {
        assert_eq!(indices_mask(20, &[1, 19], 2, MAX_PICK).unwrap(), 524_290);
        assert!(indices_mask(20, &[1], 2, MAX_PICK).is_err());
        assert!(indices_mask(20, &[1, 1], 2, MAX_PICK).is_err());
        assert!(indices_mask(20, &[1, 20], 2, MAX_PICK).is_err());
    }

    #[test]
    fn catalog_proof_binds_market_collection_exact_asset_and_finish() {
        let market = Pubkey::new_unique();
        let collection = Pubkey::new_unique();
        let asset = Pubkey::new_unique();
        let listing = InstantListing {
            maker: Pubkey::new_unique(), market, approved: 0, nonce: 0, state: DRAFT,
            terms: terms(1, 1),
        };
        let leaf = catalog_leaf(market, collection, asset, 5, 1);
        let sibling = catalog_leaf(market, collection, Pubkey::new_unique(), 6, 2);
        let root = catalog_node(&leaf, &sibling);
        assert_eq!(check_match(&listing, collection, asset, 1, &[sibling], root, &[]).is_ok(),
            !cfg!(feature = "mainnet-program"));
        // Even a valid operator tree has no authority over the real collection.
        let forged = catalog_leaf(market, issuer::COLLECTION, asset, 5, 1);
        assert!(check_match(&listing, issuer::COLLECTION, asset, 1, &[], forged, &[]).is_err());
        assert!(check_match(&listing, collection, asset, 2, &[sibling], root, &[]).is_err());
        assert!(check_match(&listing, Pubkey::new_unique(), asset, 1, &[sibling], root, &[]).is_err());
        assert!(check_match(&listing, collection, Pubkey::new_unique(), 1, &[sibling], root, &[]).is_err());
        assert!(check_match(&listing, collection, asset, 1, &[], root, &[]).is_err());
    }
}
