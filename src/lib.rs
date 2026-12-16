//! Anchor entry point for Mudwater’s digital card escrow.
//! The public instructions delegate custody and market rules to market.rs.

#![allow(unexpected_cfgs)]

#[cfg(not(feature = "no-entrypoint"))]
solana_security_txt::security_txt! {
    name: "Mudwater Cards escrow",
    project_url: "https://mudwater.cards",
    contacts: "link:https://x.com/messages/compose?recipient_id=1411454229474996225",
    policy: "Please report security issues privately to @santi_ on X. Include the affected program address and a description of the issue.",
    preferred_languages: "en",
    source_code: "https://github.com/mudwater-cards/escrow-program-source"
}

use anchor_lang::prelude::*;
use anchor_lang::system_program::{transfer, Transfer};
use mpl_core::{
    instructions::TransferV1CpiBuilder,
    types::{Key as CoreKey, UpdateAuthority},
};
use mpl_core::{
    accounts::PluginHeaderV1,
    types::{Creator, PluginAuthority, PluginType, RegistryRecord, RuleSet},
};

#[cfg(all(feature = "devnet-program", feature = "mainnet-program"))]
compile_error!("Select only one deployed program identity.");
#[cfg(feature = "devnet-program")]
declare_id!("B94WGtmdfeF919E4DpfuEjxqfSikKCtWQdWmP4APy385");
#[cfg(feature = "mainnet-program")]
declare_id!("Cr4RMFXbbnRU85PUQtLuUJebD4cVUh5nPmN5YBq9PYsH");
#[cfg(not(any(feature = "devnet-program", feature = "mainnet-program")))]
declare_id!("8awmATDZgvMtZE4BijtWwJhkLrg3x6NTEY8JU5rdZYHb");
pub const MAX_LIFETIME: i64 = 7 * 24 * 60 * 60;
#[cfg(any(feature = "devnet-program", feature = "mainnet-program"))]
mod sale;
mod issuer;
pub use issuer::*;
#[cfg(any(feature = "devnet-program", feature = "mainnet-program"))]
mod cleanup;
#[cfg(any(feature = "devnet-program", feature = "mainnet-program"))]
pub use cleanup::*;
mod roles;
mod market;
mod instant;
#[cfg(feature = "devnet-program")]
mod devnet_mint;
#[cfg(feature = "devnet-program")]
pub use devnet_mint::*;
#[cfg(any(feature = "devnet-program", feature = "mainnet-program"))]
pub use sale::*;
pub use instant::*;
pub use market::*;

#[program]
pub mod mudwater_digital_swaps {
    use super::*;
    #[cfg(any(feature = "devnet-program", feature = "mainnet-program"))]
    pub fn initialize_sale_policy(ctx: Context<InitializeSalePolicy>) -> Result<()> {
        sale::initialize_sales(ctx)
    }
    #[cfg(any(feature = "devnet-program", feature = "mainnet-program"))]
    pub fn configure_sale_policy(ctx: Context<ConfigureSalePolicy>, expected_version: u64, fee_bps: u16, paused: bool) -> Result<()> {
        sale::configure_sales(ctx, expected_version, fee_bps, paused)
    }
    #[cfg(any(feature = "devnet-program", feature = "mainnet-program"))]
    pub fn list_sale(ctx: Context<ListSale>, nonce: u64, terms: SaleTerms, proof: Vec<[u8; 32]>) -> Result<()> {
        // Stale clients cannot create new buyer-paid listings. Reject without
        // reinterpreting their old signatures as approval of lower proceeds.
        let _ = (ctx, nonce, terms, proof);
        err!(sale::SaleError::Changed)
    }
    #[cfg(any(feature = "devnet-program", feature = "mainnet-program"))]
    pub fn list_sale_inclusive(ctx: Context<ListSale>, nonce: u64, terms: SaleTerms, proof: Vec<[u8; 32]>) -> Result<()> {
        sale::list(ctx, nonce, terms, proof)
    }
    #[cfg(any(feature = "devnet-program", feature = "mainnet-program"))]
    pub fn edit_sale(ctx: Context<EditSale>, expected_revision: u64, terms: SaleTerms) -> Result<()> {
        sale::revise_sale(ctx, expected_revision, terms, sale::Pricing::Legacy)
    }
    #[cfg(any(feature = "devnet-program", feature = "mainnet-program"))]
    pub fn edit_sale_inclusive(ctx: Context<EditSale>, expected_revision: u64, terms: SaleTerms) -> Result<()> {
        sale::revise_sale(ctx, expected_revision, terms, sale::Pricing::Included)
    }
    #[cfg(any(feature = "devnet-program", feature = "mainnet-program"))]
    pub fn buy_sale(ctx: Context<BuySale>, expected_revision: u64, terms: SaleTerms, tip: u64) -> Result<()> {
        sale::buy(ctx, expected_revision, terms, tip, sale::Pricing::Legacy)
    }
    #[cfg(any(feature = "devnet-program", feature = "mainnet-program"))]
    pub fn buy_sale_inclusive(ctx: Context<BuySale>, expected_revision: u64, terms: SaleTerms, tip: u64) -> Result<()> {
        sale::buy(ctx, expected_revision, terms, tip, sale::Pricing::Included)
    }
    #[cfg(any(feature = "devnet-program", feature = "mainnet-program"))]
    pub fn cancel_sale(ctx: Context<CancelSale>, expected_revision: u64, cleanup: bool) -> Result<()> {
        sale::cancel_offer(ctx, expected_revision, cleanup)
    }
    // Create the singleton market after the loader upgrade authority and admin approve.
    pub fn initialize_market(ctx: Context<InitializeMarket>, presets: [u64; 3], max_tip: u64) -> Result<()> {
        market::initialize_market_config(ctx, presets, max_tip)
    }
    // Apply the signing admin’s settings update at the expected market revision.
    pub fn configure_market(ctx: Context<ConfigureMarket>, presets: [u64; 3], max_tip: u64, paused: bool, expected_version: u64) -> Result<()> {
        market::apply_market_settings(ctx, presets, max_tip, paused, expected_version)
    }
    // Let the current admin register a distinct recovery wallet that also signs.
    // Register a signing recovery authority for future admin handoff.
    pub fn register_market_recovery(ctx: Context<RegisterMarketRecovery>, expected_version: u64) -> Result<()> {
        // Create the recovery record alongside the existing market.
        market::register_recovery(ctx, expected_version)
    }
    // Let the current admin and recovery wallet jointly change the backup.
    // Replace the recovery authority with approval from all required signers.
    pub fn replace_market_recovery(ctx: Context<ReplaceMarketRecovery>, expected_version: u64) -> Result<()> {
        // Confirm the new signer and update the recovery record.
        market::replace_recovery(ctx, expected_version)
    }
    // Hand control to a signing replacement on approval by the admin or recovery wallet.
    // Transfer market administration to a signing replacement.
    pub fn rotate_market_admin(ctx: Context<RotateMarketAdmin>, expected_version: u64) -> Result<()> {
        // Store the new admin and invalidate stale settings approvals.
        market::rotate_admin(ctx, expected_version)
    }
    // Validate a new offer and deposit the sender’s assets in escrow.
    pub fn create_offer<'info>(ctx: Context<'_, '_, '_, 'info, OpenOffer<'info>>, nonce: u64, terms: TradeTerms) -> Result<()> {
        market::open_offer(ctx, nonce, terms)
    }
    // Settle the open offer for its designated recipient.
    pub fn accept_offer<'info>(ctx: Context<'_, '_, '_, 'info, AcceptOffer<'info>>, tip: u64) -> Result<()> {
        market::settle_offer(ctx, tip)
    }
    // Return escrow after withdrawal, rejection, or expiry.
    pub fn return_offer<'info>(ctx: Context<'_, '_, '_, 'info, ReturnOffer<'info>>, outcome: u8) -> Result<()> {
        market::return_assets(ctx, outcome)
    }
    #[cfg(feature = "devnet-program")]
    pub fn mint_devnet_card(ctx: Context<MintDevnetCard>, nonce: [u8; 32], number: u16, finish: u8) -> Result<()> {
        devnet_mint::issue(ctx, nonce, number, finish)
    }

    pub fn initialize_instant(ctx: Context<InitializeInstant>, catalog_root: [u8; 32]) -> Result<()> {
        instant::initialize(ctx, catalog_root)
    }

    pub fn configure_instant(ctx: Context<ConfigureInstant>, paused: bool) -> Result<()> {
        instant::configure(ctx, paused)
    }

    pub fn stage_instant_catalog(ctx: Context<StageInstantCatalog>, expected_root: [u8; 32]) -> Result<()> {
        instant::stage_catalog(ctx, expected_root)
    }

    pub fn rotate_instant_catalog(
        ctx: Context<ConfigureInstant>, expected_root: [u8; 32], new_root: [u8; 32],
    ) -> Result<()> {
        instant::rotate_catalog(ctx, expected_root, new_root)
    }

    pub fn open_instant(ctx: Context<OpenInstant>, nonce: u64, terms: InstantTerms) -> Result<()> {
        instant::open(ctx, nonce, terms)
    }

    pub fn approve_instant<'info>(
        ctx: Context<'_, '_, '_, 'info, ApproveInstant<'info>>, indices: Vec<u8>,
    ) -> Result<()> {
        instant::approve(ctx, indices)
    }

    pub fn activate_instant<'info>(ctx: Context<'_, '_, '_, 'info, ApproveInstant<'info>>) -> Result<()> {
        instant::activate(ctx)
    }

    pub fn fill_instant<'info>(
        ctx: Context<'_, '_, '_, 'info, FillInstant<'info>>,
        indices: Vec<u8>, finish: u8, proof: Vec<[u8; 32]>,
    ) -> Result<()> {
        instant::fill(ctx, indices, finish, proof, None)
    }

    pub fn cancel_instant(ctx: Context<CancelInstant>) -> Result<()> {
        instant::cancel(ctx, None)
    }

    pub fn revoke_instant<'info>(
        ctx: Context<'_, '_, '_, 'info, RevokeInstant<'info>>, indices: Vec<u8>,
    ) -> Result<()> {
        instant::revoke(ctx, indices, None)
    }

    #[cfg(any(feature = "devnet-program", feature = "mainnet-program"))]
    pub fn edit_instant<'info>(
        ctx: Context<'_, '_, '_, 'info, ApproveInstant<'info>>,
        expected_revision: u32, wanted_number: u16, wanted_finish: u8,
        picks: u8, expires_at: i64, pool_len: u8,
    ) -> Result<()> {
        instant::edit_listing(ctx, expected_revision, wanted_number, wanted_finish, picks, expires_at, pool_len)
    }

    #[cfg(any(feature = "devnet-program", feature = "mainnet-program"))]
    pub fn fill_edited_instant<'info>(
        ctx: Context<'_, '_, '_, 'info, FillInstant<'info>>,
        expected_revision: u32, indices: Vec<u8>, finish: u8, proof: Vec<[u8; 32]>,
    ) -> Result<()> {
        instant::fill(ctx, indices, finish, proof, Some(expected_revision))
    }

    #[cfg(any(feature = "devnet-program", feature = "mainnet-program"))]
    pub fn cancel_edited_instant(ctx: Context<CancelInstant>, expected_revision: u32) -> Result<()> {
        instant::cancel(ctx, Some(expected_revision))
    }

    #[cfg(any(feature = "devnet-program", feature = "mainnet-program"))]
    pub fn revoke_edited_instant<'info>(
        ctx: Context<'_, '_, '_, 'info, RevokeInstant<'info>>,
        expected_revision: u32, indices: Vec<u8>,
    ) -> Result<()> {
        instant::revoke(ctx, indices, Some(expected_revision))
    }

    pub fn clear_instant_transfer_marker(ctx: Context<ClearInstantTransferMarker>) -> Result<()> {
        instant::clear_transfer_marker(ctx)
    }

    pub fn review_issuer_release(
        ctx: Context<ReviewIssuerRelease>, expected_revision: u64, slot: u64, digest: [u8; 32],
    ) -> Result<()> {
        issuer::review_release(ctx, expected_revision, slot, digest)
    }

    pub fn register_pack_card(ctx: Context<RegisterPackCard>, proof: PackProof) -> Result<()> {
        issuer::register(ctx, proof)
    }

    pub fn configure_admissions(ctx: Context<ConfigureAdmissions>, expected_version: u64, stopped: bool) -> Result<()> {
        market::set_admissions(ctx, expected_version, stopped)
    }

    #[cfg(any(feature = "devnet-program", feature = "mainnet-program"))]
    pub fn release_ended_approval(ctx: Context<ReleaseEndedApproval>) -> Result<()> {
        cleanup::release(ctx)
    }

    // Create the signing wallet’s offer counter.
    pub fn initialize_trader(ctx: Context<InitializeTrader>) -> Result<()> {
        market::top_level()?;
        ctx.accounts.trader.maker = ctx.accounts.maker.key();
        ctx.accounts.trader.next_nonce = 0;
        Ok(())
    }
}

#[derive(AnchorSerialize, AnchorDeserialize, Clone, Debug, PartialEq)]
pub struct AssetSpec {
    pub asset: Pubkey,
    pub kind: u8,
}
// No movement occurs on the requested leg until the holder signs and
// settle_offer verifies a clean card. Preserve all strict legacy checks.
fn verify_request(spec: &AssetSpec, asset: &AccountInfo, collection: &AccountInfo,
    owner: &Pubkey, allowed: Pubkey) -> Result<()> {
    if !cfg!(feature = "devnet-program") {
        return verify_asset(spec, asset, collection, owner, &[allowed]);
    }
    require!(spec.kind == 0 && asset.is_writable && collection.is_writable
        && !collection.executable, SwapError::Accounts);
    require_keys_eq!(collection.key(), allowed, SwapError::Collection);
    instant::check_collection(collection)?;
    let authority = instant::check_asset(asset, spec.asset, *owner, allowed)?;
    require!(matches!(authority, None | Some(PluginAuthority::Owner | PluginAuthority::Address { .. })),
        SwapError::Plugins);
    Ok(())
}
fn verify_asset(
    spec: &AssetSpec,
    asset: &AccountInfo,
    collection: &AccountInfo,
    owner: &Pubkey,
    allowed: &[Pubkey; 1],
) -> Result<()> {
    require!(spec.kind == 0, SwapError::Asset);
    require_keys_eq!(asset.key(), spec.asset, SwapError::Asset);
    require_keys_eq!(*asset.owner, mpl_core::ID, SwapError::Asset);
    require_keys_eq!(*collection.owner, mpl_core::ID, SwapError::Collection);
    require_keys_eq!(
        collection.key(),
        allowed[spec.kind as usize],
        SwapError::Collection
    );
    require!(
        !asset.executable && !collection.executable && asset.is_writable && collection.is_writable,
        SwapError::Accounts
    );
    let data = asset.try_borrow_data()?;
    let mut bytes: &[u8] = &data;
    let (asset_owner, update_authority) = read_core_asset(&mut bytes).map_err(|_| SwapError::Asset)?;
    // Core retains an empty registry after removing the final plugin.
    // Any active account plugin or external adapter remains unsupported.
    if let Some((plugin, mut registry)) = asset_plugin_registry(bytes, data.len())? {
        require!(plugin.is_empty() && empty_registry(&mut registry), SwapError::Plugins);
    }
    require_keys_eq!(asset_owner, *owner, SwapError::Owner);
    require!(
        update_authority == UpdateAuthority::Collection(collection.key()),
        SwapError::Collection
    );
    verify_core_collection(&collection.try_borrow_data()?)
}
fn asset_plugin_registry(bytes: &[u8], data_len: usize) -> Result<Option<(&[u8], &[u8])>> {
    if bytes.is_empty() {
        return Ok(None);
    }
    let mut bytes = bytes;
    let header = PluginHeaderV1::deserialize(&mut bytes).map_err(|_| SwapError::Plugins)?;
    require!(header.key == CoreKey::PluginHeaderV1, SwapError::Plugins);
    let registry = usize::try_from(header.plugin_registry_offset).map_err(|_| SwapError::Plugins)?;
    let offset = registry.checked_sub(data_len - bytes.len()).ok_or(SwapError::Plugins)?;
    let (plugins, mut registry) = bytes.split_at_checked(offset).ok_or(SwapError::Plugins)?;
    require!(CoreKey::deserialize(&mut registry).ok() == Some(CoreKey::PluginRegistryV1), SwapError::Plugins);
    Ok(Some((plugins, registry)))
}
fn empty_registry(registry: &mut &[u8]) -> bool {
    u32::deserialize(registry).ok() == Some(0)
        && u32::deserialize(registry).ok() == Some(0)
        && supported_registry_padding(registry)
}
fn supported_registry_padding(bytes: &[u8]) -> bool {
    // Core may retain one previous Address authority's 32 bytes after an
    // owner-managed plugin is reset. These are outside both parsed vectors.
    bytes.is_empty() || bytes.len() == 32
}
fn verify_core_collection(data: &[u8]) -> Result<()> {
    // Existing exchanges validate the same layout without pricing a sale.
    collection_royalties(data).map(|_| ())
}
fn collection_royalties(data: &[u8]) -> Result<Option<(Pubkey, u16)>> {
    let mut bytes = data;
    require!(CoreKey::deserialize(&mut bytes).ok() == Some(CoreKey::CollectionV1), SwapError::Collection);
    Pubkey::deserialize(&mut bytes).map_err(|_| SwapError::Collection)?;
    read_core_strings(&mut bytes).map_err(|_| SwapError::Collection)?;
    u32::deserialize(&mut bytes).map_err(|_| SwapError::Collection)?;
    u32::deserialize(&mut bytes).map_err(|_| SwapError::Collection)?;
    if bytes.is_empty() { return Ok(None); }
    verify_collection_royalties(data.len(), bytes).map(Some)
}
fn verify_collection_royalties(account_len: usize, mut bytes: &[u8]) -> Result<(Pubkey, u16)> {
    // Admit Mudwater's collection-level metadata. Core's unrestricted rule adds no royalty payment.
    let header = PluginHeaderV1::deserialize(&mut bytes).map_err(|_| SwapError::Plugins)?;
    require!(header.key == CoreKey::PluginHeaderV1, SwapError::Plugins);
    let plugin_offset = account_len - bytes.len();
    let registry_offset = usize::try_from(header.plugin_registry_offset).map_err(|_| SwapError::Plugins)?;
    let plugin_len = registry_offset.checked_sub(plugin_offset).ok_or(SwapError::Plugins)?;
    let (mut plugin, mut registry) = bytes.split_at_checked(plugin_len).ok_or(SwapError::Plugins)?;

    // Check counts before reading entries so account data never drives a vector allocation.
    require!(CoreKey::deserialize(&mut registry).ok() == Some(CoreKey::PluginRegistryV1), SwapError::Plugins);
    require!(u32::deserialize(&mut registry).ok() == Some(1), SwapError::Plugins);
    let record = RegistryRecord::deserialize(&mut registry).map_err(|_| SwapError::Plugins)?;
    require!(
        record.plugin_type == PluginType::Royalties && record.authority == PluginAuthority::UpdateAuthority
            && record.offset == plugin_offset as u64,
        SwapError::Plugins
    );
    require!(u32::deserialize(&mut registry).ok() == Some(0) && registry.is_empty(), SwapError::Plugins);

    require!(PluginType::deserialize(&mut plugin).ok() == Some(PluginType::Royalties), SwapError::Plugins);
    let rate = u16::deserialize(&mut plugin).map_err(|_| SwapError::Plugins)?;
    require!(u32::deserialize(&mut plugin).ok() == Some(1), SwapError::Plugins);
    let creator = Creator::deserialize(&mut plugin).map_err(|_| SwapError::Plugins)?;
    require!(creator.percentage == 100, SwapError::Plugins);
    require!(plugin.len() == 1 && RuleSet::deserialize(&mut plugin).ok() == Some(RuleSet::None), SwapError::Plugins);
    Ok((creator.address, rate))
}
fn read_core_asset(bytes: &mut &[u8]) -> std::io::Result<(Pubkey, UpdateAuthority)> {
    if CoreKey::deserialize(bytes)? != CoreKey::AssetV1 {
        return Err(std::io::ErrorKind::InvalidData.into());
    }
    let owner = Pubkey::deserialize(bytes)?;
    let update_authority = UpdateAuthority::deserialize(bytes)?;
    read_core_strings(bytes)?;
    Option::<u64>::deserialize(bytes)?;
    Ok((owner, update_authority))
}
fn read_core_strings(bytes: &mut &[u8]) -> std::io::Result<()> {
    // Names and URIs are validated in place. Custody never needs an allocated copy.
    for _ in 0..2 {
        let length = u32::deserialize(bytes)? as usize;
        let (value, rest) = bytes.split_at_checked(length).ok_or(std::io::ErrorKind::UnexpectedEof)?;
        std::str::from_utf8(value).map_err(|_| std::io::ErrorKind::InvalidData)?;
        *bytes = rest;
    }
    Ok(())
}
#[cfg(test)]
mod core_layout_tests {
    use super::*;
    use mpl_core::{
        accounts::{BaseCollectionV1, PluginRegistryV1},
        types::{Plugin, Royalties},
    };

    #[test]
    fn rejects_untrusted_core_string_lengths_and_invalid_utf8() {
        for malformed in [&[255, 255, 255, 255][..], &[1, 0, 0, 0, 255][..]] {
            let mut input = malformed;
            assert!(read_core_strings(&mut input).is_err());
        }
        let mut input = &[1, 0, 0, 0, b'a', 0, 0, 0, 0, 99][..];
        assert!(read_core_strings(&mut input).is_ok());
        assert_eq!(input, &[99]);
    }

    fn royalty_collection(royalties: Royalties, authority: PluginAuthority) -> Vec<u8> {
        let mut account = BaseCollectionV1 {
            key: CoreKey::CollectionV1,
            update_authority: Pubkey::new_unique(),
            name: "Mudwater test cards".into(),
            uri: "https://example.com/test-collection".into(),
            num_minted: 5,
            current_size: 5,
        }.try_to_vec().unwrap();
        let plugin = Plugin::Royalties(royalties).try_to_vec().unwrap();
        let offset = (account.len() + PluginHeaderV1::LEN) as u64;
        PluginHeaderV1 {
            key: CoreKey::PluginHeaderV1,
            plugin_registry_offset: offset + plugin.len() as u64,
        }.serialize(&mut account).unwrap();
        account.extend_from_slice(&plugin);
        PluginRegistryV1 {
            key: CoreKey::PluginRegistryV1,
            registry: vec![RegistryRecord { plugin_type: PluginType::Royalties, authority, offset }],
            external_registry: vec![],
        }.serialize(&mut account).unwrap();
        account
    }

    fn mudwater_royalties() -> Royalties {
        Royalties {
            basis_points: 500,
            creators: vec![Creator { address: Pubkey::new_unique(), percentage: 100 }],
            rule_set: RuleSet::None,
        }
    }

    #[test]
    fn reads_only_the_validated_collection_recipient_and_rate() {
        let royalties = mudwater_royalties();
        let expected = (royalties.creators[0].address, royalties.basis_points);
        let bytes = royalty_collection(royalties, PluginAuthority::UpdateAuthority);
        assert_eq!(collection_royalties(&bytes).unwrap(), Some(expected));
        let mut plain = &bytes[..];
        BaseCollectionV1::deserialize(&mut plain).unwrap();
        let boundary = bytes.len() - plain.len();
        assert_eq!(collection_royalties(&bytes[..boundary]).unwrap(), None);
        assert!(collection_royalties(&bytes[..boundary + 1]).is_err());
    }

    #[test]
    fn accepts_the_mudwater_royalty_layout_at_different_rates() {
        for basis_points in [0, 400, 500, 1_000, 10_000] {
            let mut royalties = mudwater_royalties();
            royalties.basis_points = basis_points;
            let fixture = royalty_collection(royalties, PluginAuthority::UpdateAuthority);
            assert!(verify_core_collection(&fixture).is_ok());
        }
    }

    #[test]
    fn rejects_different_royalty_rules_and_authority() {
        let mut changed_rule = mudwater_royalties();
        changed_rule.rule_set = RuleSet::ProgramAllowList(vec![Pubkey::new_unique()]);
        let mut changed_split = mudwater_royalties();
        changed_split.creators[0].percentage = 50;
        changed_split.creators.push(Creator { address: Pubkey::new_unique(), percentage: 50 });
        for royalties in [changed_rule, changed_split] {
            let fixture = royalty_collection(royalties, PluginAuthority::UpdateAuthority);
            assert!(verify_core_collection(&fixture).is_err());
        }
        let fixture = royalty_collection(mudwater_royalties(), PluginAuthority::None);
        assert!(verify_core_collection(&fixture).is_err());
    }

    #[test]
    fn rejects_invalid_plugin_offsets_external_entries_and_trailing_data() {
        let fixture = royalty_collection(mudwater_royalties(), PluginAuthority::UpdateAuthority);
        let mut remainder = fixture.as_slice();
        BaseCollectionV1::deserialize(&mut remainder).unwrap();
        let header_offset = fixture.len() - remainder.len();
        let mut bad_offset = fixture.clone();
        bad_offset[header_offset + 1..header_offset + PluginHeaderV1::LEN].fill(255);
        assert!(verify_core_collection(&bad_offset).is_err());
        let mut external_entry = fixture.clone();
        let external_count = external_entry.len() - 4;
        external_entry[external_count] = 1;
        assert!(verify_core_collection(&external_entry).is_err());
        let mut trailing_data = fixture.clone();
        trailing_data.push(0);
        assert!(verify_core_collection(&trailing_data).is_err());
        assert!(verify_core_collection(&fixture[..fixture.len() - 1]).is_err());
    }
}
// Transfer custody through Metaplex Core, using PDA signer seeds when supplied.
fn move_asset<'info>(
    core: &AccountInfo<'info>,
    asset: &AccountInfo<'info>,
    collection: &AccountInfo<'info>,
    payer: &AccountInfo<'info>,
    authority: &AccountInfo<'info>,
    recipient: &AccountInfo<'info>,
    system: &AccountInfo<'info>,
    seeds: &[&[&[u8]]],
) -> Result<()> {
    TransferV1CpiBuilder::new(core)
        .asset(asset)
        .collection(Some(collection))
        .payer(payer)
        .authority(Some(authority))
        .new_owner(recipient)
        .system_program(Some(system))
        .invoke_signed(seeds)?;
    Ok(())
}
#[account]
pub struct Trader {
    pub maker: Pubkey,
    pub next_nonce: u64,
}
#[derive(Accounts)]
pub struct InitializeTrader<'info> {
    #[account(mut)]
    pub maker: Signer<'info>,
    #[account(init, payer = maker, space = 8 + 32 + 8, seeds = [b"trader", maker.key().as_ref()], bump)]
    pub trader: Account<'info, Trader>,
    pub system_program: Program<'info, System>,
}
#[error_code]
pub enum SwapError {
    #[msg("Invalid fee or changed quote")]
    Fee,
    #[msg("Collection not supported")]
    Collection,
    #[msg("Arithmetic limit")]
    Overflow,
    #[msg("New swaps are paused")]
    Paused,
    #[msg("Invalid or reused offer nonce")]
    Replay,
    #[msg("Invalid accounts")]
    Accounts,
    #[msg("Offer expired or invalid expiry")]
    Expired,
    #[msg("Invalid asset")]
    Asset,
    #[msg("Invalid owner")]
    Owner,
    #[msg("Bundle exceeds the tested limit")]
    Bundle,
    #[msg("Duplicate asset")]
    Duplicate,
    #[msg("This asset configuration is not supported")]
    Plugins,
}
