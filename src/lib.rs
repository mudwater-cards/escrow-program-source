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
    source_code: "https://github.com/mudwater-cards/escrow-program"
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

// Program address reserved offline for the Mainnet release.
declare_id!("Cr4RMFXbbnRU85PUQtLuUJebD4cVUh5nPmN5YBq9PYsH");
pub const MAX_LIFETIME: i64 = 7 * 24 * 60 * 60;
mod market;
pub use market::*;

#[program]
pub mod mudwater_digital_swaps {
    use super::*;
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
    // Asset-level plugins can override the collection's rules.
    require!(bytes.is_empty(), SwapError::Plugins);
    require_keys_eq!(asset_owner, *owner, SwapError::Owner);
    require!(
        update_authority == UpdateAuthority::Collection(collection.key()),
        SwapError::Collection
    );
    verify_core_collection(&collection.try_borrow_data()?)
}
fn verify_core_collection(data: &[u8]) -> Result<()> {
    let mut bytes = data;
    require!(CoreKey::deserialize(&mut bytes).ok() == Some(CoreKey::CollectionV1), SwapError::Collection);
    Pubkey::deserialize(&mut bytes).map_err(|_| SwapError::Collection)?;
    read_core_strings(&mut bytes).map_err(|_| SwapError::Collection)?;
    u32::deserialize(&mut bytes).map_err(|_| SwapError::Collection)?;
    u32::deserialize(&mut bytes).map_err(|_| SwapError::Collection)?;
    if !bytes.is_empty() {
        verify_collection_royalties(data.len(), bytes)?;
    }
    Ok(())
}
fn verify_collection_royalties(account_len: usize, mut bytes: &[u8]) -> Result<()> {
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
    // Swaps use the reviewed amounts. Skip the advisory rate and validate the transfer rules below.
    u16::deserialize(&mut plugin).map_err(|_| SwapError::Plugins)?;
    require!(u32::deserialize(&mut plugin).ok() == Some(1), SwapError::Plugins);
    let creator = Creator::deserialize(&mut plugin).map_err(|_| SwapError::Plugins)?;
    require!(creator.percentage == 100, SwapError::Plugins);
    require!(plugin.len() == 1 && RuleSet::deserialize(&mut plugin).ok() == Some(RuleSet::None), SwapError::Plugins);
    Ok(())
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
