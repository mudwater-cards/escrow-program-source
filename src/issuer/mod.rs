//! A completed issuer receipt authenticates identity once, independently of
//! the holder. The record grants no authority or user funds to its sponsor.
//! Transfers still check the live Core asset, collection, signer and terms.
use super::*;
mod verify;
mod release;
pub use release::*;
pub use verify::COLLECTION;

const SEED: &[u8] = b"pack_identity_v1";

#[derive(AnchorSerialize, AnchorDeserialize, Clone)]
pub struct PackProof {
    pub slot: u8,
    pub edition: u32,
    pub instance: u32,
    pub metadata: [u8; 32],
    pub media: [u8; 32],
    pub siblings: [[u8; 32]; 4],
}

#[account]
#[derive(Default, PartialEq, Eq)]
pub struct PackIdentity {
    pub asset: Pubkey,
    pub receipt: Pubkey,
    pub slot: u8,
    pub number: u16,
    pub finish: u8,
    pub instance: u32,
}

#[derive(Accounts)]
pub struct RegisterPackCard<'info> {
    #[account(mut)]
    pub sponsor: Signer<'info>,
    /// CHECK: The canonical loader-owned ProgramData PDA and release are checked below.
    #[account(owner = verify::LOADER, constraint = !program_data.executable)]
    pub program_data: UncheckedAccount<'info>,
    /// CHECK: Owner, canonical address, bump, completed state and commitment are verified.
    #[account(owner = verify::ISSUER, constraint = !receipt.executable)]
    pub receipt: UncheckedAccount<'info>,
    /// CHECK: The exact issuer-derived asset and collection membership are verified.
    #[account(owner = mpl_core::ID, constraint = !asset.executable)]
    pub asset: UncheckedAccount<'info>,
    /// CHECK: The issuer release binds a single collection. Check its live layout as well.
    #[account(address = COLLECTION, owner = mpl_core::ID, constraint = !collection.executable)]
    pub collection: UncheckedAccount<'info>,
    #[account(init_if_needed, payer = sponsor, seeds = [SEED, asset.key().as_ref()], bump,
        space = 8 + 32 + 32 + 1 + 2 + 1 + 4)]
    pub identity: Account<'info, PackIdentity>,
    pub system_program: Program<'info, System>,
}

pub fn register(ctx: Context<RegisterPackCard>, proof: PackProof) -> Result<()> {
    market::top_level()?;
    let approved_slot = release::approved_slot(ctx.remaining_accounts)?;
    let a = ctx.accounts;
    instant::check_collection(&a.collection)?;
    let data = a.asset.try_borrow_data()?;
    let (_, membership) = read_core_asset(&mut data.as_ref()).map_err(|_| SwapError::Asset)?;
    require!(membership == UpdateAuthority::Collection(COLLECTION), SwapError::Collection);
    let header = a.program_data.try_borrow_data()?;
    require!(header.len() > 45, InstantError::Catalog);
    let found = verify::identify_at(approved_slot,
        verify::Account { address: a.program_data.key(), owner: *a.program_data.owner, data: &header },
        verify::Account { address: a.receipt.key(), owner: *a.receipt.owner,
            data: &a.receipt.try_borrow_data()? },
        a.asset.key(), COLLECTION,
        &verify::Proof { slot: proof.slot, edition: proof.edition, instance: proof.instance,
            metadata: proof.metadata, media: proof.media, siblings: proof.siblings },
    ).ok_or(InstantError::Catalog)?;
    let verified = PackIdentity { asset: a.asset.key(), receipt: a.receipt.key(),
        slot: proof.slot, number: found.number, finish: found.finish, instance: found.instance };
    // A competing sponsor can win the creation race. Recheck the complete
    // receipt above, then accept only an exact match. Never overwrite a record.
    let info = a.identity.to_account_info();
    if info.try_borrow_data()?.iter().all(|b| *b == 0) {
        a.identity.set_inner(verified);
    } else {
        require!(info.try_borrow_data()?.starts_with(PackIdentity::DISCRIMINATOR)
            && *a.identity == verified, InstantError::Catalog);
    }
    Ok(())
}

pub fn matches(records: &[AccountInfo], asset: Pubkey, number: u16, finish: u8) -> Result<()> {
    let [record] = records else { return err!(InstantError::Catalog); };
    require_keys_eq!(*record.owner, crate::ID, InstantError::Catalog);
    // Register + use shares writable privilege across the transaction. The
    // canonical program-owned PDA is immutable and is never forwarded to Core.
    require!(!record.executable && !record.is_signer && record.data_len() == 80, InstantError::Catalog);
    require_keys_eq!(record.key(), Pubkey::find_program_address(&[SEED, asset.as_ref()], &crate::ID).0,
        InstantError::Catalog);
    let card = PackIdentity::try_deserialize(&mut record.try_borrow_data()?.as_ref())?;
    require!(card.asset == asset && card.number == number && card.finish == finish, InstantError::Catalog);
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn settlement_binds_the_exact_card_and_program_owned_record() {
        let asset = Pubkey::new_unique();
        let expected = Pubkey::find_program_address(&[SEED, asset.as_ref()], &crate::ID).0;
        let other = Pubkey::new_unique();
        let mut data = Vec::new();
        PackIdentity { asset, receipt: Pubkey::new_unique(), slot: 0, number: 65, finish: 3, instance: 1 }
            .try_serialize(&mut data).unwrap();
        let mut lamports = 1;
        let check = |address: &Pubkey, owner: &Pubkey, data: &mut [u8], balance: &mut u64| {
            let record = AccountInfo::new(address, false, false, balance, data, owner, false, 0);
            let accounts = &[record];
            assert!(matches(accounts, asset, 65, 1).is_err());
            assert!(matches(accounts, asset, 64, 3).is_err());
            assert!(matches(accounts, other, 65, 3).is_err());
            matches(accounts, asset, 65, 3).is_ok()
        };
        assert!(check(&expected, &crate::ID, &mut data, &mut lamports));
        assert!(!check(&expected, &other, &mut data, &mut lamports));
        assert!(!check(&other, &crate::ID, &mut data, &mut lamports));
        data[8] ^= 1;
        assert!(!check(&expected, &crate::ID, &mut data, &mut lamports));
    }
}
