//! One reviewed issuer release at a time. No mutable card data or extra
//! authority over existing identities, assets, payments or settlement.
use super::*;
const REVIEW_SEED: &[u8] = b"issuer_review_v1";

#[account]
pub struct IssuerReview {
    pub revision: u64,
    pub slot: u64,
    pub digest: [u8; 32],
}

#[derive(Accounts)]
pub struct ReviewIssuerRelease<'info> {
    #[account(mut)]
    pub admin: Signer<'info>,
    pub upgrade_authority: Signer<'info>,
    #[account(seeds = [b"market"], bump, has_one = admin)]
    pub config: Account<'info, MarketConfig>,
    #[account(seeds = [b"market_admin_recovery"], bump)]
    pub recovery_record: Account<'info, MarketAdminRecovery>,
    #[account(constraint = program.programdata_address()? == Some(program_data.key()) @ MarketError::Authority)]
    pub program: Program<'info, crate::program::MudwaterDigitalSwaps>,
    #[account(constraint = program_data.upgrade_authority_address == Some(upgrade_authority.key()) @ MarketError::Authority)]
    pub program_data: Account<'info, ProgramData>,
    /// CHECK: Canonical issuer ProgramData address, owner, tag, slot and bytes checked before admission.
    #[account(owner = verify::LOADER, constraint = !issuer_data.executable && !issuer_data.is_writable)]
    pub issuer_data: UncheckedAccount<'info>,
    #[account(init_if_needed, payer = admin, space = 8 + 8 + 8 + 32, seeds = [REVIEW_SEED], bump)]
    pub review: Account<'info, IssuerReview>,
    pub system_program: Program<'info, System>,
}

fn replacement(
    previous: &IssuerReview, expected_revision: u64, slot: u64, digest: [u8; 32],
    current: u64, issuer: verify::Account,
) -> Result<IssuerReview> {
    require!(previous.revision == expected_revision, InstantError::Catalog);
    let revision = expected_revision.checked_add(1).ok_or(InstantError::Catalog)?;
    // A zero pair withdraws only the additional release. Keep the revision
    // monotonic so an older signed approval cannot restore a withdrawn review.
    if slot == 0 {
        require!(digest == [0; 32] && previous.slot != 0, InstantError::Catalog);
    } else {
        require!(slot > verify::RELEASE_SLOT && slot < current && digest != [0; 32], InstantError::Catalog);
        require!(verify::loader_slot(issuer) == Some(slot) && issuer.data.len() > 45, InstantError::Catalog);
        // Hash the whole deployed allocation, including trailing padding,
        // once at review. Holders never pay for hashing the issuer ELF.
        require!(solana_sha256_hasher::hashv(&[&issuer.data[45..]]).to_bytes() == digest,
            InstantError::Catalog);
    }
    Ok(IssuerReview { revision, slot, digest })
}

pub fn review_release(
    ctx: Context<ReviewIssuerRelease>, expected_revision: u64, slot: u64, digest: [u8; 32],
) -> Result<()> {
    market::top_level()?;
    require!(ctx.remaining_accounts.is_empty(), SwapError::Accounts);
    let a = ctx.accounts;
    roles::check_loader(&a.config, a.recovery_record.recovery, &a.program_data.to_account_info())?;
    require_keys_eq!(a.issuer_data.key(), verify::issuer_data_address(), InstantError::Catalog);
    let data = a.issuer_data.try_borrow_data()?;
    let next = replacement(&a.review, expected_revision, slot, digest, Clock::get()?.slot,
        verify::Account { address: a.issuer_data.key(), owner: *a.issuer_data.owner, data: &data })?;
    a.review.set_inner(next);
    Ok(())
}

pub(super) fn approved_slot(accounts: &[AccountInfo]) -> Result<u64> {
    if accounts.is_empty() { return Ok(verify::RELEASE_SLOT); }
    let [record] = accounts else { return err!(SwapError::Accounts); };
    require!(!record.executable && !record.is_signer && !record.is_writable
        && record.data_len() == 56 && *record.owner == crate::ID, InstantError::Catalog);
    require_keys_eq!(record.key(), Pubkey::find_program_address(&[REVIEW_SEED], &crate::ID).0,
        InstantError::Catalog);
    let approval = IssuerReview::try_deserialize(&mut record.try_borrow_data()?.as_ref())?;
    require!(approval.revision > 0 && approval.slot > verify::RELEASE_SLOT
        && approval.digest != [0; 32], InstantError::Catalog);
    Ok(approval.slot)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn one_exact_deployment_with_monotonic_withdrawal() {
        let slot = verify::RELEASE_SLOT + 1;
        let mut data = vec![0; 49];
        data[..4].copy_from_slice(&3u32.to_le_bytes());
        data[4..12].copy_from_slice(&slot.to_le_bytes());
        data[45..].copy_from_slice(&[2,3,4,0]);
        let issuer = verify::Account { address: verify::issuer_data_address(), owner: verify::LOADER, data: &data };
        let digest = solana_sha256_hasher::hashv(&[&data[45..]]).to_bytes();
        let old = IssuerReview { revision: 0, slot: 0, digest: [0; 32] };
        for (revision, candidate, hash, now) in [(1, slot, digest, slot+1), (0,slot+1,digest,slot+2),
            (0,slot,[1;32],slot+1), (0,slot,digest,slot), (0,0,digest,slot+1)] {
            assert!(replacement(&old,revision,candidate,hash,now,issuer).is_err());
        }
        let approved = replacement(&old,0,slot,digest,slot+1,issuer).unwrap();
        let removed = replacement(&approved,1,0,[0;32],slot+2,issuer).unwrap();
        assert_eq!((removed.revision,removed.slot),(2,0));
        assert!(replacement(&removed,0,slot,digest,slot+3,issuer).is_err());
        assert!(replacement(&removed,2,slot,digest,slot+3,verify::Account { owner: crate::ID, ..issuer }).is_err());
    }
}


#[cfg(test)]
mod record_tests {
    use super::*;

    #[test]
    fn only_the_markets_read_only_review_selects_a_new_release() {
        let slot = verify::RELEASE_SLOT + 16;
        let pda = Pubkey::find_program_address(&[REVIEW_SEED], &crate::ID).0;
        let other = Pubkey::new_unique();
        let record = IssuerReview { revision: 1, slot, digest: [4; 32] };
        let mut data = Vec::new();
        record.try_serialize(&mut data).unwrap();
        let read = |address: &Pubkey, owner: &Pubkey, writable, bytes: &mut [u8]| {
            let mut rent = 1;
            let info = AccountInfo::new(address, false, writable, &mut rent, bytes, owner, false, 0);
            approved_slot(&[info])
        };
        assert_eq!(approved_slot(&[]).unwrap(),verify::RELEASE_SLOT);
        assert_eq!(read(&pda, &crate::ID, false, &mut data).unwrap(),slot);
        assert!(read(&pda, &other, false, &mut data).is_err());
        assert!(read(&other, &crate::ID, false, &mut data).is_err());
        assert!(read(&pda, &crate::ID, true, &mut data).is_err());
        data[16..].fill(0);
        assert!(read(&pda, &crate::ID, false, &mut data).is_err());
    }
}
