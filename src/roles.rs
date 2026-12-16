//! Mainnet activation checks. These accounts are only needed for enabling
//! business or changing roles. A pause, exit or legacy settlement must never
//! depend on a recovery signer or an available upgrade authority.
use super::*;

fn distinct(keys: &[Pubkey]) -> Result<()> {
    for (i, key) in keys.iter().enumerate() {
        require!(*key != Pubkey::default() && !keys[..i].contains(key), MarketError::DistinctAuthority);
    }
    Ok(())
}

#[cfg(feature = "mainnet-program")]
pub(crate) fn check(config: &MarketConfig, accounts: &[AccountInfo]) -> Result<()> {
    let [record, program_data] = accounts else { return err!(SwapError::Accounts) };
    require!(!record.executable && *record.owner == crate::ID && record.data_len() == 40, SwapError::Accounts);
    require_keys_eq!(record.key(), Pubkey::find_program_address(&[b"market_admin_recovery"], &crate::ID).0,
        MarketError::Authority);
    let recovery = MarketAdminRecovery::try_deserialize(&mut record.try_borrow_data()?.as_ref())?;
    check_loader(config, recovery.recovery, program_data)
}

pub(crate) fn check_loader(config: &MarketConfig, recovery: Pubkey, data: &AccountInfo) -> Result<()> {
    let loader = ProgramData::owner();
    require!(!data.executable && *data.owner == loader && data.data_len() >= 45, MarketError::Authority);
    require_keys_eq!(data.key(), Pubkey::find_program_address(&[crate::ID.as_ref()], &loader).0,
        MarketError::Authority);
    let header = ProgramData::try_deserialize(&mut data.try_borrow_data()?.as_ref())?;
    let upgrade = header.upgrade_authority_address.ok_or(MarketError::Authority)?;
    distinct(&[config.admin, config.treasury, recovery, upgrade])
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn every_pair_of_production_roles_must_be_distinct() {
        let keys: [Pubkey; 4] = core::array::from_fn(|_| Pubkey::new_unique());
        assert!(distinct(&keys).is_ok());
        for i in 0..4 {
            let mut other = keys;
            other[i] = Pubkey::default();
            assert!(distinct(&other).is_err());
            for j in 0..i {
                other[i] = other[j];
                assert!(distinct(&other).is_err());
            }
        }
    }
}
