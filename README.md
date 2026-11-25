# Mudwater Cards escrow

The Solana mainnet program address is `Cr4RMFXbbnRU85PUQtLuUJebD4cVUh5nPmN5YBq9PYsH`. The program lets collectors offer cards on fixed terms, settle an accepted offer, or return escrow to the original sender. The Anchor interface is in [idl.json](idl.json).

## Reproduce the deployed executable

Run this command from the repository root on a Linux AMD64 host with Docker and Solana Verify 0.5.2.

```sh
solana-verify build --library-name mudwater_digital_swaps --arch v3 --base-image solanafoundation/solana-verifiable-build@sha256:12fd4c0a0790f0fc41ef74b0cdb6bccc167ba6137eb1adb749bac649481c86bd --cargo-build-sbf-args="--tools-version v1.57"
solana-verify get-executable-hash target/deploy/mudwater_digital_swaps.so
sha256sum target/deploy/mudwater_digital_swaps.so
```

At mainnet deployment slot 473669428 the 369160-byte executable had Solana Verify hash `e9ed89bfe7573876a84ac3a9179402cba361271b4b0783b32e87a23118c71a85` and full SHA-256 `3d17a42531517a162c93a2ea4ad632fb024f4f48e2ac8d2018e27f803aebaf4c`.

[Mainnet program](https://solscan.io/account/Cr4RMFXbbnRU85PUQtLuUJebD4cVUh5nPmN5YBq9PYsH) · [Public verification status](https://verify.osec.io/status/Cr4RMFXbbnRU85PUQtLuUJebD4cVUh5nPmN5YBq9PYsH)
