# `meridian-zk`

Pure-Rust Groth16 (BN254) zero-knowledge proof crate for `meridian-ledger`.

Proves that a private batch of `BATCH_SIZE = 2` journal entries (each with up to `MAX_POSTINGS = 4` postings):

1. Contains at least 2 active postings per entry.
2. Uses strictly positive amounts fitting in non-negative `i64` for active postings and `0` for inactive padding slots.
3. Uses valid uppercase ASCII alphanumeric 3-byte currency codes (`'A'..='Z'` or `'0'..='9'`).
4. Balances per currency (`total debits == total credits`) across every active posting currency in the entry.
5. Extends `meridian-core`'s exact length-prefixed SHA-256 audit hash chain (`compute_audit_hash`) from public `prev_hash` to public `new_hash` starting at public `start_seq`.

## Public vs Private Inputs

**Public inputs (5 BN254 `Fr` scalar elements):**
- `prev_hash_hi`, `prev_hash_lo`: 32-byte chain head before the batch, packed as two big-endian `u128` elements.
- `new_hash_hi`, `new_hash_lo`: 32-byte chain head after the batch, packed as two big-endian `u128` elements.
- `start_seq`: sequence number of the first entry in the batch (`0 <= start_seq <= i64::MAX`).

**Private witness:**
- For each entry in `0..BATCH_SIZE`: fixed-width `timestamp` (20 bytes RFC 3339 UTC), `actor` (8 bytes ASCII), `entity_id` (16 bytes ASCII), and `MAX_POSTINGS` slots of `(active, currency[3], is_credit, amount_u64)`.

## Limits

- It is a demonstration, not a proof about the ledger's own records. Those have another JSON format, so
  they cannot be proved. A batch has exactly 2 entries.
- `new_hash` is a plain hash of the entries, without a random part. Whoever can guess the entries can
  check the guess against it, so little-varied entries are not secret.
- The circuit takes any bytes for `timestamp`, `actor` and `entity_id`. Only the prover's code checks
  that they are ASCII and have the right form, and a modified prover can leave that out.
- Groth16 needs a setup per circuit. Whoever runs it could keep its random numbers and forge proofs, so
  the verifier has to run it or trust who did.

## Canonical `payload_json` Encoding

Every entry uses the fixed-width, `serde_json`-valid JSON format:

```json
{"p":[["USD","D","00000000000003e8","1"],["USD","C","00000000000003e8","1"],["USD","D","0000000000000000","0"],["USD","D","0000000000000000","0"]]}
```

`build_zk_audit_batch` calls `meridian_core::audit::compute_audit_hash` verbatim, so `meridian_core::audit::verify_audit_chain` verifies the exact same hash chain proved inside the R1CS circuit.

## Why Pure-Rust Arkworks Groth16 `0.5` (Native Windows MSVC)

General-purpose zkVMs (RISC Zero, SP1, Jolt, Nexus, Pico) rely on Linux/POSIX host toolchains, Unix-only build scripts, or WSL2/Docker-hosted RISC-V guest compilers and provers, making native Windows MSVC builds brittle or unsupported.

Pure-Rust Arkworks (`0.5` series) compiles natively on Windows MSVC with zero C/C++/POSIX toolchain dependencies, produces compact **128-byte** compressed BN254 Groth16 proofs, and verifies in milliseconds. We pin the `0.5` series specifically to avoid the `arkworks-rs/groth16#101` soundness issue in `0.6.0`'s `prepare_inputs`, and `verify_batch` explicitly validates the public input vector length before calling `Groth16::verify`.

## Running the Demo

```powershell
cargo run -p meridian-cli -- zk-demo
```
