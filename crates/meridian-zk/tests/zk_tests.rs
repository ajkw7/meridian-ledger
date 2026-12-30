use ark_bn254::Fr;
use ark_relations::r1cs::{ConstraintSynthesizer, ConstraintSystem};
use ark_std::rand::{SeedableRng, rngs::StdRng};
use meridian_core::{GENESIS_HASH, verify_audit_chain};
use meridian_zk::{
    BatchPublicInputs, BatchWitness, EntryWitness, LedgerBatchCircuit, PostingWitness,
    build_zk_audit_batch, parse_hash_hex, prove_batch, setup_batch_circuit, verify_batch,
};

fn genesis_bytes() -> Result<[u8; 32], Box<dyn std::error::Error>> {
    Ok(parse_hash_hex(GENESIS_HASH)?)
}

fn single_currency_batch() -> Result<BatchWitness, Box<dyn std::error::Error>> {
    Ok(BatchWitness {
        prev_hash: genesis_bytes()?,
        start_seq: 1,
        entries: [
            EntryWitness {
                timestamp: *b"2026-12-30T10:00:00Z",
                actor: *b"alice001",
                entity_id: *b"entry-0000000001",
                postings: [
                    PostingWitness::active(*b"USD", false, 5_000),
                    PostingWitness::active(*b"USD", true, 5_000),
                    PostingWitness::inactive(),
                    PostingWitness::inactive(),
                ],
            },
            EntryWitness {
                timestamp: *b"2026-12-30T10:00:05Z",
                actor: *b"bob00002",
                entity_id: *b"entry-0000000002",
                postings: [
                    PostingWitness::active(*b"USD", false, 2_500),
                    PostingWitness::active(*b"USD", true, 2_500),
                    PostingWitness::inactive(),
                    PostingWitness::inactive(),
                ],
            },
        ],
    })
}

fn multi_currency_batch() -> Result<BatchWitness, Box<dyn std::error::Error>> {
    Ok(BatchWitness {
        prev_hash: genesis_bytes()?,
        start_seq: 1,
        entries: [
            EntryWitness {
                timestamp: *b"2026-12-30T12:00:00Z",
                actor: *b"treasury",
                entity_id: *b"fx-0000000000001",
                postings: [
                    PostingWitness::active(*b"USD", false, 10_000),
                    PostingWitness::active(*b"USD", true, 10_000),
                    PostingWitness::active(*b"EUR", false, 9_200),
                    PostingWitness::active(*b"EUR", true, 9_200),
                ],
            },
            EntryWitness {
                timestamp: *b"2026-12-30T12:01:00Z",
                actor: *b"treasury",
                entity_id: *b"fx-0000000000002",
                postings: [
                    PostingWitness::active(*b"USD", true, 4_000),
                    PostingWitness::active(*b"USD", false, 4_000),
                    PostingWitness::active(*b"EUR", true, 3_680),
                    PostingWitness::active(*b"EUR", false, 3_680),
                ],
            },
        ],
    })
}

fn check_circuit_satisfied(witness: &BatchWitness, new_hash: [u8; 32]) -> bool {
    let circuit = LedgerBatchCircuit {
        prev_hash: witness.prev_hash,
        new_hash,
        start_seq: witness.start_seq,
        entries: witness.entries.clone(),
    };
    let cs = ConstraintSystem::<Fr>::new_ref();
    if circuit.generate_constraints(cs.clone()).is_err() {
        return false;
    }
    cs.is_satisfied().unwrap_or(false)
}

#[test]
fn balanced_single_and_multi_currency_proof_and_audit_chain_match()
-> Result<(), Box<dyn std::error::Error>> {
    let mut rng = StdRng::seed_from_u64(0x1234_5678_9abc_def0);
    let (pk, vk) = setup_batch_circuit(&mut rng)?;

    for witness in [single_currency_batch()?, multi_currency_batch()?] {
        let (records, new_hash) =
            build_zk_audit_batch(witness.start_seq, &witness.prev_hash, &witness.entries)?;

        let audit_res = verify_audit_chain(&records);
        assert!(
            audit_res.valid,
            "audit chain must be valid: {:?}",
            audit_res.reason
        );
        assert_eq!(audit_res.head_hash, Some(hex::encode(new_hash)));

        let (proof, public_inputs) = prove_batch(&pk, &witness, &mut rng)?;

        assert_eq!(public_inputs.prev_hash, witness.prev_hash);
        assert_eq!(public_inputs.new_hash, new_hash);
        assert_eq!(public_inputs.start_seq, witness.start_seq);

        // Compressed BN254 Groth16 proof is 128 bytes.
        assert_eq!(
            proof.bytes.len(),
            128,
            "expected 128-byte compressed Groth16 proof"
        );

        // Serialization round-trip via serde_json.
        let json = serde_json::to_string(&proof)?;
        let decoded_proof = serde_json::from_str(&json)?;

        let valid = verify_batch(&vk, &public_inputs, &decoded_proof)?;
        assert!(valid, "valid proof must verify");

        // Tampered public inputs must fail verification.
        let mut bad_prev = public_inputs.clone();
        bad_prev.prev_hash[0] ^= 0x01;
        assert_eq!(
            verify_batch(&vk, &bad_prev, &decoded_proof).ok(),
            Some(false)
        );

        let mut bad_new = public_inputs.clone();
        bad_new.new_hash[31] ^= 0x80;
        assert_eq!(
            verify_batch(&vk, &bad_new, &decoded_proof).ok(),
            Some(false)
        );

        let bad_seq = BatchPublicInputs {
            prev_hash: public_inputs.prev_hash,
            new_hash: public_inputs.new_hash,
            start_seq: public_inputs.start_seq + 1,
        };
        assert_eq!(
            verify_batch(&vk, &bad_seq, &decoded_proof).ok(),
            Some(false)
        );

        // Tampered proof byte must fail verification (Ok(false) or Err).
        let mut bad_proof = decoded_proof;
        bad_proof.bytes[0] ^= 0xff;
        let tampered = verify_batch(&vk, &public_inputs, &bad_proof);
        assert!(
            matches!(tampered, Ok(false) | Err(_)),
            "tampered proof must not verify"
        );
    }

    Ok(())
}

#[test]
fn unbalanced_single_currency_unsatisfied() -> Result<(), Box<dyn std::error::Error>> {
    let mut witness = single_currency_batch()?;
    witness.entries[0].postings[1].amount = 4_999;
    let (_records, new_hash) =
        build_zk_audit_batch(witness.start_seq, &witness.prev_hash, &witness.entries)?;
    assert!(
        !check_circuit_satisfied(&witness, new_hash),
        "unbalanced single-currency entry must not satisfy circuit"
    );
    Ok(())
}

#[test]
fn unbalanced_multi_currency_unsatisfied() -> Result<(), Box<dyn std::error::Error>> {
    let mut witness = multi_currency_batch()?;
    // USD stays balanced, EUR becomes unbalanced.
    witness.entries[0].postings[3].amount = 9_199;
    let (_records, new_hash) =
        build_zk_audit_batch(witness.start_seq, &witness.prev_hash, &witness.entries)?;
    assert!(
        !check_circuit_satisfied(&witness, new_hash),
        "unbalanced multi-currency entry must not satisfy circuit"
    );
    Ok(())
}

#[test]
fn zero_amount_active_posting_unsatisfied() -> Result<(), Box<dyn std::error::Error>> {
    let mut witness = single_currency_batch()?;
    witness.entries[0].postings[0].amount = 0;
    witness.entries[0].postings[1].amount = 0;
    let (_records, new_hash) =
        build_zk_audit_batch(witness.start_seq, &witness.prev_hash, &witness.entries)?;
    assert!(
        !check_circuit_satisfied(&witness, new_hash),
        "zero amount active posting must not satisfy circuit"
    );
    Ok(())
}

#[test]
fn fewer_than_two_active_postings_unsatisfied() -> Result<(), Box<dyn std::error::Error>> {
    let mut witness = single_currency_batch()?;
    witness.entries[0].postings[1] = PostingWitness::inactive();
    witness.entries[0].postings[0] = PostingWitness::active(*b"USD", false, 100);
    let (_records, new_hash) =
        build_zk_audit_batch(witness.start_seq, &witness.prev_hash, &witness.entries)?;
    assert!(
        !check_circuit_satisfied(&witness, new_hash),
        "entry with fewer than 2 active postings must not satisfy circuit"
    );
    Ok(())
}
