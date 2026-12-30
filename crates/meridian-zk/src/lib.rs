//! Pure-Rust Groth16 zero-knowledge proof crate for `meridian-ledger`.
//!
//! Proves that a private batch of [`BATCH_SIZE`] journal entries balances per currency
//! (with strictly positive amounts and at least 2 active postings) AND extends
//! `meridian-core`'s exact SHA-256 audit hash chain from public `prev_hash` to public `new_hash`.

pub mod circuit;
pub mod encoding;

use ark_bn254::{Bn254, Fr};
use ark_groth16::{Groth16, Proof, ProvingKey, VerifyingKey};
use ark_relations::r1cs::{ConstraintSynthesizer, ConstraintSystem};
use ark_serialize::{CanonicalDeserialize, CanonicalSerialize};
use ark_snark::SNARK;
use ark_std::rand::{CryptoRng, RngCore};
pub use ark_std::rand::{SeedableRng, rngs::StdRng};
use serde::{Deserialize, Serialize};
use thiserror::Error;

pub use circuit::{LedgerBatchCircuit, NUM_PUBLIC_INPUTS};
pub use encoding::{
    ACTOR_LEN, AMOUNT_HEX_LEN, BATCH_SIZE, CURRENCY_LEN, ENTITY_ID_LEN, ENTITY_TYPE, EVENT_TYPE,
    EncodingError, EntryWitness, HASH_HEX_LEN, MAX_POSTINGS, PAYLOAD_JSON_LEN, POSTING_JSON_LEN,
    PostingWitness, TIMESTAMP_LEN, build_zk_audit_batch, build_zk_audit_record,
    bytes_to_lower_hex_ascii, encode_payload_bytes, parse_hash_hex, validate_entry_witness,
};

/// Public statement proved by a [`BatchProof`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BatchPublicInputs {
    pub prev_hash: [u8; 32],
    pub new_hash: [u8; 32],
    pub start_seq: u64,
}

impl BatchPublicInputs {
    /// Converts the public statement to the exact BN254 scalar vector used in Groth16.
    pub fn to_fr_vec(&self) -> [Fr; NUM_PUBLIC_INPUTS] {
        LedgerBatchCircuit::public_inputs_as_fr(&self.prev_hash, &self.new_hash, self.start_seq)
    }
}

/// Private witness for a batch of [`BATCH_SIZE`] journal entries extending `prev_hash`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BatchWitness {
    pub prev_hash: [u8; 32],
    pub start_seq: u64,
    pub entries: [EntryWitness; BATCH_SIZE],
}

/// Serialized compressed Groth16 BN254 proof (~128 bytes).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BatchProof {
    pub bytes: Vec<u8>,
}

/// Wrapper around the Groth16 BN254 proving key.
#[derive(Clone)]
pub struct ProvingKeyBundle {
    pub proving_key: ProvingKey<Bn254>,
    pub num_constraints: usize,
    pub num_instance_variables: usize,
    pub num_witness_variables: usize,
}

/// Wrapper around the Groth16 BN254 verifying key.
#[derive(Clone)]
pub struct VerifyingKeyBundle {
    pub verifying_key: VerifyingKey<Bn254>,
    pub num_public_inputs: usize,
}

/// Errors returned by Groth16 setup, proving, verification, or serialization.
#[derive(Debug, Error)]
pub enum ZkError {
    #[error("encoding or witness validation error: {0}")]
    Encoding(#[from] EncodingError),
    #[error("R1CS synthesis error: {0}")]
    Synthesis(String),
    #[error("serialization error: {0}")]
    Serialization(String),
    #[error("public input length mismatch: expected {expected}, got {got}")]
    PublicInputLengthMismatch { expected: usize, got: usize },
    #[error("witness does not satisfy circuit constraints")]
    UnsatisfiedConstraints,
}

/// Encodes a 32-byte digest as a 64-character lowercase hex string.
pub fn format_hash_hex(hash: &[u8; 32]) -> String {
    hex::encode(hash)
}

/// Counts R1CS constraints, instance variables, and witness variables for [`LedgerBatchCircuit`].
pub fn circuit_metrics() -> Result<(usize, usize, usize), ZkError> {
    let cs = ConstraintSystem::<Fr>::new_ref();
    LedgerBatchCircuit::empty()
        .generate_constraints(cs.clone())
        .map_err(|e| ZkError::Synthesis(e.to_string()))?;
    cs.finalize();
    Ok((
        cs.num_constraints(),
        cs.num_instance_variables(),
        cs.num_witness_variables(),
    ))
}

/// Runs Groth16 circuit-specific setup for [`LedgerBatchCircuit`].
pub fn setup_batch_circuit<R: RngCore + CryptoRng>(
    rng: &mut R,
) -> Result<(ProvingKeyBundle, VerifyingKeyBundle), ZkError> {
    let (num_constraints, num_instance_variables, num_witness_variables) = circuit_metrics()?;
    let (pk, vk) = Groth16::<Bn254>::circuit_specific_setup(LedgerBatchCircuit::empty(), rng)
        .map_err(|e| ZkError::Synthesis(e.to_string()))?;
    Ok((
        ProvingKeyBundle {
            proving_key: pk,
            num_constraints,
            num_instance_variables,
            num_witness_variables,
        },
        VerifyingKeyBundle {
            verifying_key: vk,
            num_public_inputs: NUM_PUBLIC_INPUTS,
        },
    ))
}

/// Validates the witness using `meridian_core::validate_postings_balanced`, builds the exact
/// `meridian_core` audit hash chain, and produces a compressed Groth16 proof.
pub fn prove_batch<R: RngCore + CryptoRng>(
    pk: &ProvingKeyBundle,
    witness: &BatchWitness,
    rng: &mut R,
) -> Result<(BatchProof, BatchPublicInputs), ZkError> {
    for entry in &witness.entries {
        validate_entry_witness(entry)?;
    }

    let (_records, new_hash) =
        build_zk_audit_batch(witness.start_seq, &witness.prev_hash, &witness.entries)?;

    let circuit = LedgerBatchCircuit {
        prev_hash: witness.prev_hash,
        new_hash,
        start_seq: witness.start_seq,
        entries: witness.entries.clone(),
    };

    let proof = Groth16::<Bn254>::prove(&pk.proving_key, circuit, rng)
        .map_err(|e| ZkError::Synthesis(e.to_string()))?;

    let mut bytes = Vec::new();
    proof
        .serialize_compressed(&mut bytes)
        .map_err(|e| ZkError::Serialization(e.to_string()))?;

    Ok((
        BatchProof { bytes },
        BatchPublicInputs {
            prev_hash: witness.prev_hash,
            new_hash,
            start_seq: witness.start_seq,
        },
    ))
}

/// Verifies a compressed Groth16 proof against the public statement.
///
/// Explicitly checks the public input vector length before calling `Groth16::verify`.
pub fn verify_batch(
    vk: &VerifyingKeyBundle,
    public_inputs: &BatchPublicInputs,
    proof: &BatchProof,
) -> Result<bool, ZkError> {
    let expected = vk.verifying_key.gamma_abc_g1.len().saturating_sub(1);
    let fr_inputs = public_inputs.to_fr_vec();
    if fr_inputs.len() != expected || fr_inputs.len() != vk.num_public_inputs {
        return Err(ZkError::PublicInputLengthMismatch {
            expected,
            got: fr_inputs.len(),
        });
    }

    let deserialized = Proof::<Bn254>::deserialize_compressed(&proof.bytes[..])
        .map_err(|e| ZkError::Serialization(e.to_string()))?;

    Groth16::<Bn254>::verify(&vk.verifying_key, &fr_inputs, &deserialized)
        .map_err(|e| ZkError::Synthesis(e.to_string()))
}
