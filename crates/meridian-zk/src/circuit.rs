//! Groth16 R1CS circuit proving:
//! 1. Every entry in a private batch of size [`BATCH_SIZE`] has at least 2 active postings,
//!    strictly positive non-negative `i64` amounts, valid uppercase ASCII alphanumeric currency
//!    codes, zero amounts on inactive padding slots, and balanced `debits == credits` per currency.
//! 2. The exact canonical `meridian-core` SHA-256 audit hash chain links public `prev_hash` to
//!    public `new_hash` starting at public `start_seq`.

use ark_bn254::Fr;
use ark_crypto_primitives::crh::sha256::constraints::Sha256Gadget;
use ark_r1cs_std::R1CSVar;
use ark_r1cs_std::alloc::AllocVar;
use ark_r1cs_std::boolean::Boolean;
use ark_r1cs_std::convert::ToBitsGadget;
use ark_r1cs_std::eq::EqGadget;
use ark_r1cs_std::fields::FieldVar;
use ark_r1cs_std::fields::fp::FpVar;
use ark_r1cs_std::select::CondSelectGadget;
use ark_r1cs_std::uint8::UInt8;
use ark_relations::r1cs::{ConstraintSynthesizer, ConstraintSystemRef, SynthesisError};

use crate::encoding::{
    ACTOR_LEN, BATCH_SIZE, CURRENCY_LEN, ENTITY_ID_LEN, ENTITY_TYPE, EVENT_TYPE, EntryWitness,
    HASH_HEX_LEN, MAX_POSTINGS, PAYLOAD_JSON_LEN, PostingWitness, TIMESTAMP_LEN,
    bytes16_to_u128_be,
};

/// Number of BN254 scalar field elements exposed as Groth16 public inputs:
/// `[prev_hash_hi, prev_hash_lo, new_hash_hi, new_hash_lo, start_seq]`.
pub const NUM_PUBLIC_INPUTS: usize = 5;

/// Fixed-size Groth16 R1CS circuit for a batch of [`BATCH_SIZE`] journal entries.
#[derive(Clone)]
pub struct LedgerBatchCircuit {
    pub prev_hash: [u8; 32],
    pub new_hash: [u8; 32],
    pub start_seq: u64,
    pub entries: [EntryWitness; BATCH_SIZE],
}

impl LedgerBatchCircuit {
    /// Returns a dummy circuit with zeroed witness for Groth16 trusted setup.
    pub fn empty() -> Self {
        let empty_entry = EntryWitness {
            timestamp: *b"2026-01-01T00:00:00Z",
            actor: *b"setup000",
            entity_id: *b"0000000000000000",
            postings: [
                PostingWitness::active(*b"USD", false, 1),
                PostingWitness::active(*b"USD", true, 1),
                PostingWitness::inactive(),
                PostingWitness::inactive(),
            ],
        };
        Self {
            prev_hash: [0u8; 32],
            new_hash: [0u8; 32],
            start_seq: 1,
            entries: [empty_entry.clone(), empty_entry],
        }
    }

    /// Packs the public inputs into the exact [`NUM_PUBLIC_INPUTS`] BN254 field elements
    /// expected by the verifier.
    pub fn public_inputs_as_fr(
        prev_hash: &[u8; 32],
        new_hash: &[u8; 32],
        start_seq: u64,
    ) -> [Fr; NUM_PUBLIC_INPUTS] {
        [
            Fr::from(bytes16_to_u128_be(&prev_hash[0..16])),
            Fr::from(bytes16_to_u128_be(&prev_hash[16..32])),
            Fr::from(bytes16_to_u128_be(&new_hash[0..16])),
            Fr::from(bytes16_to_u128_be(&new_hash[16..32])),
            Fr::from(start_seq),
        ]
    }
}

struct AllocatedPosting {
    active: Boolean<Fr>,
    currency: [UInt8<Fr>; CURRENCY_LEN],
    is_credit: Boolean<Fr>,
    amount_bytes_be: [UInt8<Fr>; 8],
    amount_fp: FpVar<Fr>,
}

/// Packs 16 big-endian bytes into a single `FpVar<Fr>` using Horner's rule.
fn bytes16_be_to_fp(bytes: &[UInt8<Fr>]) -> Result<FpVar<Fr>, SynthesisError> {
    let base = FpVar::constant(Fr::from(256u64));
    let mut acc = FpVar::zero();
    for byte in bytes.iter().take(16) {
        let byte_fp = byte_to_fp(byte)?;
        acc = &acc * &base + &byte_fp;
    }
    Ok(acc)
}

/// Packs 8 big-endian bytes into a single `FpVar<Fr>` using Horner's rule.
fn bytes8_be_to_fp(bytes: &[UInt8<Fr>; 8]) -> Result<FpVar<Fr>, SynthesisError> {
    let base = FpVar::constant(Fr::from(256u64));
    let mut acc = FpVar::zero();
    for byte in bytes {
        let byte_fp = byte_to_fp(byte)?;
        acc = &acc * &base + &byte_fp;
    }
    Ok(acc)
}

/// Converts a single constrained `UInt8<Fr>` into an `FpVar<Fr>` representing `0..=255`.
fn byte_to_fp(byte: &UInt8<Fr>) -> Result<FpVar<Fr>, SynthesisError> {
    let bits = byte.to_bits_le()?;
    Boolean::le_bits_to_fp(&bits)
}

/// Converts a 4-bit nibble (little-endian bits) into its lowercase ASCII hex `UInt8<Fr>`.
fn nibble_to_lower_hex_ascii(
    cs: ConstraintSystemRef<Fr>,
    bits_le: &[Boolean<Fr>],
) -> Result<UInt8<Fr>, SynthesisError> {
    let c1 = &bits_le[1];
    let c2 = &bits_le[2];
    let c3 = &bits_le[3];

    let is_ge_10 = c3 & &(c2 | c1);
    let nibble_fp = Boolean::le_bits_to_fp(bits_le)?;
    let offset_30 = FpVar::constant(Fr::from(0x30u64));
    let offset_alpha = FpVar::constant(Fr::from(39u64)); // 0x61 - 0x30 - 10
    let bump = FpVar::conditionally_select(&is_ge_10, &offset_alpha, &FpVar::zero())?;
    let ascii_fp = &nibble_fp + &offset_30 + &bump;

    let out_byte = UInt8::new_witness(cs, || {
        let mut val = 0u8;
        for (idx, bit) in bits_le.iter().enumerate() {
            if bit.value()? {
                val |= 1u8 << idx;
            }
        }
        let ascii = if val >= 10 {
            b'a' + (val - 10)
        } else {
            b'0' + val
        };
        Ok(ascii)
    })?;

    let out_fp = byte_to_fp(&out_byte)?;
    out_fp.enforce_equal(&ascii_fp)?;
    Ok(out_byte)
}

/// In-circuit conversion of raw bytes into lowercase ASCII hex bytes (`2 * input.len()`).
fn bytes_to_lower_hex_ascii_gadget(
    cs: ConstraintSystemRef<Fr>,
    input: &[UInt8<Fr>],
) -> Result<Vec<UInt8<Fr>>, SynthesisError> {
    let mut out = Vec::with_capacity(input.len() * 2);
    for byte in input {
        let bits = byte.to_bits_le()?;
        let hi_ascii = nibble_to_lower_hex_ascii(cs.clone(), &bits[4..8])?;
        let lo_ascii = nibble_to_lower_hex_ascii(cs.clone(), &bits[0..4])?;
        out.push(hi_ascii);
        out.push(lo_ascii);
    }
    Ok(out)
}

/// Enforces a byte is uppercase ASCII letter (`'A'..='Z'`) or ASCII digit (`'0'..='9'`).
fn enforce_currency_byte(byte: &UInt8<Fr>) -> Result<(), SynthesisError> {
    let b = byte.to_bits_le()?;
    let (b0, b1, b2, b3, b4, b5, b6, b7) = (&b[0], &b[1], &b[2], &b[3], &b[4], &b[5], &b[6], &b[7]);

    // '0'..='9' == 0x30..=0x39: b7=0, b6=0, b5=1, b4=1, !(b3 & (b2 | b1))
    let digit_prefix = &(&(&(!b7) & &(!b6)) & b5) & b4;
    let nibble_ge_10 = b3 & &(b2 | b1);
    let is_digit = &digit_prefix & &(!nibble_ge_10);

    // 'A'..='Z' == 0x41..=0x5A: b7=0, b6=1, b5=0, v != 0, !(b4 & b3 & (b2 | (b1 & b0)))
    let upper_prefix = &(&(!b7) & b6) & &(!b5);
    let non_zero = &(&(&(&(b4 | b3) | b2) | b1) | b0);
    let gt_26 = &(&(b4 & b3) & &(b2 | &(b1 & b0)));
    let is_upper = &(&upper_prefix & non_zero) & &(!gt_26);

    (&is_digit | &is_upper).enforce_equal(&Boolean::TRUE)?;
    Ok(())
}

/// Enforces equality between two fixed-width currency codes.
fn currencies_equal(
    a: &[UInt8<Fr>; CURRENCY_LEN],
    b: &[UInt8<Fr>; CURRENCY_LEN],
) -> Result<Boolean<Fr>, SynthesisError> {
    let eq0 = a[0].is_eq(&b[0])?;
    let eq1 = a[1].is_eq(&b[1])?;
    let eq2 = a[2].is_eq(&b[2])?;
    Ok(&(&eq0 & &eq1) & &eq2)
}

/// Allocates and constrains all postings of one journal entry, enforcing:
/// - `active_count >= 2`
/// - strictly positive non-negative `i64` amount for active slots, `0` for inactive slots
/// - valid uppercase ASCII alphanumeric currency bytes
/// - balanced `debits == credits` per currency across active slots.
fn allocate_and_constrain_postings(
    cs: ConstraintSystemRef<Fr>,
    postings: &[PostingWitness; MAX_POSTINGS],
) -> Result<[AllocatedPosting; MAX_POSTINGS], SynthesisError> {
    let mut allocated = Vec::with_capacity(MAX_POSTINGS);
    let mut active_count = FpVar::zero();

    for p in postings {
        let active = Boolean::new_witness(cs.clone(), || Ok(p.active))?;
        let currency = [
            UInt8::new_witness(cs.clone(), || Ok(p.currency[0]))?,
            UInt8::new_witness(cs.clone(), || Ok(p.currency[1]))?,
            UInt8::new_witness(cs.clone(), || Ok(p.currency[2]))?,
        ];
        for c_byte in &currency {
            enforce_currency_byte(c_byte)?;
        }

        let is_credit = Boolean::new_witness(cs.clone(), || Ok(p.is_credit))?;
        let raw_be = p.amount.to_be_bytes();
        let amount_bytes_be = [
            UInt8::new_witness(cs.clone(), || Ok(raw_be[0]))?,
            UInt8::new_witness(cs.clone(), || Ok(raw_be[1]))?,
            UInt8::new_witness(cs.clone(), || Ok(raw_be[2]))?,
            UInt8::new_witness(cs.clone(), || Ok(raw_be[3]))?,
            UInt8::new_witness(cs.clone(), || Ok(raw_be[4]))?,
            UInt8::new_witness(cs.clone(), || Ok(raw_be[5]))?,
            UInt8::new_witness(cs.clone(), || Ok(raw_be[6]))?,
            UInt8::new_witness(cs.clone(), || Ok(raw_be[7]))?,
        ];

        // Enforce non-negative i64 (MSB of big-endian byte 0 must be 0).
        amount_bytes_be[0].to_bits_le()?[7].enforce_equal(&Boolean::FALSE)?;

        let amount_fp = bytes8_be_to_fp(&amount_bytes_be)?;
        let is_zero = amount_fp.is_eq(&FpVar::zero())?;
        // active == true  <=> amount != 0
        // active == false <=> amount == 0
        active.enforce_equal(&(!is_zero))?;

        let one_if_active = FpVar::conditionally_select(&active, &FpVar::one(), &FpVar::zero())?;
        active_count = &active_count + &one_if_active;

        allocated.push(AllocatedPosting {
            active,
            currency,
            is_credit,
            amount_bytes_be,
            amount_fp,
        });
    }

    // active_count is in 0..=MAX_POSTINGS; enforcing != 0 and != 1 guarantees >= 2.
    active_count.enforce_not_equal(&FpVar::zero())?;
    active_count.enforce_not_equal(&FpVar::one())?;

    // Per-currency balance check across all active posting slots.
    for j in 0..MAX_POSTINGS {
        let mut dr_sum = FpVar::zero();
        let mut cr_sum = FpVar::zero();
        for k in 0..MAX_POSTINGS {
            let same_curr = currencies_equal(&allocated[j].currency, &allocated[k].currency)?;
            let include = &allocated[k].active & &same_curr;
            let is_dr = &include & &(!allocated[k].is_credit.clone());
            let is_cr = &include & &allocated[k].is_credit;

            let dr_term =
                FpVar::conditionally_select(&is_dr, &allocated[k].amount_fp, &FpVar::zero())?;
            let cr_term =
                FpVar::conditionally_select(&is_cr, &allocated[k].amount_fp, &FpVar::zero())?;
            dr_sum = &dr_sum + &dr_term;
            cr_sum = &cr_sum + &cr_term;
        }
        let diff = &dr_sum - &cr_sum;
        diff.conditional_enforce_equal(&FpVar::zero(), &allocated[j].active)?;
    }

    let arr: [AllocatedPosting; MAX_POSTINGS] = allocated
        .try_into()
        .map_err(|_| SynthesisError::Unsatisfiable)?;
    Ok(arr)
}

/// Appends `be64(field.len()) || field` to `preimage`, matching `meridian_core::audit::update_len_prefixed`.
fn push_len_prefixed(preimage: &mut Vec<UInt8<Fr>>, field: &[UInt8<Fr>]) {
    let len_bytes = (field.len() as u64).to_be_bytes();
    for b in len_bytes {
        preimage.push(UInt8::constant(b));
    }
    preimage.extend_from_slice(field);
}

/// Builds the canonical `payload_json` bytes in-circuit, matching `encoding::encode_payload_bytes`.
fn build_payload_bytes_gadget(
    cs: ConstraintSystemRef<Fr>,
    postings: &[AllocatedPosting; MAX_POSTINGS],
) -> Result<Vec<UInt8<Fr>>, SynthesisError> {
    let mut out = Vec::with_capacity(PAYLOAD_JSON_LEN);
    for &b in br#"{"p":["# {
        out.push(UInt8::constant(b));
    }

    let byte_d = UInt8::constant(b'D');
    let byte_c = UInt8::constant(b'C');
    let byte_0 = UInt8::constant(b'0');
    let byte_1 = UInt8::constant(b'1');

    for (idx, p) in postings.iter().enumerate() {
        if idx > 0 {
            out.push(UInt8::constant(b','));
        }
        out.push(UInt8::constant(b'['));
        out.push(UInt8::constant(b'"'));
        out.extend_from_slice(&p.currency);
        for &b in br#"",""# {
            out.push(UInt8::constant(b));
        }
        let dir_byte = UInt8::conditionally_select(&p.is_credit, &byte_c, &byte_d)?;
        out.push(dir_byte);
        for &b in br#"",""# {
            out.push(UInt8::constant(b));
        }
        let amt_hex = bytes_to_lower_hex_ascii_gadget(cs.clone(), &p.amount_bytes_be)?;
        out.extend_from_slice(&amt_hex);
        for &b in br#"",""# {
            out.push(UInt8::constant(b));
        }
        let active_byte = UInt8::conditionally_select(&p.active, &byte_1, &byte_0)?;
        out.push(active_byte);
        out.push(UInt8::constant(b'"'));
        out.push(UInt8::constant(b']'));
    }

    for &b in br#"]}"# {
        out.push(UInt8::constant(b));
    }
    Ok(out)
}

/// Allocates a fixed-length witness byte array.
fn alloc_bytes<const N: usize>(
    cs: ConstraintSystemRef<Fr>,
    raw: &[u8; N],
) -> Result<[UInt8<Fr>; N], SynthesisError> {
    let mut out = Vec::with_capacity(N);
    for &b in raw {
        out.push(UInt8::new_witness(cs.clone(), || Ok(b))?);
    }
    out.try_into().map_err(|_| SynthesisError::Unsatisfiable)
}

/// Enforces `seq_bytes_be` represents `start_seq_fp + offset` and fits in non-negative `i64`.
fn allocate_and_constrain_seq(
    cs: ConstraintSystemRef<Fr>,
    start_seq_fp: &FpVar<Fr>,
    seq_val: u64,
    offset: u64,
) -> Result<[UInt8<Fr>; 8], SynthesisError> {
    let seq_bytes_be = alloc_bytes(cs, &seq_val.to_be_bytes())?;
    seq_bytes_be[0].to_bits_le()?[7].enforce_equal(&Boolean::FALSE)?;
    let seq_fp = bytes8_be_to_fp(&seq_bytes_be)?;
    let expected = start_seq_fp + FpVar::constant(Fr::from(offset));
    seq_fp.enforce_equal(&expected)?;
    Ok(seq_bytes_be)
}

/// Hashes one audit record matching `meridian_core::audit::compute_audit_hash` via `Sha256Gadget`.
fn hash_audit_record_gadget(
    cs: ConstraintSystemRef<Fr>,
    seq_bytes_be: &[UInt8<Fr>; 8],
    prev_hash: &[UInt8<Fr>; 32],
    timestamp: &[UInt8<Fr>; TIMESTAMP_LEN],
    actor: &[UInt8<Fr>; ACTOR_LEN],
    entity_id: &[UInt8<Fr>; ENTITY_ID_LEN],
    payload: &[UInt8<Fr>],
) -> Result<[UInt8<Fr>; 32], SynthesisError> {
    let prev_hash_hex = bytes_to_lower_hex_ascii_gadget(cs, prev_hash)?;
    debug_assert_eq!(prev_hash_hex.len(), HASH_HEX_LEN);

    let event_type_bytes: Vec<UInt8<Fr>> = EVENT_TYPE.bytes().map(UInt8::constant).collect();
    let entity_type_bytes: Vec<UInt8<Fr>> = ENTITY_TYPE.bytes().map(UInt8::constant).collect();

    let mut preimage = Vec::with_capacity(
        8 * 8
            + 8
            + HASH_HEX_LEN
            + TIMESTAMP_LEN
            + event_type_bytes.len()
            + ACTOR_LEN
            + entity_type_bytes.len()
            + ENTITY_ID_LEN
            + PAYLOAD_JSON_LEN,
    );
    push_len_prefixed(&mut preimage, seq_bytes_be);
    push_len_prefixed(&mut preimage, &prev_hash_hex);
    push_len_prefixed(&mut preimage, timestamp);
    push_len_prefixed(&mut preimage, &event_type_bytes);
    push_len_prefixed(&mut preimage, actor);
    push_len_prefixed(&mut preimage, &entity_type_bytes);
    push_len_prefixed(&mut preimage, entity_id);
    push_len_prefixed(&mut preimage, payload);

    let digest = Sha256Gadget::digest(&preimage)?;
    let arr: [UInt8<Fr>; 32] = digest
        .0
        .try_into()
        .map_err(|_| SynthesisError::Unsatisfiable)?;
    Ok(arr)
}

impl ConstraintSynthesizer<Fr> for LedgerBatchCircuit {
    fn generate_constraints(self, cs: ConstraintSystemRef<Fr>) -> Result<(), SynthesisError> {
        let pub_prev_hi = FpVar::new_input(cs.clone(), || {
            Ok(Fr::from(bytes16_to_u128_be(&self.prev_hash[0..16])))
        })?;
        let pub_prev_lo = FpVar::new_input(cs.clone(), || {
            Ok(Fr::from(bytes16_to_u128_be(&self.prev_hash[16..32])))
        })?;
        let pub_new_hi = FpVar::new_input(cs.clone(), || {
            Ok(Fr::from(bytes16_to_u128_be(&self.new_hash[0..16])))
        })?;
        let pub_new_lo = FpVar::new_input(cs.clone(), || {
            Ok(Fr::from(bytes16_to_u128_be(&self.new_hash[16..32])))
        })?;
        let pub_start_seq = FpVar::new_input(cs.clone(), || Ok(Fr::from(self.start_seq)))?;

        // Bind public packed prev_hash to byte-level witness.
        let mut current_hash = alloc_bytes(cs.clone(), &self.prev_hash)?;
        bytes16_be_to_fp(&current_hash[0..16])?.enforce_equal(&pub_prev_hi)?;
        bytes16_be_to_fp(&current_hash[16..32])?.enforce_equal(&pub_prev_lo)?;

        // Bind start_seq to a non-negative 64-bit integer.
        let _start_seq_bytes =
            allocate_and_constrain_seq(cs.clone(), &pub_start_seq, self.start_seq, 0)?;

        for (i, entry) in self.entries.iter().enumerate() {
            let seq_val = self.start_seq.wrapping_add(i as u64);
            let seq_bytes =
                allocate_and_constrain_seq(cs.clone(), &pub_start_seq, seq_val, i as u64)?;
            let timestamp = alloc_bytes(cs.clone(), &entry.timestamp)?;
            let actor = alloc_bytes(cs.clone(), &entry.actor)?;
            let entity_id = alloc_bytes(cs.clone(), &entry.entity_id)?;

            let postings = allocate_and_constrain_postings(cs.clone(), &entry.postings)?;
            let payload = build_payload_bytes_gadget(cs.clone(), &postings)?;

            current_hash = hash_audit_record_gadget(
                cs.clone(),
                &seq_bytes,
                &current_hash,
                &timestamp,
                &actor,
                &entity_id,
                &payload,
            )?;
        }

        // Bind final digest bytes to public packed new_hash.
        bytes16_be_to_fp(&current_hash[0..16])?.enforce_equal(&pub_new_hi)?;
        bytes16_be_to_fp(&current_hash[16..32])?.enforce_equal(&pub_new_lo)?;

        Ok(())
    }
}
