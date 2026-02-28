#![allow(dead_code)]
use crc16::{State, XMODEM};
use ed25519_dalek::SigningKey;
use rand::Rng;
use rand_core::{impls, CryptoRng, Error, RngCore};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc;
use std::thread;

// Stellar vanity address generator sample:
//
// ```no_run
// use stellar_vanity::vanity_key::{deserialize_public_key, AddressGenerator};
//
// let mut generator: AddressGenerator = Default::default();
// let keypair = generator.find(|key| {
//     let public = deserialize_public_key(key);
//     public.as_str().ends_with("RUST")
// }).unwrap();
//
// let public_key = deserialize_public_key(&keypair);
// assert!(public_key.ends_with("RUST"));
// ```
// we don't need real random numbers, just a random seed to start with and then
// increment since this seed is hashed anyway
// https://github.com/robertDurst/stellar-vanity-address-generator/issues/15
// the following non-random, random generator is very heavilly influenced by
// https://docs.rs/rand/0.6.5/rand/trait.RngCore.html#example

// Optimized RNG that uses XorShift for better performance
pub struct FastRNG {
    state: [u64; 4],
}

impl FastRNG {
    fn new(seed: u64) -> Self {
        // Initialize with a simple linear congruential generator
        let mut state = [0u64; 4];
        let mut s = seed;
        for slot in &mut state {
            s = s.wrapping_mul(6364136223846793005).wrapping_add(1);
            *slot = s;
        }
        FastRNG { state }
    }
}

impl RngCore for FastRNG {
    fn next_u32(&mut self) -> u32 {
        self.next_u64() as u32
    }

    fn next_u64(&mut self) -> u64 {
        // xoshiro256** algorithm - extremely fast and high quality
        let result = self.state[1].wrapping_mul(5).rotate_left(7).wrapping_mul(9);
        let t = self.state[1] << 17;

        self.state[2] ^= self.state[0];
        self.state[3] ^= self.state[1];
        self.state[1] ^= self.state[2];
        self.state[0] ^= self.state[3];

        self.state[2] ^= t;
        self.state[3] = self.state[3].rotate_left(45);

        result
    }

    fn fill_bytes(&mut self, dest: &mut [u8]) {
        impls::fill_bytes_via_next(self, dest)
    }

    fn try_fill_bytes(&mut self, dest: &mut [u8]) -> Result<(), Error> {
        self.fill_bytes(dest);
        Ok(())
    }
}

impl CryptoRng for FastRNG {}

pub struct AddressGenerator<T = FastRNG>
where
    T: Rng + CryptoRng,
{
    rng: T,
}

impl<T> AddressGenerator<T>
where
    T: Rng + CryptoRng,
{
    pub fn new(rng: T) -> AddressGenerator<T> {
        AddressGenerator { rng }
    }
}

impl Default for AddressGenerator<FastRNG> {
    fn default() -> Self {
        // even though FastRNG is predictable, here we randomize the start seed
        let rng = FastRNG::new(rand::thread_rng().gen());
        AddressGenerator { rng }
    }
}

impl<T> Iterator for AddressGenerator<T>
where
    T: Rng + CryptoRng,
{
    type Item = SigningKey;

    fn next(&mut self) -> Option<Self::Item> {
        let mut secret_key = [0u8; 32];
        self.rng.fill_bytes(&mut secret_key);
        Some(SigningKey::from_bytes(&secret_key))
    }
}

const VERSION_BYTE_ACCOUNT_ID: u8 = 6 << 3;
const VERSION_BYTE_SEED: u8 = 18 << 3;
const MAX_PUBLIC_SUFFIX_LEN: usize = 54; // 56 chars total; matching starts after first two chars.
const PUBLIC_KEY_BODY_LEN: usize = 33;
const PUBLIC_KEY_BODY_STABLE_BASE32_LEN: usize = 52;
const STRKEY_PAYLOAD_LEN: usize = 35;
const STRKEY_LEN: usize = 56;
const BASE32_ALPHABET: &[u8; 32] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";

/// Search in parallel and return the first keypair matching `matcher`.
///
/// This function uses a hard early-exit signal so workers stop as soon as
/// one thread finds a match.
pub fn find_parallel<F>(threads_count: usize, matcher: F) -> SigningKey
where
    F: Fn(&SigningKey) -> bool + Sync,
{
    assert!(threads_count > 0, "threads_count must be at least 1");

    let stop = AtomicBool::new(false);
    let (tx, rx) = mpsc::channel();

    thread::scope(|scope| {
        for _ in 0..threads_count {
            let tx = tx.clone();
            let stop = &stop;
            let matcher = &matcher;

            scope.spawn(move || {
                let mut generator: AddressGenerator = Default::default();

                while !stop.load(Ordering::Relaxed) {
                    let keypair = generator.next().expect("AddressGenerator is infinite");
                    if matcher(&keypair) {
                        if !stop.swap(true, Ordering::AcqRel) {
                            let _ = tx.send(keypair);
                        }
                        break;
                    }
                }
            });
        }

        drop(tx);

        let keypair = rx.recv().expect("no worker produced a matching keypair");
        stop.store(true, Ordering::Release);
        keypair
    })
}

/// Optimized version that avoids full deserialization for prefix checking.
pub fn check_prefix_bytes(signing_key: &SigningKey, prefix: &str) -> bool {
    check_public_key_literal_bytes(signing_key, Some(prefix.as_bytes()), None)
}

/// Fast literal matcher that avoids heap allocation by using fixed-size buffers.
///
/// `prefix` is matched against the public key sans first two chars (`G?`), matching
/// CLI/library behavior for `--prefix`.
#[inline]
pub fn check_public_key_literal_bytes(
    signing_key: &SigningKey,
    prefix: Option<&[u8]>,
    postfix: Option<&[u8]>,
) -> bool {
    if let Some(prefix) = prefix {
        if prefix.len() > MAX_PUBLIC_SUFFIX_LEN {
            return false;
        }
    }

    if let Some(postfix) = postfix {
        if postfix.len() > STRKEY_LEN {
            return false;
        }
    }

    if postfix.is_none() {
        if let Some(prefix) = prefix {
            return public_key_prefix_matches(signing_key, prefix);
        }
    }

    let encoded_public = encode_public_key_bytes(signing_key);

    if let Some(prefix) = prefix {
        if !encoded_public[2..].starts_with(prefix) {
            return false;
        }
    }

    if let Some(postfix) = postfix {
        if !encoded_public.ends_with(postfix) {
            return false;
        }
    }

    true
}

// Optimized version that avoids checksum for prefix-only checks
pub fn optimized_prefix_deserialize_public_key(signing_key: &SigningKey) -> String {
    let mut bytes_public = [0u8; 33];
    bytes_public[0] = VERSION_BYTE_ACCOUNT_ID;
    bytes_public[1..33].copy_from_slice(&signing_key.verifying_key().to_bytes());
    encode_base32_no_padding_alloc(&bytes_public)
}

pub fn deserialize_public_key(signing_key: &SigningKey) -> String {
    let encoded = encode_public_key_bytes(signing_key);
    String::from_utf8(encoded.to_vec()).expect("base32 output must be valid utf-8")
}

pub fn deserialize_private_key(signing_key: &SigningKey) -> String {
    let encoded = encode_private_key_bytes(signing_key);
    String::from_utf8(encoded.to_vec()).expect("base32 output must be valid utf-8")
}

#[inline]
fn encode_public_key_bytes(signing_key: &SigningKey) -> [u8; STRKEY_LEN] {
    let payload = public_key_payload(signing_key);
    encode_base32_35(&payload)
}

#[inline]
fn encode_private_key_bytes(signing_key: &SigningKey) -> [u8; STRKEY_LEN] {
    let payload = private_key_payload(signing_key);
    encode_base32_35(&payload)
}

#[inline]
fn public_key_payload(signing_key: &SigningKey) -> [u8; STRKEY_PAYLOAD_LEN] {
    let mut payload = [0u8; STRKEY_PAYLOAD_LEN];
    payload[0] = VERSION_BYTE_ACCOUNT_ID;
    payload[1..33].copy_from_slice(&signing_key.verifying_key().to_bytes());

    let checksum = State::<XMODEM>::calculate(&payload[..33]).to_le_bytes();
    payload[33..35].copy_from_slice(&checksum);
    payload
}

#[inline]
fn private_key_payload(signing_key: &SigningKey) -> [u8; STRKEY_PAYLOAD_LEN] {
    let mut payload = [0u8; STRKEY_PAYLOAD_LEN];
    payload[0] = VERSION_BYTE_SEED;
    payload[1..33].copy_from_slice(&signing_key.to_bytes());

    let checksum = State::<XMODEM>::calculate(&payload[..33]).to_le_bytes();
    payload[33..35].copy_from_slice(&checksum);
    payload
}

#[inline]
fn encode_base32_35(payload: &[u8; STRKEY_PAYLOAD_LEN]) -> [u8; STRKEY_LEN] {
    let mut out = [0u8; STRKEY_LEN];

    for (chunk_index, chunk) in payload.chunks_exact(5).enumerate() {
        let x = ((chunk[0] as u64) << 32)
            | ((chunk[1] as u64) << 24)
            | ((chunk[2] as u64) << 16)
            | ((chunk[3] as u64) << 8)
            | (chunk[4] as u64);

        let out_offset = chunk_index * 8;
        out[out_offset] = BASE32_ALPHABET[((x >> 35) & 0x1f) as usize];
        out[out_offset + 1] = BASE32_ALPHABET[((x >> 30) & 0x1f) as usize];
        out[out_offset + 2] = BASE32_ALPHABET[((x >> 25) & 0x1f) as usize];
        out[out_offset + 3] = BASE32_ALPHABET[((x >> 20) & 0x1f) as usize];
        out[out_offset + 4] = BASE32_ALPHABET[((x >> 15) & 0x1f) as usize];
        out[out_offset + 5] = BASE32_ALPHABET[((x >> 10) & 0x1f) as usize];
        out[out_offset + 6] = BASE32_ALPHABET[((x >> 5) & 0x1f) as usize];
        out[out_offset + 7] = BASE32_ALPHABET[(x & 0x1f) as usize];
    }

    out
}

#[inline]
fn public_key_prefix_matches(signing_key: &SigningKey, prefix: &[u8]) -> bool {
    if prefix.is_empty() {
        return true;
    }

    let needed_chars = prefix.len() + 2;
    if needed_chars <= PUBLIC_KEY_BODY_STABLE_BASE32_LEN {
        let mut public_key_body = [0u8; PUBLIC_KEY_BODY_LEN];
        public_key_body[0] = VERSION_BYTE_ACCOUNT_ID;
        public_key_body[1..33].copy_from_slice(&signing_key.verifying_key().to_bytes());
        return base32_starts_with_after_skip(&public_key_body, 2, prefix);
    }

    let payload = public_key_payload(signing_key);
    base32_starts_with_after_skip(&payload, 2, prefix)
}

#[inline]
fn base32_starts_with_after_skip(input: &[u8], skip_chars: usize, prefix: &[u8]) -> bool {
    let mut produced_chars = 0usize;
    let mut matched_chars = 0usize;
    let mut bit_buffer = 0u32;
    let mut bit_count = 0u8;

    for &byte in input {
        bit_buffer = (bit_buffer << 8) | (byte as u32);
        bit_count += 8;

        while bit_count >= 5 {
            bit_count -= 5;
            let alphabet_index = ((bit_buffer >> bit_count) & 0x1f) as usize;
            let ch = BASE32_ALPHABET[alphabet_index];

            if produced_chars >= skip_chars {
                if ch != prefix[matched_chars] {
                    return false;
                }

                matched_chars += 1;
                if matched_chars == prefix.len() {
                    return true;
                }
            }

            produced_chars += 1;
        }
    }

    if bit_count > 0 {
        let alphabet_index = ((bit_buffer << (5 - bit_count)) & 0x1f) as usize;
        let ch = BASE32_ALPHABET[alphabet_index];

        if produced_chars >= skip_chars {
            if ch != prefix[matched_chars] {
                return false;
            }

            matched_chars += 1;
            if matched_chars == prefix.len() {
                return true;
            }
        }
    }

    false
}

fn encode_base32_no_padding_alloc(input: &[u8]) -> String {
    let output_len = (input.len() * 8).div_ceil(5);
    let mut output = Vec::with_capacity(output_len);

    let mut bit_buffer = 0u32;
    let mut bit_count = 0u8;

    for &byte in input {
        bit_buffer = (bit_buffer << 8) | (byte as u32);
        bit_count += 8;

        while bit_count >= 5 {
            bit_count -= 5;
            let alphabet_index = ((bit_buffer >> bit_count) & 0x1f) as usize;
            output.push(BASE32_ALPHABET[alphabet_index]);
        }
    }

    if bit_count > 0 {
        let alphabet_index = ((bit_buffer << (5 - bit_count)) & 0x1f) as usize;
        output.push(BASE32_ALPHABET[alphabet_index]);
    }

    String::from_utf8(output).expect("base32 output must be valid utf-8")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn deserialize_keys_have_expected_shape() {
        let mut generator: AddressGenerator = Default::default();
        let keypair = generator.next().unwrap();

        let public_key = deserialize_public_key(&keypair);
        let private_key = deserialize_private_key(&keypair);

        assert_eq!(public_key.len(), 56);
        assert!(public_key.starts_with('G'));

        assert_eq!(private_key.len(), 56);
        assert!(private_key.starts_with('S'));
    }

    #[test]
    fn prefix_check_matches_full_deserialization() {
        let mut generator: AddressGenerator = Default::default();
        let keypair = generator.next().unwrap();
        let full_public = deserialize_public_key(&keypair);
        let suffix = &full_public[2..];

        for prefix_len in 0..=suffix.len() {
            let prefix = &suffix[..prefix_len];
            assert_eq!(
                check_prefix_bytes(&keypair, prefix),
                suffix.starts_with(prefix),
                "prefix_len={prefix_len}"
            );
        }
    }

    #[test]
    fn literal_byte_matcher_matches_string_matcher() {
        let mut generator: AddressGenerator = Default::default();
        let keypair = generator.next().unwrap();
        let full_public = deserialize_public_key(&keypair);
        let suffix = &full_public[2..];
        let full_public_bytes = full_public.as_bytes();
        let suffix_bytes = suffix.as_bytes();

        let prefix = &suffix_bytes[..6.min(suffix_bytes.len())];
        let postfix = &full_public_bytes[full_public_bytes.len().saturating_sub(6)..];

        assert!(check_public_key_literal_bytes(
            &keypair,
            Some(prefix),
            Some(postfix)
        ));

        assert!(!check_public_key_literal_bytes(
            &keypair,
            Some(b"ZZZZZZ"),
            None
        ));
        assert!(!check_public_key_literal_bytes(
            &keypair,
            None,
            Some(b"ZZZZZZ")
        ));
    }
}
