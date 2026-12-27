//! TOTP two-factor authentication (RFC 4226 HOTP / RFC 6238 TOTP).
//!
//! Parameters are the interoperable defaults every authenticator app
//! expects: HMAC-SHA1, 30-second period, 6 digits, 160-bit secret
//! encoded as unpadded base32 (RFC 4648). Verification accepts the
//! previous, current, and next time step (±1) to tolerate clock skew,
//! and compares candidate codes in constant time.
//!
//! Note: the secret is stored server-side (base32 in `users.totp_secret`)
//! because verification requires it. It is unrelated to the password or
//! file keys, so its disclosure does not weaken zero-knowledge storage;
//! it only removes the second factor. See SECURITY.md.

use std::collections::HashMap;
use std::sync::Mutex;

use hmac::{Hmac, Mac};
use rand::Rng;
use sha1::Sha1;
use subtle::ConstantTimeEq;

/// TOTP period in seconds.
pub const PERIOD_SECS: i64 = 30;
/// Number of digits in a code.
pub const DIGITS: u32 = 6;
/// Secret length in bytes (160 bits, RFC 4226 recommendation).
pub const SECRET_BYTES: usize = 20;

type HmacSha1 = Hmac<Sha1>;

/// Generate a fresh TOTP secret as unpadded base32 (32 characters).
/// Store it in `users.totp_secret` with `totp_enabled = 0` until the
/// user confirms with a valid code.
pub fn generate_secret() -> String {
    let bytes: [u8; SECRET_BYTES] = rand::rng().random();
    base32_encode(&bytes)
}

/// Build the `otpauth://` URL authenticator apps scan from a QR code.
/// `issuer` is shown by the app; `account` is the username.
pub fn otpauth_url(secret_b32: &str, account: &str, issuer: &str) -> String {
    format!(
        "otpauth://totp/{}:{}?secret={}&issuer={}&algorithm=SHA1&digits={}&period={}",
        percent_encode(issuer),
        percent_encode(account),
        percent_encode(secret_b32),
        percent_encode(issuer),
        DIGITS,
        PERIOD_SECS,
    )
}

/// Decode a stored secret, pinning its length to exactly
/// [`SECRET_BYTES`]. Anything else — empty, truncated, or a short
/// secret an attacker could brute-force — fails closed rather than
/// verifying codes against a weak/known key (an empty secret's codes
/// are computable by anyone).
fn decode_secret(secret_b32: &str) -> Option<Vec<u8>> {
    let secret = base32_decode(secret_b32)?;
    (secret.len() == SECRET_BYTES).then_some(secret)
}

/// The 6-digit code for the time step containing `unix_secs`.
/// Returns `None` if `secret_b32` is not a valid full-length secret.
pub fn code_at(secret_b32: &str, unix_secs: i64) -> Option<String> {
    let secret = decode_secret(secret_b32)?;
    Some(hotp(&secret, counter_for(unix_secs)))
}

/// Verify `code` against the secret at `unix_secs`, accepting ±1 step,
/// and return the time-step counter that matched. Callers that need
/// replay resistance persist the returned counter per user and reject
/// any code whose counter is not strictly greater than the last
/// accepted one (see [`ReplayGuard`]); without that, one observed code
/// is reusable for its whole ±1-step validity (~90 s) across login,
/// confirm, password change, and disable. Comparison is constant-time
/// over all three candidates; malformed codes (not exactly 6 ASCII
/// digits) and malformed/short secrets fail closed.
pub fn verify_counter(secret_b32: &str, code: &str, unix_secs: i64) -> Option<u64> {
    if code.len() != DIGITS as usize || !code.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    let secret = decode_secret(secret_b32)?;
    let counter = counter_for(unix_secs);
    // Evaluate all three candidates without early exit so timing does
    // not reveal which step matched.
    let mut matched = subtle::Choice::from(0u8);
    let mut matched_counter: u64 = 0;
    for offset in [-1i64, 0, 1] {
        let candidate_counter = counter.wrapping_add(offset as u64);
        let candidate = hotp(&secret, candidate_counter);
        // At counter 0 there is no previous step; the wrapping
        // candidate (u64::MAX) must never match.
        let in_range = subtle::Choice::from((counter > 0 || offset >= 0) as u8);
        let hit = candidate.as_bytes().ct_eq(code.as_bytes()) & in_range;
        // Branchless select of the matched counter.
        let mask = 0u64.wrapping_sub(hit.unwrap_u8() as u64);
        matched_counter = (matched_counter & !mask) | (candidate_counter & mask);
        matched |= hit;
    }
    (matched.unwrap_u8() == 1).then_some(matched_counter)
}

/// Verify `code` against the secret at `unix_secs`, accepting ±1 step.
/// Prefer [`verify_counter`] + replay tracking at login; this boolean
/// form cannot distinguish a fresh code from a replayed one.
pub fn verify(secret_b32: &str, code: &str, unix_secs: i64) -> bool {
    verify_counter(secret_b32, code, unix_secs).is_some()
}

/// In-memory TOTP replay guard: remembers the highest accepted
/// time-step counter per key (user id) and rejects any code at or
/// below it, so a single observed code works exactly once.
///
/// Coordinator wiring: hold one guard in app state and, at every TOTP
/// check (login, confirm, password change, disable), require
/// `verify_counter(...)` to return a counter this guard accepts.
/// Persisting the counter in the users table is stronger (survives
/// restart); this guard is the no-schema-change floor and still
/// closes the ~90 s replay window within a process lifetime.
#[derive(Debug, Default)]
pub struct ReplayGuard {
    last_accepted: Mutex<HashMap<String, u64>>,
}

impl ReplayGuard {
    pub fn new() -> Self {
        Self::default()
    }

    /// Record `counter` for `key`; returns `true` iff it is strictly
    /// newer than every previously accepted counter for that key.
    pub fn check_and_record(&self, key: &str, counter: u64) -> bool {
        let mut last = self.last_accepted.lock().expect("replay guard poisoned");
        match last.get(key) {
            Some(&previous) if counter <= previous => false,
            _ => {
                last.insert(key.to_string(), counter);
                true
            }
        }
    }
}

/// Verify `code` against the current system time.
pub fn verify_now(secret_b32: &str, code: &str) -> bool {
    verify(secret_b32, code, crate::db::now_unix())
}

fn counter_for(unix_secs: i64) -> u64 {
    // Negative timestamps (pre-1970) clamp to step 0 rather than wrapping.
    (unix_secs.max(0) / PERIOD_SECS) as u64
}

fn hotp(secret: &[u8], counter: u64) -> String {
    let mut mac = HmacSha1::new_from_slice(secret).expect("HMAC accepts any key length");
    mac.update(&counter.to_be_bytes());
    let digest = mac.finalize().into_bytes();
    // RFC 4226 dynamic truncation.
    let offset = (digest[19] & 0x0f) as usize;
    let binary = ((digest[offset] as u32 & 0x7f) << 24)
        | ((digest[offset + 1] as u32) << 16)
        | ((digest[offset + 2] as u32) << 8)
        | (digest[offset + 3] as u32);
    format!("{:0width$}", binary % 10u32.pow(DIGITS), width = DIGITS as usize)
}

const BASE32_ALPHABET: &[u8; 32] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";

/// RFC 4648 base32, uppercase, no padding.
pub fn base32_encode(data: &[u8]) -> String {
    let mut out = String::with_capacity(data.len().div_ceil(5) * 8);
    for chunk in data.chunks(5) {
        let mut buf = [0u8; 5];
        buf[..chunk.len()].copy_from_slice(chunk);
        let n = u64::from_be_bytes([0, 0, 0, buf[0], buf[1], buf[2], buf[3], buf[4]]);
        // Number of meaningful output chars per input length: 1->2, 2->4,
        // 3->5, 4->7, 5->8.
        let chars = [0, 2, 4, 5, 7, 8][chunk.len()];
        for i in 0..chars {
            let shift = 35 - 5 * i;
            out.push(BASE32_ALPHABET[((n >> shift) & 0x1f) as usize] as char);
        }
    }
    out
}

/// Decode base32, tolerating lowercase, whitespace, and `=` padding
/// (users paste secrets in all of these forms). Returns `None` on any
/// invalid character or impossible length.
pub fn base32_decode(input: &str) -> Option<Vec<u8>> {
    let mut values = Vec::with_capacity(input.len());
    for ch in input.chars() {
        match ch {
            'A'..='Z' => values.push(ch as u8 - b'A'),
            'a'..='z' => values.push(ch as u8 - b'a'),
            '2'..='7' => values.push(ch as u8 - b'2' + 26),
            '=' | ' ' | '\t' | '\n' | '\r' | '-' => {}
            _ => return None,
        }
    }
    // Valid unpadded lengths mod 8 are 0, 2, 4, 5, 7.
    if matches!(values.len() % 8, 1 | 3 | 6) {
        return None;
    }
    let mut out = Vec::with_capacity(values.len() * 5 / 8);
    for chunk in values.chunks(8) {
        let mut n: u64 = 0;
        for &v in chunk {
            n = (n << 5) | v as u64;
        }
        n <<= 40 - 5 * chunk.len();
        let bytes = n.to_be_bytes();
        let take = chunk.len() * 5 / 8;
        out.extend_from_slice(&bytes[3..3 + take]);
    }
    Some(out)
}

/// Percent-encode everything except RFC 3986 unreserved characters.
fn percent_encode(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for &b in s.as_bytes() {
        match b {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_' | b'.' | b'~' => {
                out.push(b as char)
            }
            _ => out.push_str(&format!("%{b:02X}")),
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    // RFC 6238 Appendix B test secret: ASCII "12345678901234567890".
    const RFC_SECRET_B32: &str = "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ";

    #[test]
    fn rfc6238_vectors_truncated_to_six_digits() {
        // (unix time, 8-digit RFC code) -> we check the low 6 digits.
        let vectors = [
            (59, "94287082"),
            (1_111_111_109, "07081804"),
            (1_111_111_111, "14050471"),
            (1_234_567_890, "89005924"),
            (2_000_000_000, "69279037"),
            (20_000_000_000, "65353130"),
        ];
        for (t, eight) in vectors {
            assert_eq!(code_at(RFC_SECRET_B32, t).unwrap(), &eight[2..], "t={t}");
        }
    }

    #[test]
    fn verify_accepts_adjacent_steps_only() {
        let t = 1_700_000_000;
        let current = code_at(RFC_SECRET_B32, t).unwrap();
        assert!(verify(RFC_SECRET_B32, &current, t));
        assert!(verify(RFC_SECRET_B32, &current, t + PERIOD_SECS));
        assert!(verify(RFC_SECRET_B32, &current, t - PERIOD_SECS));
        assert!(!verify(RFC_SECRET_B32, &current, t + 2 * PERIOD_SECS));
        assert!(!verify(RFC_SECRET_B32, &current, t - 2 * PERIOD_SECS));
    }

    #[test]
    fn verify_rejects_malformed_input() {
        assert!(!verify(RFC_SECRET_B32, "12345", 59));
        assert!(!verify(RFC_SECRET_B32, "1234567", 59));
        assert!(!verify(RFC_SECRET_B32, "abcdef", 59));
        assert!(!verify("!!!not-base32!!!", "287082", 59));
        assert!(!verify(RFC_SECRET_B32, "000000", 59));
    }

    #[test]
    fn base32_round_trip_and_tolerant_decode() {
        for len in 0..=32usize {
            let data: Vec<u8> = (0..len).map(|i| (i * 37 + 11) as u8).collect();
            let encoded = base32_encode(&data);
            assert_eq!(base32_decode(&encoded).unwrap(), data, "len={len}");
        }
        assert_eq!(
            base32_decode("gezdgnbv gy3tqojq").unwrap(),
            base32_decode("GEZDGNBVGY3TQOJQ").unwrap()
        );
        assert_eq!(base32_decode("MY======").unwrap(), b"f");
        assert_eq!(base32_decode("MZXW6===").unwrap(), b"foo");
        assert!(base32_decode("M").is_none());
        assert!(base32_decode("MZX").is_none());
    }

    #[test]
    fn verify_rejects_short_or_empty_secret_even_with_matching_code() {
        // Codes computed against an empty/short secret are public
        // knowledge; they must never verify.
        for secret_bytes in [&b""[..], b"short", &[7u8; 19], &[7u8; 21]] {
            let secret_b32 = base32_encode(secret_bytes);
            let code = hotp(secret_bytes, counter_for(1_700_000_000));
            assert!(!verify(&secret_b32, &code, 1_700_000_000));
            assert_eq!(code_at(&secret_b32, 1_700_000_000), None);
        }
        assert!(!verify("", &hotp(b"", 0), 0));
    }

    #[test]
    fn verify_counter_reports_step_and_replay_guard_burns_codes() {
        let t = 1_700_000_000;
        let code = code_at(RFC_SECRET_B32, t).unwrap();
        let counter = verify_counter(RFC_SECRET_B32, &code, t).unwrap();
        assert_eq!(counter, counter_for(t));
        // Same code presented in the next step still maps to the
        // original counter, so the guard rejects the replay.
        assert_eq!(
            verify_counter(RFC_SECRET_B32, &code, t + PERIOD_SECS),
            Some(counter)
        );
        let guard = ReplayGuard::new();
        assert!(guard.check_and_record("alice", counter));
        assert!(!guard.check_and_record("alice", counter));
        assert!(!guard.check_and_record("alice", counter - 1));
        assert!(guard.check_and_record("alice", counter + 1));
        // Other users are independent.
        assert!(guard.check_and_record("bob", counter));
        // No previous step exists at time 0.
        let wrapped = hotp(&base32_decode(RFC_SECRET_B32).unwrap(), u64::MAX);
        assert!(!verify(RFC_SECRET_B32, &wrapped, 0));
    }

    #[test]
    fn generated_secret_shape_and_url() {
        let secret = generate_secret();
        assert_eq!(secret.len(), 32);
        assert_eq!(base32_decode(&secret).unwrap().len(), SECRET_BYTES);
        let url = otpauth_url(&secret, "alice@example", "Umbra");
        assert!(url.starts_with("otpauth://totp/Umbra:alice%40example?secret="));
        assert!(url.contains("&issuer=Umbra&algorithm=SHA1&digits=6&period=30"));
    }
}
