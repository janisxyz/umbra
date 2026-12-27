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
        secret_b32,
        percent_encode(issuer),
        DIGITS,
        PERIOD_SECS,
    )
}

/// The 6-digit code for the time step containing `unix_secs`.
/// Returns `None` if `secret_b32` is not valid base32.
pub fn code_at(secret_b32: &str, unix_secs: i64) -> Option<String> {
    let secret = base32_decode(secret_b32)?;
    Some(hotp(&secret, counter_for(unix_secs)))
}

/// Verify `code` against the secret at `unix_secs`, accepting ±1 step.
/// Comparison is constant-time over all three candidates; malformed
/// codes (not exactly 6 ASCII digits) and malformed secrets fail closed.
pub fn verify(secret_b32: &str, code: &str, unix_secs: i64) -> bool {
    if code.len() != DIGITS as usize || !code.bytes().all(|b| b.is_ascii_digit()) {
        return false;
    }
    let Some(secret) = base32_decode(secret_b32) else {
        return false;
    };
    let counter = counter_for(unix_secs);
    // Evaluate all three candidates without early exit so timing does
    // not reveal which step matched.
    let mut matched = subtle::Choice::from(0u8);
    for offset in [-1i64, 0, 1] {
        let candidate = hotp(&secret, counter.wrapping_add(offset as u64));
        matched |= candidate.as_bytes().ct_eq(code.as_bytes());
    }
    matched.unwrap_u8() == 1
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
    fn generated_secret_shape_and_url() {
        let secret = generate_secret();
        assert_eq!(secret.len(), 32);
        assert_eq!(base32_decode(&secret).unwrap().len(), SECRET_BYTES);
        let url = otpauth_url(&secret, "alice@example", "Umbra");
        assert!(url.starts_with("otpauth://totp/Umbra:alice%40example?secret="));
        assert!(url.contains("&issuer=Umbra&algorithm=SHA1&digits=6&period=30"));
    }
}
