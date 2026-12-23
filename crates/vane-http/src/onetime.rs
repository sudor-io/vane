//! One-time codes as authenticator apps generate them (RFC 6238, SHA-1).

use std::sync::Mutex;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

pub struct OneTimeCodes {
    secret: Vec<u8>,
    digits: u32,
    period: u64,
    /// Time window of the last code handed out.
    used: Mutex<Option<u64>>,
}

impl OneTimeCodes {
    /// `secret` is base32, with or without spaces and padding.
    pub fn new(secret: &str, digits: u32, period: u64) -> Result<Self, String> {
        if !(6..=8).contains(&digits) || period == 0 {
            return Err("session.totp_digits must be 6 to 8 and totp_period_secs above 0".into());
        }
        Ok(Self {
            secret: base32(secret)?,
            digits,
            period,
            used: Mutex::new(None),
        })
    }

    fn at(&self, window: u64) -> String {
        let key = ring::hmac::Key::new(ring::hmac::HMAC_SHA1_FOR_LEGACY_USE_ONLY, &self.secret);
        let hash = ring::hmac::sign(&key, &window.to_be_bytes());
        let hash = hash.as_ref();
        let at = (hash[hash.len() - 1] & 15) as usize;
        let number = u32::from_be_bytes([hash[at] & 127, hash[at + 1], hash[at + 2], hash[at + 3]]);
        format!(
            "{:0width$}",
            number % 10u32.pow(self.digits),
            width = self.digits as usize
        )
    }

    /// A code that was not handed out before. Servers accept each code once,
    /// so a second login in the same time window waits for the next one.
    pub async fn next(&self) -> String {
        loop {
            let now = SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap_or_default();
            let window = now.as_secs() / self.period;
            {
                let mut used = self.used.lock().unwrap();
                if used.is_none_or(|last| window > last) {
                    *used = Some(window);
                    return self.at(window);
                }
            }
            let next = Duration::from_secs((window + 1) * self.period);
            tokio::time::sleep(next.saturating_sub(now) + Duration::from_millis(50)).await;
        }
    }
}

fn base32(text: &str) -> Result<Vec<u8>, String> {
    let mut out = Vec::new();
    let (mut bits, mut count) = (0u32, 0);
    for c in text.trim_end_matches('=').chars() {
        let value = match c.to_ascii_uppercase() {
            ' ' | '-' => continue,
            c @ 'A'..='Z' => c as u32 - 'A' as u32,
            c @ '2'..='7' => c as u32 - '2' as u32 + 26,
            // The value itself is a secret and stays out of the message.
            _ => return Err("session.totp_secret is not valid base32".into()),
        };
        bits = bits << 5 | value;
        count += 5;
        if count >= 8 {
            count -= 8;
            out.push((bits >> count) as u8);
            bits &= (1 << count) - 1;
        }
    }
    match out.is_empty() {
        true => Err("session.totp_secret is empty".into()),
        false => Ok(out),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn codes_match_the_standard() {
        // RFC 6238, appendix B; the secret is "12345678901234567890".
        let secret = "GEZD GNBV GY3T QOJQ GEZD GNBV GY3T QOJQ";
        let codes = OneTimeCodes::new(secret, 8, 30).unwrap();
        for (time, code) in [
            (59, "94287082"),
            (1111111109, "07081804"),
            (20000000000, "65353130"),
        ] {
            assert_eq!(codes.at(time / 30), code);
        }
        assert_eq!(OneTimeCodes::new(secret, 6, 30).unwrap().at(1), "287082");
        assert!(OneTimeCodes::new("not base32!", 6, 30).is_err());
        assert!(OneTimeCodes::new("", 6, 30).is_err());
    }

    #[tokio::test]
    async fn a_code_is_used_once() {
        let codes = OneTimeCodes::new("GEZDGNBVGY3TQOJQ", 6, 1).unwrap();
        let start = std::time::Instant::now();
        let (a, b) = (codes.next().await, codes.next().await);
        assert_ne!(a, b);
        assert!(start.elapsed() < Duration::from_secs(3));
    }
}
