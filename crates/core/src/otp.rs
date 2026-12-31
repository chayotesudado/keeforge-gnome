//! Time-based codes in the formats KeePass programs store them in.
use crate::vault::{now, Entry};
use hmac::{Hmac, Mac};
use zeroize::Zeroizing;

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Algorithm {
    Sha1,
    Sha256,
    Sha512,
}

#[derive(Clone)]
pub struct Otp {
    secret: Zeroizing<Vec<u8>>,
    pub period: u64,
    pub digits: u32,
    pub algorithm: Algorithm,
    pub steam: bool,
}

pub fn base32(s: &str) -> Option<Vec<u8>> {
    let (mut out, mut bits, mut n) = (Vec::new(), 0u32, 0);
    for c in s.chars().filter(|c| !c.is_whitespace() && *c != '-' && *c != '=') {
        let v = match c.to_ascii_uppercase() {
            c @ 'A'..='Z' => c as u32 - 65,
            c @ '2'..='7' => c as u32 - 24,
            _ => return None,
        };
        bits = bits << 5 | v;
        n += 5;
        if n >= 8 {
            n -= 8;
            out.push((bits >> n) as u8);
            bits &= (1 << n) - 1;
        }
    }
    (!out.is_empty()).then_some(out)
}

fn percent_decode(s: &str) -> String {
    let b = s.as_bytes();
    let (mut out, mut i) = (Vec::new(), 0);
    while i < b.len() {
        let hex = (b[i] == b'%').then(|| s.get(i + 1..i + 3).and_then(|h| u8::from_str_radix(h, 16).ok())).flatten();
        match hex {
            Some(v) => {
                out.push(v);
                i += 3;
            }
            None => {
                out.push(b[i]);
                i += 1;
            }
        }
    }
    String::from_utf8_lossy(&out).into_owned()
}

impl Otp {
    fn new(secret: Vec<u8>) -> Self {
        Otp { secret: Zeroizing::new(secret), period: 30, digits: 6, algorithm: Algorithm::Sha1, steam: false }
    }
    fn checked(self) -> Option<Self> {
        ((1..=86_400).contains(&self.period) && (1..=10).contains(&self.digits)).then_some(self)
    }

    /// Reads an `otpauth://totp/` address, KeeOTP's `key=…` text, or a bare Base32 secret.
    pub fn parse(text: &str) -> Option<Self> {
        let text = text.trim();
        let query = match text.strip_prefix("otpauth://") {
            Some(rest) => {
                if !rest.starts_with("totp/") {
                    return None;
                }
                rest.split_once('?')?.1
            }
            None if text.contains('=') && text.contains("key=") => text,
            None => return Self::new(base32(text)?).checked(),
        };
        let get = |names: &[&str]| {
            query.split('&').filter_map(|p| p.split_once('=')).find(|(k, _)| names.contains(&k.to_ascii_lowercase().as_str())).map(|(_, v)| percent_decode(v))
        };
        let mut otp = Self::new(base32(&get(&["secret", "key"])?)?);
        if let Some(p) = get(&["period", "step"]) {
            otp.period = p.parse().ok()?;
        }
        if let Some(d) = get(&["digits", "size"]) {
            otp.digits = d.parse().ok()?;
        }
        if let Some(a) = get(&["algorithm", "otphashmode"]) {
            otp.algorithm = algorithm(&a)?;
        }
        otp.steam = get(&["encoder"]).is_some_and(|e| e == "steam");
        otp.checked()
    }

    pub fn from_entry(e: &Entry) -> Option<Self> {
        if let Some(f) = e.field("otp").filter(|f| !f.value.is_empty()) {
            return Self::parse(f.value);
        }
        if let Some(f) = e.field("TOTP Seed").filter(|f| !f.value.is_empty()) {
            let mut otp = Self::new(base32(f.value)?);
            let mut settings = e.get("TOTP Settings").split(';');
            if let Some(p) = settings.next().filter(|p| !p.is_empty()) {
                otp.period = p.parse().ok()?;
            }
            match settings.next() {
                Some("S") => (otp.steam, otp.digits) = (true, 5),
                Some(d) if !d.is_empty() => otp.digits = d.parse().ok()?,
                _ => {}
            }
            return otp.checked();
        }
        use base64::Engine;
        let get = |n: &str| Some(e.get(n)).filter(|v| !v.is_empty());
        let secret = if let Some(s) = get("TimeOtp-Secret") {
            s.as_bytes().to_vec()
        } else if let Some(s) = get("TimeOtp-Secret-Hex") {
            let s: String = s.split_whitespace().collect();
            (0..s.len()).step_by(2).map(|i| s.get(i..i + 2).and_then(|h| u8::from_str_radix(h, 16).ok())).collect::<Option<_>>()?
        } else if let Some(s) = get("TimeOtp-Secret-Base32") {
            base32(s)?
        } else {
            base64::engine::general_purpose::STANDARD.decode(get("TimeOtp-Secret-Base64")?.trim()).ok()?
        };
        let mut otp = Self::new(secret);
        if let Some(p) = get("TimeOtp-Period") {
            otp.period = p.parse().ok()?;
        }
        if let Some(d) = get("TimeOtp-Length") {
            otp.digits = d.parse().ok()?;
        }
        if let Some(a) = get("TimeOtp-Algorithm") {
            otp.algorithm = algorithm(a)?;
        }
        otp.checked()
    }

    pub fn code_at(&self, unix: u64) -> String {
        let counter = (unix / self.period).to_be_bytes();
        macro_rules! mac {
            ($h:ty) => {{
                let mut m = <Hmac<$h> as Mac>::new_from_slice(&self.secret).unwrap();
                m.update(&counter);
                m.finalize().into_bytes().to_vec()
            }};
        }
        let h = match self.algorithm {
            Algorithm::Sha1 => mac!(sha1::Sha1),
            Algorithm::Sha256 => mac!(sha2::Sha256),
            Algorithm::Sha512 => mac!(sha2::Sha512),
        };
        let at = (h[h.len() - 1] & 15) as usize;
        let mut n = u32::from_be_bytes(h[at..at + 4].try_into().unwrap()) & 0x7fff_ffff;
        if self.steam {
            const CHARS: &[u8] = b"23456789BCDFGHJKMNPQRTVWXY";
            return (0..5)
                .map(|_| {
                    let c = CHARS[n as usize % CHARS.len()] as char;
                    n /= CHARS.len() as u32;
                    c
                })
                .collect();
        }
        format!("{:0w$}", n as u64 % 10u64.pow(self.digits), w = self.digits as usize)
    }
    pub fn code(&self) -> String {
        self.code_at(now() as u64)
    }
    pub fn seconds_left(&self) -> u64 {
        self.period - now() as u64 % self.period
    }
}

fn algorithm(s: &str) -> Option<Algorithm> {
    match s.to_ascii_uppercase().replace(['-', '_'], "").trim_start_matches("HMAC") {
        "SHA1" => Some(Algorithm::Sha1),
        "SHA256" => Some(Algorithm::Sha256),
        "SHA512" => Some(Algorithm::Sha512),
        _ => None,
    }
}
