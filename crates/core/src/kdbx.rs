//! The KDBX container: header, key derivation, encryption and integrity.
//! Reads 3.1 and 4.x, writes 4.x.
use crate::xml::Elem;
use aes::cipher::{block_padding::Pkcs7, generic_array::GenericArray, BlockDecryptMut, BlockEncrypt, BlockEncryptMut, KeyInit, KeyIvInit, StreamCipher};
use base64::{engine::general_purpose::STANDARD as B64, Engine};
use hmac::{Hmac, Mac};
use rand::{rngs::OsRng, RngCore};
use sha2::{Digest, Sha256, Sha512};
use std::io::{Read, Write};
use subtle::ConstantTimeEq;
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

const SIG1: u32 = 0x9AA2_D903;
const SIG2: u32 = 0xB54B_FB67;
const AES: [u8; 16] = hex16("31c1f2e6bf714350be5805216afc5aff");
const TWOFISH: [u8; 16] = hex16("ad68f29f576f4bb9a36ad47af965346c");
const CHACHA: [u8; 16] = hex16("d6038a2b8b6f4cb5a524339a31dbb59a");
const KDF_AES3: [u8; 16] = hex16("c9d9f39a628a4460bf740d08c18a4fea");
const KDF_AES4: [u8; 16] = hex16("7c02bb8279a74ac0927d114a00648238");
const KDF_ARGON2D: [u8; 16] = hex16("ef636ddf8c29444b91f7a9a403e30a0c");
const KDF_ARGON2ID: [u8; 16] = hex16("9e298b1956db4773b23dfc3ec6f0a1e6");

/// A small file can expand enormously, so output is capped.
const MAX_PAYLOAD: u64 = 256 << 20;
const MAX_KDF_MEMORY: u64 = 2 << 30;
/// Argon2 memory times iterations, in bytes: about a minute of work.
const MAX_KDF_WORK: u64 = 512 << 30;
const MAX_AES_ROUNDS: u64 = 2_000_000_000;
const BLOCK: usize = 1 << 20;

const fn hex16(s: &str) -> [u8; 16] {
    const fn d(c: u8) -> u8 {
        if c <= b'9' { c - b'0' } else { c - b'a' + 10 }
    }
    let b = s.as_bytes();
    let mut out = [0; 16];
    let mut i = 0;
    while i < 16 {
        out[i] = d(b[i * 2]) << 4 | d(b[i * 2 + 1]);
        i += 1;
    }
    out
}

#[derive(Debug)]
pub enum Error {
    Io(std::io::Error),
    NotKdbx,
    UnsupportedVersion(u16, u16),
    Unsupported(&'static str),
    Corrupt(&'static str),
    WrongKey,
    KdfTooExpensive,
    InvalidKeyFile,
    InvalidText,
    ReadOnly,
    TooLarge,
    NotFound,
    HasPasskey,
    /// What was written did not read back identically; the file was not replaced.
    VerifyFailed,
}

impl std::fmt::Display for Error {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Error::Io(e) => match e.kind() {
                std::io::ErrorKind::NotFound => f.write_str("The file could not be found"),
                std::io::ErrorKind::PermissionDenied => f.write_str("There is no permission to use this file"),
                std::io::ErrorKind::StorageFull => f.write_str("The disk is full"),
                _ => write!(f, "{e}"),
            },
            Error::NotKdbx => f.write_str("This file is not a KeePass database"),
            Error::UnsupportedVersion(a, b) => write!(f, "KDBX version {a}.{b} is not supported"),
            Error::Unsupported(w) => write!(f, "This database uses {w}, which is not supported"),
            Error::Corrupt(w) => write!(f, "The database is damaged: {w}"),
            Error::WrongKey => f.write_str("The password or key file is incorrect"),
            Error::KdfTooExpensive => f.write_str("The key derivation settings of this database need too much memory or time"),
            Error::InvalidKeyFile => f.write_str("The key file is damaged"),
            Error::InvalidText => f.write_str("A field contains characters that cannot be saved"),
            Error::ReadOnly => f.write_str("KDBX 3 databases can only be opened read-only"),
            Error::TooLarge => f.write_str("The database is too large"),
            Error::NotFound => f.write_str("The item no longer exists"),
            Error::HasPasskey => f.write_str("The item already has a passkey"),
            Error::VerifyFailed => f.write_str("The saved data failed its check, so the file was left unchanged"),
        }
    }
}
impl std::error::Error for Error {}
impl From<std::io::Error> for Error {
    fn from(e: std::io::Error) -> Self {
        Error::Io(e)
    }
}

/// The hashed combination of password and key file.
#[derive(Clone, Zeroize, ZeroizeOnDrop, PartialEq, Eq)]
pub struct CompositeKey([u8; 32]);

impl CompositeKey {
    pub fn new(password: &str, key_file: Option<&[u8]>) -> Result<Self, Error> {
        let mut h = Sha256::new();
        // A key file alone is its own kind of key, not one with an empty password.
        if !password.is_empty() || key_file.is_none() {
            h.update(Zeroizing::new(<[u8; 32]>::from(Sha256::digest(password.as_bytes()))).as_slice());
        }
        if let Some(data) = key_file {
            h.update(key_file_key(data)?.as_slice());
        }
        Ok(CompositeKey(h.finalize().into()))
    }
}

fn unhex(s: &str) -> Option<Vec<u8>> {
    if s.len() % 2 != 0 || !s.bytes().all(|b| b.is_ascii_hexdigit()) {
        return None;
    }
    (0..s.len()).step_by(2).map(|i| u8::from_str_radix(&s[i..i + 2], 16).ok()).collect()
}

fn key_file_key(data: &[u8]) -> Result<Zeroizing<[u8; 32]>, Error> {
    let fixed = |v: Vec<u8>| <[u8; 32]>::try_from(Zeroizing::new(v).as_slice()).ok().map(Zeroizing::new);
    if let Ok(root) = Elem::parse(data) {
        if root.name == "KeyFile" {
            let value = root.child("Key").and_then(|k| k.child("Data")).ok_or(Error::InvalidKeyFile)?;
            let text = Zeroizing::new(value.text.split_whitespace().collect::<String>());
            let version = root.child("Meta").map_or("", |m| m.child_text("Version")).trim().to_owned();
            if version.starts_with("2") {
                let key = unhex(&text).and_then(fixed).ok_or(Error::InvalidKeyFile)?;
                if let Some(hash) = value.attr("Hash") {
                    if unhex(hash).as_deref() != Some(&Sha256::digest(key.as_slice())[..4]) {
                        return Err(Error::InvalidKeyFile);
                    }
                }
                return Ok(key);
            }
            return B64.decode(text.as_bytes()).ok().and_then(fixed).ok_or(Error::InvalidKeyFile);
        }
    }
    if data.len() == 32 {
        return fixed(data.to_vec()).ok_or(Error::InvalidKeyFile);
    }
    if data.len() == 64 {
        if let Some(k) = std::str::from_utf8(data).ok().and_then(unhex).and_then(fixed) {
            return Ok(k);
        }
    }
    Ok(Zeroizing::new(Sha256::digest(data).into()))
}

/// KeePass's typed dictionary. Values stay raw so unknown ones are written back unchanged.
#[derive(Clone, Default, PartialEq, Eq, Debug)]
pub struct VarDict(pub Vec<(u8, String, Vec<u8>)>);

impl VarDict {
    fn parse(data: &[u8]) -> Result<Self, Error> {
        let mut r = Bytes(data);
        if r.u16()? >> 8 != 1 {
            return Err(Error::Unsupported("a newer key derivation format"));
        }
        let mut items = Vec::new();
        loop {
            let kind = r.u8()?;
            if kind == 0 {
                return Ok(VarDict(items));
            }
            let n = r.u32()? as usize;
            let name = String::from_utf8(r.take(n)?.to_vec()).map_err(|_| Error::Corrupt("bad key derivation settings"))?;
            let n = r.u32()? as usize;
            items.push((kind, name, r.take(n)?.to_vec()));
        }
    }
    fn write(&self) -> Vec<u8> {
        let mut out = vec![0, 1];
        for (kind, name, value) in &self.0 {
            out.push(*kind);
            out.extend((name.len() as u32).to_le_bytes());
            out.extend(name.as_bytes());
            out.extend((value.len() as u32).to_le_bytes());
            out.extend(value);
        }
        out.push(0);
        out
    }
    fn get(&self, name: &str) -> Option<&[u8]> {
        self.0.iter().find(|i| i.1 == name).map(|i| i.2.as_slice())
    }
    fn set(&mut self, name: &str, value: Vec<u8>) {
        if let Some(i) = self.0.iter_mut().find(|i| i.1 == name) {
            i.2 = value;
        }
    }
    fn int(&self, name: &str) -> Result<u64, Error> {
        let bad = Error::Corrupt("bad key derivation settings");
        match self.get(name) {
            Some(v) if v.len() == 8 => Ok(u64::from_le_bytes(v.try_into().unwrap())),
            Some(v) if v.len() == 4 => Ok(u32::from_le_bytes(v.try_into().unwrap()) as u64),
            _ => Err(bad),
        }
    }
}

#[derive(Clone, PartialEq, Eq)]
pub struct Database {
    pub major: u16,
    pub minor: u16,
    cipher: [u8; 16],
    compressed: bool,
    kdf: VarDict,
    /// Outer header fields this app does not model, such as public custom data.
    outer: Vec<(u8, Vec<u8>)>,
    inner: Vec<(u8, Vec<u8>)>,
    /// Flag byte and content. Entries refer to these by index.
    pub binaries: Vec<(u8, Vec<u8>)>,
    pub doc: Elem,
}

struct Bytes<'a>(&'a [u8]);
impl<'a> Bytes<'a> {
    fn take(&mut self, n: usize) -> Result<&'a [u8], Error> {
        if n > self.0.len() {
            return Err(Error::Corrupt("the file is cut short"));
        }
        let (a, b) = self.0.split_at(n);
        self.0 = b;
        Ok(a)
    }
    fn u8(&mut self) -> Result<u8, Error> {
        Ok(self.take(1)?[0])
    }
    fn u16(&mut self) -> Result<u16, Error> {
        Ok(u16::from_le_bytes(self.take(2)?.try_into().unwrap()))
    }
    fn u32(&mut self) -> Result<u32, Error> {
        Ok(u32::from_le_bytes(self.take(4)?.try_into().unwrap()))
    }
}

fn random<const N: usize>() -> [u8; N] {
    let mut b = [0; N];
    OsRng.fill_bytes(&mut b);
    b
}

fn sha256(parts: &[&[u8]]) -> [u8; 32] {
    let mut h = Sha256::new();
    parts.iter().for_each(|p| h.update(p));
    h.finalize().into()
}

fn hmac_ok(key: &[u8], parts: &[&[u8]], tag: &[u8]) -> bool {
    hmac(key, parts).ct_eq(tag).into()
}
fn hmac(key: &[u8], parts: &[&[u8]]) -> [u8; 32] {
    let mut m = <Hmac<Sha256> as Mac>::new_from_slice(key).unwrap();
    parts.iter().for_each(|p| m.update(p));
    m.finalize().into_bytes().into()
}

/// The keys that follow from the slow derivation and one file's master seed.
struct Keys {
    cipher: Zeroizing<[u8; 32]>,
    mac: Zeroizing<[u8; 64]>,
}
impl Keys {
    fn new(seed: &[u8], transformed: &[u8; 32]) -> Self {
        let mut h = Sha512::new();
        h.update(seed);
        h.update(transformed);
        h.update([1]);
        Keys { cipher: Zeroizing::new(sha256(&[seed, transformed])), mac: Zeroizing::new(h.finalize().into()) }
    }
    fn block(&self, index: u64) -> Zeroizing<[u8; 64]> {
        let mut h = Sha512::new();
        h.update(index.to_le_bytes());
        h.update(self.mac.as_slice());
        Zeroizing::new(h.finalize().into())
    }
}

fn aes_kdf(key: &CompositeKey, seed: &[u8], rounds: u64) -> Result<Zeroizing<[u8; 32]>, Error> {
    if rounds > MAX_AES_ROUNDS {
        return Err(Error::KdfTooExpensive);
    }
    let cipher = aes::Aes256::new_from_slice(seed).map_err(|_| Error::Corrupt("bad key derivation settings"))?;
    let mut blocks = [GenericArray::clone_from_slice(&key.0[..16]), GenericArray::clone_from_slice(&key.0[16..])];
    for _ in 0..rounds {
        cipher.encrypt_blocks(&mut blocks);
    }
    let out = sha256(&[&blocks[0], &blocks[1]]);
    blocks.iter_mut().for_each(|b| b.as_mut_slice().zeroize());
    Ok(Zeroizing::new(out))
}

fn transform(key: &CompositeKey, kdf: &VarDict) -> Result<Zeroizing<[u8; 32]>, Error> {
    let bad = || Error::Corrupt("bad key derivation settings");
    let id = kdf.get("$UUID").ok_or_else(bad)?;
    let salt = kdf.get("S").ok_or_else(bad)?;
    if id == KDF_AES3 || id == KDF_AES4 {
        return aes_kdf(key, salt, kdf.int("R")?);
    }
    let algorithm = if id == KDF_ARGON2D {
        argon2::Algorithm::Argon2d
    } else if id == KDF_ARGON2ID {
        argon2::Algorithm::Argon2id
    } else {
        return Err(Error::Unsupported("an unknown key derivation function"));
    };
    let version = match kdf.int("V")? {
        0x10 => argon2::Version::V0x10,
        0x13 => argon2::Version::V0x13,
        _ => return Err(Error::Unsupported("an unknown Argon2 version")),
    };
    let (memory, rounds, lanes) = (kdf.int("M")?, kdf.int("I")?, kdf.int("P")?);
    if memory > MAX_KDF_MEMORY || rounds.checked_mul(memory).map_or(true, |w| w > MAX_KDF_WORK) {
        return Err(Error::KdfTooExpensive);
    }
    if kdf.get("K").is_some_and(|k| !k.is_empty()) || kdf.get("A").is_some_and(|k| !k.is_empty()) {
        return Err(Error::Unsupported("Argon2 secret or associated data"));
    }
    let params = argon2::Params::new(
        (memory / 1024) as u32,
        u32::try_from(rounds).map_err(|_| bad())?,
        u32::try_from(lanes).map_err(|_| bad())?,
        Some(32),
    )
    .map_err(|_| bad())?;
    let mut out = Zeroizing::new([0; 32]);
    argon2::Argon2::new(algorithm, version, params).hash_password_into(&key.0, salt, out.as_mut_slice()).map_err(|_| bad())?;
    Ok(out)
}

fn decrypt(cipher: &[u8; 16], key: &[u8; 32], iv: &[u8], mut data: Vec<u8>) -> Result<Zeroizing<Vec<u8>>, Error> {
    let bad = || Error::Corrupt("the encryption settings are invalid");
    if *cipher == CHACHA {
        chacha20::ChaCha20::new_from_slices(key, iv).map_err(|_| bad())?.apply_keystream(&mut data);
        return Ok(Zeroizing::new(data));
    }
    let n = if *cipher == AES {
        cbc::Decryptor::<aes::Aes256>::new_from_slices(key, iv).map_err(|_| bad())?.decrypt_padded_mut::<Pkcs7>(&mut data).map(|d| d.len())
    } else if *cipher == TWOFISH {
        cbc::Decryptor::<twofish::Twofish>::new_from_slices(key, iv).map_err(|_| bad())?.decrypt_padded_mut::<Pkcs7>(&mut data).map(|d| d.len())
    } else {
        return Err(Error::Unsupported("an unknown cipher"));
    }
    .map_err(|_| Error::WrongKey)?;
    data.truncate(n);
    Ok(Zeroizing::new(data))
}

fn encrypt(cipher: &[u8; 16], key: &[u8; 32], iv: &[u8], data: &[u8]) -> Result<Vec<u8>, Error> {
    let bad = |_| Error::Corrupt("the encryption settings are invalid");
    if *cipher == CHACHA {
        let mut out = data.to_vec();
        chacha20::ChaCha20::new_from_slices(key, iv).map_err(bad)?.apply_keystream(&mut out);
        Ok(out)
    } else if *cipher == AES {
        Ok(cbc::Encryptor::<aes::Aes256>::new_from_slices(key, iv).map_err(bad)?.encrypt_padded_vec_mut::<Pkcs7>(data))
    } else if *cipher == TWOFISH {
        Ok(cbc::Encryptor::<twofish::Twofish>::new_from_slices(key, iv).map_err(bad)?.encrypt_padded_vec_mut::<Pkcs7>(data))
    } else {
        Err(Error::Unsupported("an unknown cipher"))
    }
}

fn inner_stream(id: u32, key: &[u8]) -> Result<Box<dyn StreamCipher>, Error> {
    match id {
        2 => Ok(Box::new(
            salsa20::Salsa20::new_from_slices(&sha256(&[key]), &[0xE8, 0x30, 0x09, 0x4B, 0x97, 0x20, 0x5D, 0x2A]).unwrap(),
        )),
        3 => {
            let h = Sha512::digest(key);
            Ok(Box::new(chacha20::ChaCha20::new_from_slices(&h[..32], &h[32..44]).unwrap()))
        }
        _ => Err(Error::Unsupported("an unknown protection for passwords")),
    }
}

fn gunzip(data: &[u8]) -> Result<Zeroizing<Vec<u8>>, Error> {
    let mut out = Zeroizing::new(Vec::new());
    flate2::read::MultiGzDecoder::new(data)
        .take(MAX_PAYLOAD + 1)
        .read_to_end(&mut out)
        .map_err(|_| Error::Corrupt("the contents cannot be decompressed"))?;
    if out.len() as u64 > MAX_PAYLOAD {
        return Err(Error::TooLarge);
    }
    Ok(out)
}

fn unprotect(doc: &mut Elem, stream: &mut dyn StreamCipher) -> Result<(), Error> {
    doc.visit_mut(&mut |e| {
        if e.is_protected() {
            let mut data = B64.decode(e.text.trim()).map_err(|_| Error::Corrupt("a protected field is damaged"))?;
            stream.apply_keystream(&mut data);
            e.text = String::from_utf8(data).map_err(|_| Error::Corrupt("a protected field is damaged"))?;
        }
        Ok(())
    })
}

type Numbered = Vec<(u8, Vec<u8>)>;

/// KDBX 4's decrypted part: header fields, attachments and the tree.
fn read_inner(plain: &[u8]) -> Result<(Numbered, Numbered, Elem), Error> {
    let mut r = Bytes(plain);
    let (mut inner, mut binaries, mut stream_id, mut stream_key) = (Vec::new(), Vec::new(), 0, Vec::new());
    loop {
        let id = r.u8()?;
        let n = r.u32()? as usize;
        let v = r.take(n)?;
        match id {
            0 => break,
            1 => stream_id = Bytes(v).u32()?,
            2 => stream_key = v.to_vec(),
            3 => binaries.push((*v.first().ok_or(Error::Corrupt("an attachment is damaged"))?, v[1..].to_vec())),
            _ => inner.push((id, v.to_vec())),
        }
    }
    let mut doc = Elem::parse(r.0)?;
    unprotect(&mut doc, &mut *inner_stream(stream_id, &stream_key)?)?;
    stream_key.zeroize();
    Ok((inner, binaries, doc))
}

impl Database {
    /// A new KDBX 4.0 database with Argon2id and AES-256, as KeePassXC creates them.
    pub fn create(doc: Elem) -> Self {
        let kdf = VarDict(vec![
            (0x42, "$UUID".into(), KDF_ARGON2ID.to_vec()),
            (0x42, "S".into(), vec![0; 32]),
            (0x04, "P".into(), 2u32.to_le_bytes().to_vec()),
            (0x05, "M".into(), (64u64 << 20).to_le_bytes().to_vec()),
            (0x05, "I".into(), 10u64.to_le_bytes().to_vec()),
            (0x04, "V".into(), 0x13u32.to_le_bytes().to_vec()),
        ]);
        Database { major: 4, minor: 0, cipher: AES, compressed: true, kdf, outer: vec![], inner: vec![], binaries: vec![], doc }
    }

    pub fn read(data: &[u8], key: &CompositeKey) -> Result<Self, Error> {
        Self::read_with(data, |kdf| transform(key, kdf), key)
    }

    fn read_with(
        data: &[u8],
        derive: impl FnOnce(&VarDict) -> Result<Zeroizing<[u8; 32]>, Error>,
        key: &CompositeKey,
    ) -> Result<Self, Error> {
        let mut r = Bytes(data);
        if data.len() < 12 || r.u32()? != SIG1 || r.u32()? != SIG2 {
            return Err(Error::NotKdbx);
        }
        let (minor, major) = (r.u16()?, r.u16()?);
        match major {
            3 => return Self::read3(data, minor, key),
            4 if minor <= 1 => {}
            _ => return Err(Error::UnsupportedVersion(major, minor)),
        }
        let (mut cipher, mut compressed, mut seed, mut iv, mut kdf) = (None, false, None, None, None);
        let mut outer = Vec::new();
        loop {
            let id = r.u8()?;
            let n = r.u32()? as usize;
            let v = r.take(n)?;
            match id {
                0 => break,
                2 => cipher = Some(<[u8; 16]>::try_from(v).map_err(|_| Error::Corrupt("bad cipher"))?),
                3 => {
                    compressed = match v {
                        [0, 0, 0, 0] => false,
                        [1, 0, 0, 0] => true,
                        _ => return Err(Error::Unsupported("an unknown compression")),
                    }
                }
                4 => seed = Some(v),
                7 => iv = Some(v),
                11 => kdf = Some(VarDict::parse(v)?),
                _ => outer.push((id, v.to_vec())),
            }
        }
        let missing = || Error::Corrupt("the header is incomplete");
        let (cipher, seed, iv, kdf) = (cipher.ok_or_else(missing)?, seed.ok_or_else(missing)?, iv.ok_or_else(missing)?, kdf.ok_or_else(missing)?);
        let header = &data[..data.len() - r.0.len()];
        if r.take(32)? != sha256(&[header]) {
            return Err(Error::Corrupt("the header does not match its checksum"));
        }
        let tag = r.take(32)?;
        let keys = Keys::new(seed, &*derive(&kdf)?);
        if !hmac_ok(keys.block(u64::MAX).as_slice(), &[header], tag) {
            return Err(Error::WrongKey);
        }
        let mut payload = Vec::with_capacity(r.0.len());
        for index in 0u64.. {
            let tag = r.take(32)?;
            let n = r.take(4)?;
            let block = r.take(u32::from_le_bytes(n.try_into().unwrap()) as usize)?;
            if !hmac_ok(keys.block(index).as_slice(), &[&index.to_le_bytes(), n, block], tag) {
                return Err(Error::Corrupt("a data block does not match its checksum"));
            }
            if block.is_empty() {
                break;
            }
            payload.extend_from_slice(block);
        }
        let mut plain = decrypt(&cipher, &keys.cipher, iv, payload)?;
        if compressed {
            plain = gunzip(&plain)?;
        }
        let (inner, binaries, doc) = read_inner(&plain)?;
        Ok(Database { major, minor, cipher, compressed, kdf, outer, inner, binaries, doc })
    }

    fn read3(data: &[u8], minor: u16, key: &CompositeKey) -> Result<Self, Error> {
        let mut r = Bytes(&data[12..]);
        let mut fields: [Option<&[u8]>; 11] = [None; 11];
        loop {
            let id = r.u8()? as usize;
            let n = r.u16()? as usize;
            let v = r.take(n)?;
            if id == 0 {
                break;
            }
            if id < 11 {
                fields[id] = Some(v);
            }
        }
        let get = |i: usize| fields[i].ok_or(Error::Corrupt("the header is incomplete"));
        let header = &data[..data.len() - r.0.len()];
        let cipher = <[u8; 16]>::try_from(get(2)?).map_err(|_| Error::Corrupt("bad cipher"))?;
        let compressed = Bytes(get(3)?).u32()? == 1;
        let rounds = u64::from_le_bytes(get(6)?.try_into().map_err(|_| Error::Corrupt("bad key derivation settings"))?);
        let transformed = aes_kdf(key, get(5)?, rounds)?;
        let master = Zeroizing::new(sha256(&[get(4)?, transformed.as_slice()]));
        let plain = decrypt(&cipher, &master, get(7)?, r.0.to_vec())?;
        let start = get(9)?;
        if start.len() != 32 || plain.len() < 32 || plain[..32] != *start {
            return Err(Error::WrongKey);
        }
        let mut r = Bytes(&plain[32..]);
        let mut payload = Zeroizing::new(Vec::new());
        loop {
            r.u32()?;
            let hash = r.take(32)?;
            let n = r.u32()? as usize;
            if n == 0 {
                break;
            }
            let block = r.take(n)?;
            if hash != sha256(&[block]) {
                return Err(Error::Corrupt("a data block does not match its checksum"));
            }
            payload.extend_from_slice(block);
        }
        if compressed {
            payload = gunzip(&payload)?;
        }
        let mut doc = Elem::parse(&payload)?;
        unprotect(&mut doc, &mut *inner_stream(Bytes(get(10)?).u32()?, get(8)?)?)?;
        if let Some(h) = doc.child("Meta").and_then(|m| m.child("HeaderHash")).filter(|h| !h.text.is_empty()) {
            if B64.decode(&h.text).ok().as_deref() != Some(&sha256(&[header])[..]) {
                return Err(Error::Corrupt("the header does not match its checksum"));
            }
        }
        Ok(Database { major: 3, minor, cipher, compressed, kdf: VarDict::default(), outer: vec![], inner: vec![], binaries: vec![], doc })
    }

    /// Encrypts with fresh seeds, then reads the result back and compares it before returning it.
    pub fn write(&self, key: &CompositeKey) -> Result<Vec<u8>, Error> {
        if self.major != 4 {
            return Err(Error::ReadOnly);
        }
        let seed: [u8; 32] = random();
        let iv = if self.cipher == CHACHA { random::<12>().to_vec() } else { random::<16>().to_vec() };
        let mut kdf = self.kdf.clone();
        kdf.set("S", random::<32>().to_vec());
        let transformed = transform(key, &kdf)?;
        let keys = Keys::new(&seed, &transformed);

        let mut out = Vec::new();
        out.extend(SIG1.to_le_bytes());
        out.extend(SIG2.to_le_bytes());
        out.extend(self.minor.to_le_bytes());
        out.extend(self.major.to_le_bytes());
        let mut field = |id: u8, v: &[u8]| {
            out.push(id);
            out.extend((v.len() as u32).to_le_bytes());
            out.extend(v);
        };
        field(2, &self.cipher);
        field(3, &(self.compressed as u32).to_le_bytes());
        field(4, &seed);
        field(7, &iv);
        field(11, &kdf.write());
        self.outer.iter().for_each(|(id, v)| field(*id, v));
        field(0, b"\r\n\r\n");
        let (hash, tag) = (sha256(&[&out]), hmac(keys.block(u64::MAX).as_slice(), &[&out]));
        out.extend(hash);
        out.extend(tag);

        let stream_key = Zeroizing::new(random::<64>());
        let mut plain = Zeroizing::new(Vec::new());
        let mut field = |id: u8, parts: &[&[u8]]| {
            plain.push(id);
            plain.extend((parts.iter().map(|p| p.len()).sum::<usize>() as u32).to_le_bytes());
            parts.iter().for_each(|p| plain.extend_from_slice(p));
        };
        field(1, &[&3u32.to_le_bytes()]);
        field(2, &[stream_key.as_slice()]);
        self.inner.iter().for_each(|(id, v)| field(*id, &[v]));
        self.binaries.iter().for_each(|(flag, v)| field(3, &[&[*flag], v]));
        field(0, &[]);
        let mut stream = inner_stream(3, stream_key.as_slice())?;
        let mut xml = Zeroizing::new(String::from("<?xml version=\"1.0\" encoding=\"utf-8\" standalone=\"yes\"?>\n"));
        self.doc.write(&mut xml, &mut |s| {
            let mut data = s.as_bytes().to_vec();
            stream.apply_keystream(&mut data);
            B64.encode(data)
        })?;
        plain.extend_from_slice(xml.as_bytes());
        if self.compressed {
            if plain.len() as u64 > MAX_PAYLOAD {
                return Err(Error::TooLarge);
            }
            let mut gz = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::default());
            gz.write_all(&plain)?;
            plain = Zeroizing::new(gz.finish()?);
        }
        let payload = encrypt(&self.cipher, &keys.cipher, &iv, &plain)?;
        for (index, block) in payload.chunks(BLOCK).chain(std::iter::once(&[][..])).enumerate() {
            let (index, n) = (index as u64, (block.len() as u32).to_le_bytes());
            out.extend(hmac(keys.block(index).as_slice(), &[&index.to_le_bytes(), &n, block]));
            out.extend(n);
            out.extend(block);
        }

        let back = Self::read_with(&out, |_| Ok(transformed.clone()), key)?;
        if back.doc != self.doc || back.binaries != self.binaries || back.outer != self.outer || back.inner != self.inner {
            return Err(Error::VerifyFailed);
        }
        Ok(out)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use rand::{rngs::StdRng, Rng, SeedableRng};

    /// The parts that the integrity check guards, so damage from outside never gets this far.
    #[test]
    fn fuzz_inner_parts() {
        let key = CompositeKey::new("x", None).unwrap();
        let mut db = Database::create(Elem::with_kids("KeePassFile", vec![Elem::with_text("a", "b")]));
        db.kdf = VarDict(vec![(0x42, "$UUID".into(), KDF_AES4.to_vec()), (0x42, "S".into(), vec![0; 32]), (5, "R".into(), 1u64.to_le_bytes().to_vec())]);
        db.binaries = vec![(1, vec![1, 2, 3])];
        let back = Database::read(&db.write(&key).unwrap(), &key).unwrap(); // with a new salt
        assert!(back.doc == db.doc && back.binaries == db.binaries);

        let mut plain = vec![1, 4, 0, 0, 0, 3, 0, 0, 0, 2, 3, 0, 0, 0, 7, 7, 7, 3, 2, 0, 0, 0, 1, 9, 0, 0, 0, 0, 0];
        plain.extend(b"<KeePassFile><a Protected=\"True\"></a><b>c</b></KeePassFile>");
        assert_eq!(read_inner(&plain).unwrap().1, [(1, vec![9])]);
        let dict = db.kdf.write();
        for seed in 0..200_000 {
            let mut r = StdRng::seed_from_u64(seed);
            for data in [&plain, &dict] {
                let mut d = data.clone();
                for _ in 0..r.gen_range(1..5) {
                    let at = r.gen_range(0..d.len());
                    d[at] = if r.gen() { r.gen() } else { *[0, 1, 255].get(r.gen_range(0..3)).unwrap() };
                }
                d.truncate(r.gen_range(d.len() / 2..=d.len()));
                let _ = (read_inner(&d), VarDict::parse(&d));
            }
        }
    }
}
