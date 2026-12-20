//! Encrypted backup files, for keeping a copy somewhere other than this server.
//!
//! The file is `AEROBK1\n` + argon2id salt (16 bytes) + ChaCha20-Poly1305 nonce (12 bytes) + ciphertext. The
//! plaintext is a list of files (`name`, `data`) and the file header is part of what the tag authenticates, so
//! a wrong passphrase, a damaged file and a tampered file all fail the same way. Only the two files a backup
//! holds are accepted back.
use argon2::Argon2;
use chacha20poly1305::aead::{Aead, KeyInit, Payload};
use chacha20poly1305::{ChaCha20Poly1305, Key, Nonce};

const MAGIC: &[u8; 8] = b"AEROBK1\n";
const ALLOWED: [&str; 2] = ["aerolith.db", "settings.toml"];
pub const MIN_PASSPHRASE: usize = 10;
const MAX_TOTAL: usize = 512 * 1024 * 1024;

fn key(pass: &str, salt: &[u8]) -> Result<[u8; 32], String> {
    let mut k = [0u8; 32];
    Argon2::default()
        .hash_password_into(pass.as_bytes(), salt, &mut k)
        .map_err(|e| e.to_string())?;
    Ok(k)
}

pub fn encrypt(pass: &str, files: &[(&str, Vec<u8>)]) -> Result<Vec<u8>, String> {
    if pass.chars().count() < MIN_PASSPHRASE {
        return Err(format!("the passphrase needs at least {MIN_PASSPHRASE} characters"));
    }
    let mut plain = Vec::new();
    let mut total = 0usize;
    for (name, data) in files {
        if !ALLOWED.contains(name) {
            return Err("unexpected file in a backup".into());
        }
        total += data.len();
        plain.push(name.len() as u8);
        plain.extend_from_slice(name.as_bytes());
        plain.extend_from_slice(&(data.len() as u64).to_le_bytes());
        plain.extend_from_slice(data);
    }
    if total > MAX_TOTAL {
        return Err("the backup is too large to encrypt in memory".into());
    }
    let salt: [u8; 16] = rand::random();
    let nonce: [u8; 12] = rand::random();
    let k = key(pass, &salt)?;
    let mut header = Vec::with_capacity(36);
    header.extend_from_slice(MAGIC);
    header.extend_from_slice(&salt);
    header.extend_from_slice(&nonce);
    let ct = ChaCha20Poly1305::new(Key::from_slice(&k))
        .encrypt(Nonce::from_slice(&nonce), Payload { msg: &plain, aad: &header })
        .map_err(|_| "encryption failed".to_string())?;
    header.extend_from_slice(&ct);
    Ok(header)
}

pub fn decrypt(pass: &str, blob: &[u8]) -> Result<Vec<(String, Vec<u8>)>, String> {
    const BAD: &str = "wrong passphrase, or this is not an AEROLITH backup file, or it is damaged";
    if blob.len() < 36 + 16 || &blob[..8] != MAGIC {
        return Err(BAD.into());
    }
    let (header, ct) = blob.split_at(36);
    let k = key(pass, &header[8..24])?;
    let plain = ChaCha20Poly1305::new(Key::from_slice(&k))
        .decrypt(Nonce::from_slice(&header[24..36]), Payload { msg: ct, aad: header })
        .map_err(|_| BAD.to_string())?;
    let mut out = vec![];
    let mut i = 0usize;
    while i < plain.len() {
        let n = *plain.get(i).ok_or(BAD)? as usize;
        let name = std::str::from_utf8(plain.get(i + 1..i + 1 + n).ok_or(BAD)?).map_err(|_| BAD)?;
        let at = i + 1 + n;
        let len = u64::from_le_bytes(plain.get(at..at + 8).ok_or(BAD)?.try_into().map_err(|_| BAD)?) as usize;
        let data = plain.get(at + 8..at + 8 + len).ok_or(BAD)?;
        if !ALLOWED.contains(&name) {
            return Err("the backup holds a file that does not belong to AEROLITH".into());
        }
        out.push((name.to_string(), data.to_vec()));
        i = at + 8 + len;
    }
    if !out.iter().any(|(n, _)| n == "aerolith.db") {
        return Err("the backup has no database".into());
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample() -> Vec<(&'static str, Vec<u8>)> {
        vec![
            ("aerolith.db", b"SQLite format 3\0 pretend".to_vec()),
            ("settings.toml", b"x = 1\n".to_vec()),
        ]
    }

    #[test]
    fn round_trips_and_hides_the_content() {
        let blob = encrypt("a long passphrase", &sample()).unwrap();
        assert!(!blob.windows(6).any(|w| w == b"SQLite"), "the plaintext must not appear");
        let back = decrypt("a long passphrase", &blob).unwrap();
        assert_eq!(back.len(), 2);
        assert_eq!(back[0].0, "aerolith.db");
        assert_eq!(back[1].1, b"x = 1\n");
        // a new encryption of the same data differs (fresh salt and nonce)
        assert_ne!(blob, encrypt("a long passphrase", &sample()).unwrap());
    }

    #[test]
    fn wrong_passphrase_damage_and_tampering_all_fail() {
        let blob = encrypt("a long passphrase", &sample()).unwrap();
        assert!(decrypt("another passphrase", &blob).is_err());
        let mut t = blob.clone();
        let last = t.len() - 1;
        t[last] ^= 1;
        assert!(decrypt("a long passphrase", &t).is_err(), "a changed byte in the data");
        let mut h = blob.clone();
        h[10] ^= 1;
        assert!(decrypt("a long passphrase", &h).is_err(), "a changed byte in the header");
        assert!(decrypt("a long passphrase", &blob[..40]).is_err(), "truncated");
        assert!(decrypt("a long passphrase", b"not a backup at all, just some text here.....").is_err());
    }

    #[test]
    fn short_passphrases_and_odd_file_names_are_refused() {
        assert!(encrypt("short", &sample()).is_err());
        assert!(encrypt("a long passphrase", &[("../etc/passwd", vec![1])]).is_err());
    }
}
