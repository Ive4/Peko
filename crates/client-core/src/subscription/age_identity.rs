use age::{DecryptError, Identity};
use age_core::format::{FILE_KEY_BYTES, FileKey, Stanza};
use anyhow::{Result, anyhow, bail, ensure};
use base64::{Engine, engine::general_purpose::STANDARD_NO_PAD};
use bech32::{Bech32, primitives::decode::CheckedHrpstring};
use hpke::{
    Deserializable, HpkeError, Kem, OpModeR, aead::ChaCha20Poly1305, kdf::HkdfSha256,
    kem::XWingRejectNonContrib,
};
use std::io::Read;
use zeroize::Zeroizing;

const HYBRID_HRP: &str = "AGE-SECRET-KEY-PQ-";
const HYBRID_TAG: &str = "mlkem768x25519";
const HYBRID_INFO: &[u8] = b"age-encryption.org/mlkem768x25519";
const HYBRID_KEY_WORDS: usize = (32_usize * 8).div_ceil(5);
const POLY1305_TAG_BYTES: usize = 16;

pub(super) fn is_age_payload(bytes: &[u8]) -> bool {
    bytes.starts_with(b"-----BEGIN AGE ENCRYPTED FILE-----")
        || bytes.starts_with(b"age-encryption.org/v1")
}

fn age_identities(secret: &str) -> Result<Vec<Box<dyn Identity>>> {
    let identities = secret
        .lines()
        .map(str::trim)
        .filter(|line| !line.is_empty() && !line.starts_with('#'))
        .map(parse)
        .collect::<Result<Vec<_>>>()?;
    if identities.is_empty() {
        bail!("An age secret key is required to decrypt this profile");
    }
    Ok(identities)
}

pub(super) fn valid_age_identity(secret: &str) -> bool {
    age_identities(secret).is_ok()
}

/// Decrypt an age-encrypted payload up to `max_bytes + 1` bytes so the caller
/// can distinguish an oversized plaintext from a decryption failure without
/// buffering unbounded output.
pub(super) fn decrypt_bytes(bytes: &[u8], secret: &str, max_bytes: usize) -> Result<Vec<u8>> {
    if !is_age_payload(bytes) {
        return Ok(bytes.to_vec());
    }
    let identities = age_identities(secret)?;
    let input = age::armor::ArmoredReader::new(bytes);
    let decryptor = age::Decryptor::new(input)?;
    let reader = decryptor.decrypt(identities.iter().map(Box::as_ref))?;
    let mut output = Vec::new();
    reader
        .take((max_bytes as u64).saturating_add(1))
        .read_to_end(&mut output)?;
    Ok(output)
}

fn parse(line: &str) -> Result<Box<dyn Identity>> {
    if line.starts_with("AGE-SECRET-KEY-PQ-1") {
        return Ok(Box::new(HybridIdentity::parse(line)?));
    }
    let identity = line
        .parse::<age::x25519::Identity>()
        .map_err(anyhow::Error::msg)?;
    Ok(Box::new(identity))
}

struct HybridIdentity(<XWingRejectNonContrib as Kem>::PrivateKey);

impl HybridIdentity {
    fn parse(line: &str) -> Result<Self> {
        let invalid = || anyhow!("Invalid age hybrid secret key");
        let encoded = CheckedHrpstring::new::<Bech32>(line).map_err(|_| invalid())?;
        let words = encoded.data_part_ascii_no_checksum();
        // Q and S encode the last seed bit followed by four zero padding bits.
        ensure!(
            encoded.hrp().as_str() == HYBRID_HRP
                && words.len() == HYBRID_KEY_WORDS
                && matches!(words.last(), Some(b'Q' | b'S')),
            "Invalid age hybrid secret key"
        );
        let secret = Zeroizing::new(encoded.byte_iter().collect::<Vec<_>>());
        let key = <XWingRejectNonContrib as Kem>::PrivateKey::from_bytes(&secret)
            .map_err(|_| invalid())?;
        Ok(Self(key))
    }
}

impl Identity for HybridIdentity {
    fn unwrap_stanza(&self, stanza: &Stanza) -> Option<Result<FileKey, DecryptError>> {
        if stanza.tag != HYBRID_TAG {
            return None;
        }
        let [encapped_key] = stanza.args.as_slice() else {
            return Some(Err(DecryptError::InvalidHeader));
        };
        if stanza.body.len() != FILE_KEY_BYTES + POLY1305_TAG_BYTES {
            return Some(Err(DecryptError::InvalidHeader));
        }
        let Some(encapped_key) = STANDARD_NO_PAD
            .decode(encapped_key)
            .ok()
            .and_then(|key| <XWingRejectNonContrib as Kem>::EncappedKey::from_bytes(&key).ok())
        else {
            return Some(Err(DecryptError::InvalidHeader));
        };
        match hpke::single_shot_open::<ChaCha20Poly1305, HkdfSha256, XWingRejectNonContrib>(
            &OpModeR::Base,
            &self.0,
            &encapped_key,
            HYBRID_INFO,
            &stanza.body,
            b"",
        ) {
            Ok(key) => {
                let key = Zeroizing::new(key);
                Some(Ok(FileKey::init_with_mut(|file_key| {
                    file_key.copy_from_slice(&key);
                })))
            }
            Err(HpkeError::OpenError) => None,
            Err(_) => Some(Err(DecryptError::InvalidHeader)),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use age::secrecy::ExposeSecret;
    use bech32::{ByteIterExt, Fe32, Fe32IterExt, Hrp};
    use std::io::Write;

    fn encrypt_x25519(
        identity: &age::x25519::Identity,
        plaintext: &[u8],
        armored: bool,
    ) -> Vec<u8> {
        let recipient = identity.to_public();
        let encryptor =
            age::Encryptor::with_recipients(std::iter::once(&recipient as &dyn age::Recipient))
                .unwrap();
        let mut out = Vec::new();
        if armored {
            let armor =
                age::armor::ArmoredWriter::wrap_output(&mut out, age::armor::Format::AsciiArmor)
                    .unwrap();
            let mut writer = encryptor.wrap_output(armor).unwrap();
            writer.write_all(plaintext).unwrap();
            writer.finish().unwrap().finish().unwrap();
        } else {
            let mut writer = encryptor.wrap_output(&mut out).unwrap();
            writer.write_all(plaintext).unwrap();
            writer.finish().unwrap();
        }
        out
    }

    fn hybrid_key_from_seed(seed: &[u8; 32]) -> String {
        let hrp = Hrp::parse_unchecked(HYBRID_HRP);
        bech32::encode_upper::<Bech32>(hrp, seed).unwrap()
    }

    #[test]
    fn classic_x25519_parse_validate_and_decrypt_armored_and_binary() {
        let identity = age::x25519::Identity::generate();
        let secret = identity.to_string();
        let wrapped = format!("# comment\n\n  {}  \n", secret.expose_secret());
        assert!(valid_age_identity(&wrapped));
        assert!(!valid_age_identity(""));
        assert!(!valid_age_identity("# comment only\n"));
        assert!(!valid_age_identity("not-a-key"));

        let plaintext = b"proxies: []\n";
        for armored in [true, false] {
            let encrypted = encrypt_x25519(&identity, plaintext, armored);
            assert!(is_age_payload(&encrypted));
            let decrypted = decrypt_bytes(&encrypted, &wrapped, 1024).unwrap();
            assert_eq!(decrypted, plaintext);
        }
        assert!(!is_age_payload(plaintext));
        assert_eq!(
            decrypt_bytes(plaintext, "ignored", 1024).unwrap(),
            plaintext
        );
    }

    #[test]
    fn hybrid_identity_validates_syntax_padding_and_checksum() {
        let valid_key = hybrid_key_from_seed(&[0x42; 32]);
        assert!(valid_key.starts_with("AGE-SECRET-KEY-PQ-1"));
        assert!(valid_age_identity(&valid_key));
        assert!(parse(&valid_key).is_ok());

        // Valid bech32 checksum, but final 5-bit word has non-zero padding bits (Fe32::P).
        let hrp = Hrp::parse_unchecked(HYBRID_HRP);
        let mut fes: Vec<Fe32> = [0x42u8; 32].into_iter().bytes_to_fes().collect();
        *fes.last_mut().unwrap() = Fe32::P;
        let bad_padding: String = fes
            .into_iter()
            .with_checksum::<Bech32>(&hrp)
            .chars()
            .collect::<String>()
            .to_ascii_uppercase();
        assert!(!valid_age_identity(&bad_padding));

        // Corrupt last checksum character while keeping uppercase bech32 alphabet.
        let mut bad_checksum = valid_key.clone();
        let last = bad_checksum.pop().unwrap();
        bad_checksum.push(if last == 'Q' { 'P' } else { 'Q' });
        assert!(!valid_age_identity(&bad_checksum));
    }

    #[test]
    fn hybrid_identity_rejects_non_contributory_all_zero_encapped_key() {
        let valid_key = hybrid_key_from_seed(&[0x42; 32]);
        let identity = parse(&valid_key).unwrap();
        let stanza = Stanza {
            tag: HYBRID_TAG.into(),
            args: vec![STANDARD_NO_PAD.encode([0; 1120])],
            body: vec![0; FILE_KEY_BYTES + POLY1305_TAG_BYTES],
        };
        assert!(matches!(
            identity.unwrap_stanza(&stanza),
            Some(Err(DecryptError::InvalidHeader))
        ));
    }

    #[test]
    fn decrypt_bytes_preserves_max_bytes_plus_one_for_caller_size_error() {
        let identity = age::x25519::Identity::generate();
        let secret = identity.to_string();
        let payload = vec![b'x'; 64];
        let encrypted = encrypt_x25519(&identity, &payload, false);
        let truncated = decrypt_bytes(&encrypted, secret.expose_secret(), 16).unwrap();
        assert_eq!(truncated.len(), 17);

        let wrapped_key = super::super::AgeSecretKey::parse(secret.expose_secret()).unwrap();
        let oversized = vec![b'y'; super::super::super::LIMIT + 10];
        let encrypted_big = encrypt_x25519(&identity, &oversized, false);
        let error = super::super::decrypt_download(encrypted_big, Some(&wrapped_key))
            .unwrap_err()
            .to_string();
        assert!(error.contains("10 MiB"), "{error}");
    }
}
