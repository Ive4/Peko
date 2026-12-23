use anyhow::{Result, ensure};
use serde::{Deserialize, Serialize};
use std::fmt;
use zeroize::Zeroize;

#[path = "age_identity.rs"]
mod age_identity;

pub const AGE_KEY_LIMIT: usize = 4096;

#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(transparent)]
pub struct AgeSecretKey(String);

impl AgeSecretKey {
    pub fn parse(input: &str) -> Result<Self> {
        let input = input.trim().trim_start_matches('\u{feff}').trim();
        let secret = Self(input.to_owned());
        secret.validate()?;
        Ok(secret)
    }

    fn validate(&self) -> Result<()> {
        ensure!(
            self.0.len() <= AGE_KEY_LIMIT && age_identity::valid_age_identity(&self.0),
            "age 私钥无效，请检查密钥格式"
        );
        Ok(())
    }
}

impl fmt::Debug for AgeSecretKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("AgeSecretKey([redacted])")
    }
}

impl Drop for AgeSecretKey {
    fn drop(&mut self) {
        self.0.zeroize();
    }
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub enum AgeKeyUpdate {
    #[default]
    Keep,
    Set(AgeSecretKey),
    Clear,
}

impl AgeKeyUpdate {
    pub fn from_editor(input: &str, clear: bool) -> Result<Self> {
        if clear {
            Ok(Self::Clear)
        } else if input.trim().is_empty() {
            Ok(Self::Keep)
        } else {
            AgeSecretKey::parse(input).map(Self::Set)
        }
    }

    pub fn resolve(
        self,
        remote: bool,
        current: Option<AgeSecretKey>,
    ) -> Result<Option<AgeSecretKey>> {
        match self {
            Self::Keep => Ok(current.filter(|_| remote)),
            Self::Clear => Ok(None),
            Self::Set(key) => {
                ensure!(remote, "age 私钥仅用于远程订阅");
                key.validate()?;
                Ok(Some(key))
            }
        }
    }
}

#[derive(Clone, Copy, Debug)]
pub(super) enum Failure {
    MissingKey,
    Decryption,
}

impl fmt::Display for Failure {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::MissingKey => "此订阅已使用 age 加密，请填写 age 私钥",
            Self::Decryption => "age 订阅解密失败，请检查私钥和订阅内容",
        })
    }
}

impl std::error::Error for Failure {}

pub(super) fn decrypt_download(bytes: Vec<u8>, key: Option<&AgeSecretKey>) -> Result<Vec<u8>> {
    let body = bytes
        .strip_prefix(b"\xef\xbb\xbf")
        .unwrap_or(&bytes)
        .trim_ascii_start();
    if !age_identity::is_age_payload(body) {
        return Ok(bytes);
    }
    let key = key.ok_or(Failure::MissingKey)?;
    key.validate().map_err(|_| Failure::Decryption)?;
    let raw =
        age_identity::decrypt_bytes(body, &key.0, super::LIMIT).map_err(|_| Failure::Decryption)?;
    ensure!(raw.len() <= super::LIMIT, "订阅超过 10 MiB 限制");
    Ok(raw)
}
