//! User-initiated archive transfers. Downloads validate before publishing a local file.
use super::open_backup_file;
use crate::config::{
    Language,
    backup::{MAX_ARCHIVE_BYTES, PortableSnapshot, read_zip},
};
use age::secrecy::{ExposeSecret, SecretString};
use anyhow::{Context, Result, bail, ensure};
use base64::{Engine as _, engine::general_purpose::STANDARD};
use reqwest::{
    Client, Method, Response, StatusCode, Url,
    header::{ACCEPT, CONTENT_TYPE, IF_NONE_MATCH, LOCATION},
    redirect::Policy,
};
use serde::{Deserialize, Deserializer, Serialize, Serializer};
use serde_json::{Value, json};
use std::{
    fmt,
    io::{Cursor, Read, Write},
    path::{Path, PathBuf},
    time::Duration,
};

const ARCHIVE_LIMIT: usize = MAX_ARCHIVE_BYTES as usize;
// GitHub's raw download API serves files up to 10 MB. Leave room for JSON metadata separately.
const SNIPPET_LIMIT: usize = 10_000_000;
const SNIPPET_FILE: &str = "peko-backup.zip.age.b64";
const WORK_FACTOR: u8 = 17;
const REDIRECT_LIMIT: usize = 3;
const REMOTE_ERROR: &str = "无法完成远端备份请求";
const REMOTE_FORMAT: &str = "远端备份格式无效或超出容量限制";
const DECRYPT_ERROR: &str = "无法解密远端备份，请检查备份口令";

#[derive(Clone, Eq, PartialEq, Deserialize, Serialize)]
#[serde(tag = "kind", rename_all = "kebab-case", deny_unknown_fields)]
pub enum BackupDestination {
    WebDav {
        #[serde(serialize_with = "serialize_url", deserialize_with = "deserialize_url")]
        file: Url,
    },
    GithubGist,
    GiteeSnippet,
}

impl fmt::Debug for BackupDestination {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::WebDav { .. } => "WebDav",
            Self::GithubGist => "GithubGist",
            Self::GiteeSnippet => "GiteeSnippet",
        })
    }
}

fn serialize_url<S: Serializer>(file: &Url, serializer: S) -> Result<S::Ok, S::Error> {
    serializer.serialize_str(file.as_str())
}

fn deserialize_url<'de, D: Deserializer<'de>>(deserializer: D) -> Result<Url, D::Error> {
    Url::parse(&String::deserialize(deserializer)?)
        .map_err(|_| serde::de::Error::custom("Invalid WebDAV URL"))
}

#[derive(Clone, Deserialize, Serialize)]
#[serde(tag = "kind", rename_all = "kebab-case", deny_unknown_fields)]
pub enum BackupAuth {
    WebDav {
        username: String,
        #[serde(
            serialize_with = "serialize_secret",
            deserialize_with = "deserialize_secret"
        )]
        password: SecretString,
    },
    Snippet {
        #[serde(
            serialize_with = "serialize_secret",
            deserialize_with = "deserialize_secret"
        )]
        token: SecretString,
        #[serde(
            serialize_with = "serialize_secret",
            deserialize_with = "deserialize_secret"
        )]
        passphrase: SecretString,
    },
}

impl fmt::Debug for BackupAuth {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::WebDav { .. } => "WebDavCredentials",
            Self::Snippet { .. } => "SnippetCredentials",
        })
    }
}

fn serialize_secret<S: Serializer>(
    secret: &SecretString,
    serializer: S,
) -> Result<S::Ok, S::Error> {
    serializer.serialize_str(secret.expose_secret())
}

fn deserialize_secret<'de, D: Deserializer<'de>>(
    deserializer: D,
) -> Result<SecretString, D::Error> {
    Ok(SecretString::from(String::deserialize(deserializer)?))
}

#[derive(Clone, Eq, PartialEq, Debug, Deserialize, Serialize)]
pub struct BackupReceipt {
    pub destination: BackupDestination,
    pub object_id: String,
}

pub async fn upload(
    destination: &BackupDestination,
    archive: &Path,
    auth: BackupAuth,
) -> Result<BackupReceipt> {
    Remote::new()?.upload(destination, archive, auth).await
}

pub async fn download(receipt: &BackupReceipt, target: &Path, auth: BackupAuth) -> Result<()> {
    Remote::new()?.download(receipt, target, auth).await
}

pub(super) async fn read_upload_archive(
    destination: &BackupDestination,
    path: &Path,
) -> Result<Vec<u8>> {
    let limit = match destination {
        BackupDestination::WebDav { .. } => ARCHIVE_LIMIT,
        BackupDestination::GithubGist | BackupDestination::GiteeSnippet => SNIPPET_LIMIT * 3 / 4,
    };
    load_archive(path, limit).await
}

pub(super) async fn upload_archive(
    destination: &BackupDestination,
    archive: Vec<u8>,
    auth: BackupAuth,
) -> Result<BackupReceipt> {
    Remote::new()?
        .upload_archive(destination, archive, auth)
        .await
}

pub(super) async fn download_archive(receipt: &BackupReceipt, auth: BackupAuth) -> Result<Vec<u8>> {
    Remote::new()?.download_archive(receipt, auth).await
}

pub(super) async fn stage_download(target: PathBuf, archive: Vec<u8>) -> Result<PortableSnapshot> {
    tokio::task::spawn_blocking(move || publish_archive(&target, &archive))
        .await
        .map_err(|_| anyhow::anyhow!(REMOTE_FORMAT))?
}

pub(super) fn localize_error(language: Language, error: anyhow::Error) -> anyhow::Error {
    if language == Language::SimplifiedChinese {
        return error;
    }
    let message = error.to_string();
    if let Some(status) = message
        .strip_prefix("远端拒绝备份请求（HTTP ")
        .and_then(|text| text.strip_suffix('）'))
        .and_then(|text| text.parse::<u16>().ok())
    {
        return anyhow::anyhow!("The remote backup request was rejected (HTTP {status})");
    }
    anyhow::anyhow!(match message.as_str() {
        REMOTE_FORMAT => "The remote backup is invalid or exceeds its size limit",
        DECRYPT_ERROR => "Could not decrypt the remote backup. Check the backup passphrase.",
        "远端类型与认证方式不匹配" =>
            "The remote destination and credential types do not match",
        "WebDAV 地址需要指向备份文件" => "Enter a WebDAV URL for the backup file",
        "WebDAV 凭据无效" => "Invalid WebDAV credentials",
        "WebDAV 上传地址发生不兼容的重定向" =>
            "The WebDAV upload URL redirected to an unsupported destination",
        "远端备份重定向次数过多" => "The remote backup URL redirected too many times",
        "代码片段 ID 无效" => "Invalid snippet ID",
        "远端备份需要有效的 HTTPS 地址" => "Enter a valid HTTPS backup URL",
        "代码片段令牌无效" => "Invalid snippet token",
        "需要备份口令" => "Enter a backup passphrase",
        _ => "Could not complete the remote backup request",
    })
}

struct Remote {
    client: Client,
    #[cfg(test)]
    fixture_api: Option<Url>,
}

impl Remote {
    fn new() -> Result<Self> {
        let client = Client::builder()
            .user_agent("Peko")
            .no_proxy()
            .redirect(Policy::none())
            .retry(reqwest::retry::never())
            .connect_timeout(Duration::from_secs(8))
            .timeout(Duration::from_secs(45))
            .build()
            .map_err(|_| anyhow::anyhow!(REMOTE_ERROR))?;
        Ok(Self {
            client,
            #[cfg(test)]
            fixture_api: None,
        })
    }

    #[cfg(test)]
    fn fixture(endpoint: Url) -> Self {
        Self {
            fixture_api: Some(endpoint),
            ..Self::new().unwrap()
        }
    }

    fn scheme(&self) -> &str {
        #[cfg(test)]
        if let Some(endpoint) = &self.fixture_api {
            return endpoint.scheme();
        }
        "https"
    }

    fn snippet_api(&self, destination: &BackupDestination) -> Url {
        #[cfg(test)]
        if let Some(endpoint) = &self.fixture_api {
            return endpoint.join("gists").expect("test endpoint");
        }
        let endpoint = match destination {
            BackupDestination::GithubGist => "https://api.github.com/gists",
            BackupDestination::GiteeSnippet => "https://gitee.com/api/v5/gists",
            BackupDestination::WebDav { .. } => unreachable!("WebDAV is a separate transport"),
        };
        Url::parse(endpoint).expect("fixed snippet endpoint")
    }

    async fn upload(
        &self,
        destination: &BackupDestination,
        source: &Path,
        auth: BackupAuth,
    ) -> Result<BackupReceipt> {
        let archive = read_upload_archive(destination, source).await?;
        self.upload_archive(destination, archive, auth).await
    }

    async fn upload_archive(
        &self,
        destination: &BackupDestination,
        archive: Vec<u8>,
        auth: BackupAuth,
    ) -> Result<BackupReceipt> {
        let object_id = match (destination, auth) {
            (BackupDestination::WebDav { file }, BackupAuth::WebDav { username, password }) => {
                self.validate_webdav(file, &username, &password)?;
                self.webdav(file.clone(), &username, &password, Some(archive))
                    .await?;
                String::new()
            }
            (
                BackupDestination::GithubGist | BackupDestination::GiteeSnippet,
                BackupAuth::Snippet { token, passphrase },
            ) => {
                validate_snippet_auth(&token, &passphrase)?;
                let content = tokio::task::spawn_blocking(move || encrypt(archive, passphrase))
                    .await
                    .map_err(|_| anyhow::anyhow!(REMOTE_FORMAT))??;
                let mut payload = json!({
                    "description": "Peko configuration backup",
                    "public": false,
                    "files": {(SNIPPET_FILE): {"content": content}},
                });
                let url = self.snippet_api(destination);
                let request = self.client.post(url).header(ACCEPT, "application/json");
                let request = if matches!(destination, BackupDestination::GiteeSnippet) {
                    payload["access_token"] = json!(token.expose_secret());
                    request
                } else {
                    request.bearer_auth(token.expose_secret())
                };
                let response = request.json(&payload).send().await.map_err(network_error)?;
                let receipt = snippet_response(response).await?;
                let id = receipt["id"].as_str().context(REMOTE_FORMAT)?;
                ensure!(valid_snippet_id(id), REMOTE_FORMAT);
                id.to_owned()
            }
            _ => bail!("远端类型与认证方式不匹配"),
        };
        Ok(BackupReceipt {
            destination: destination.clone(),
            object_id,
        })
    }

    async fn download(
        &self,
        receipt: &BackupReceipt,
        target: &Path,
        auth: BackupAuth,
    ) -> Result<()> {
        ensure!(target.is_absolute(), "需要绝对的本地备份路径");
        let archive = self.download_archive(receipt, auth).await?;
        stage_download(target.to_owned(), archive).await?;
        Ok(())
    }

    async fn download_archive(&self, receipt: &BackupReceipt, auth: BackupAuth) -> Result<Vec<u8>> {
        match (&receipt.destination, auth) {
            (BackupDestination::WebDav { file }, BackupAuth::WebDav { username, password }) => {
                self.validate_webdav(file, &username, &password)?;
                ensure!(receipt.object_id.is_empty(), REMOTE_FORMAT);
                let response = self
                    .webdav(file.clone(), &username, &password, None)
                    .await?;
                bounded_body(response, ARCHIVE_LIMIT).await
            }
            (
                destination @ (BackupDestination::GithubGist | BackupDestination::GiteeSnippet),
                BackupAuth::Snippet { token, passphrase },
            ) => {
                validate_snippet_auth(&token, &passphrase)?;
                let content = self
                    .snippet_content(destination, &receipt.object_id, &token)
                    .await?;
                tokio::task::spawn_blocking(move || decrypt(content, passphrase))
                    .await
                    .map_err(|_| anyhow::anyhow!(DECRYPT_ERROR))?
            }
            _ => bail!("远端类型与认证方式不匹配"),
        }
    }

    fn validate_webdav(&self, file: &Url, username: &str, password: &SecretString) -> Result<()> {
        validate_url(file, self.scheme())?;
        ensure!(!file.path().ends_with('/'), "WebDAV 地址需要指向备份文件");
        ensure!(
            username.len() <= 4096
                && !username.contains(':')
                && !username.chars().any(char::is_control)
                && password.expose_secret().len() <= 4096,
            "WebDAV 凭据无效"
        );
        Ok(())
    }

    async fn webdav(
        &self,
        mut url: Url,
        username: &str,
        password: &SecretString,
        archive: Option<Vec<u8>>,
    ) -> Result<Response> {
        let method = if archive.is_some() {
            Method::PUT
        } else {
            Method::GET
        };
        let mut send_auth = !username.is_empty() || !password.expose_secret().is_empty();
        for _ in 0..=REDIRECT_LIMIT {
            let mut request = self.client.request(method.clone(), url.clone());
            if send_auth {
                request = request.basic_auth(username, Some(password.expose_secret()));
            }
            if let Some(bytes) = &archive {
                request = request
                    .header(IF_NONE_MATCH, "*")
                    .header(CONTENT_TYPE, "application/zip")
                    .body(bytes.clone());
            }
            let response = request.send().await.map_err(network_error)?;
            if !response.status().is_redirection() {
                return require_success(response);
            }
            let location = response
                .headers()
                .get(LOCATION)
                .and_then(|header| header.to_str().ok())
                .context(REMOTE_ERROR)?;
            let next = url
                .join(location)
                .map_err(|_| anyhow::anyhow!(REMOTE_ERROR))?;
            validate_url(&next, self.scheme())?;
            if archive.is_some() {
                ensure!(
                    next.origin() == url.origin()
                        && matches!(
                            response.status(),
                            StatusCode::TEMPORARY_REDIRECT | StatusCode::PERMANENT_REDIRECT
                        ),
                    "WebDAV 上传地址发生不兼容的重定向"
                );
            }
            send_auth &= next.origin() == url.origin();
            url = next;
        }
        bail!("远端备份重定向次数过多")
    }

    async fn snippet_content(
        &self,
        destination: &BackupDestination,
        id: &str,
        token: &SecretString,
    ) -> Result<Vec<u8>> {
        ensure!(valid_snippet_id(id), "代码片段 ID 无效");
        let mut url = self.snippet_api(destination);
        url.path_segments_mut()
            .expect("fixed snippet endpoint")
            .push(id);
        let gitee = matches!(destination, BackupDestination::GiteeSnippet);
        let request = self.client.get(url).header(ACCEPT, "application/json");
        let request = if gitee {
            request.query(&[("access_token", token.expose_secret())])
        } else {
            request.bearer_auth(token.expose_secret())
        };
        let response = request.send().await.map_err(network_error)?;
        let mut record = snippet_response(response).await?;
        ensure!(record["id"].as_str() == Some(id), REMOTE_FORMAT);
        let mut files = record["files"].take();
        if gitee && let Some(text) = files.as_str() {
            files = serde_json::from_str(text).map_err(|_| anyhow::anyhow!(REMOTE_FORMAT))?;
        }
        let file = &files[SNIPPET_FILE];
        if file["truncated"].as_bool() == Some(true) {
            let raw = file["raw_url"]
                .as_str()
                .and_then(|text| Url::parse(text).ok())
                .context(REMOTE_FORMAT)?;
            validate_url(&raw, "https")?;
            let expected_host = if gitee {
                "gitee.com"
            } else {
                "gist.githubusercontent.com"
            };
            ensure!(
                raw.host_str() == Some(expected_host)
                    && raw.port().is_none()
                    && raw
                        .path_segments()
                        .is_some_and(|mut parts| parts.any(|part| part == id)),
                REMOTE_FORMAT
            );
            let response = self.client.get(raw).send().await.map_err(network_error)?;
            return bounded_body(require_success(response)?, SNIPPET_LIMIT).await;
        }
        let content = file["content"].as_str().context(REMOTE_FORMAT)?;
        ensure!(content.len() <= SNIPPET_LIMIT, REMOTE_FORMAT);
        Ok(content.as_bytes().to_vec())
    }
}

fn validate_url(url: &Url, scheme: &str) -> Result<()> {
    ensure!(
        url.scheme() == scheme
            && url.has_host()
            && url.username().is_empty()
            && url.password().is_none()
            && url.fragment().is_none(),
        "远端备份需要有效的 HTTPS 地址"
    );
    Ok(())
}

fn validate_snippet_auth(token: &SecretString, passphrase: &SecretString) -> Result<()> {
    let token = token.expose_secret();
    ensure!(
        (1..=4096).contains(&token.len()) && token.bytes().all(|byte| byte.is_ascii_graphic()),
        "代码片段令牌无效"
    );
    ensure!(
        (1..=4096).contains(&passphrase.expose_secret().len()),
        "需要备份口令"
    );
    Ok(())
}

fn valid_snippet_id(id: &str) -> bool {
    (1..=128).contains(&id.len()) && id.bytes().all(|byte| byte.is_ascii_alphanumeric())
}

fn network_error(_: reqwest::Error) -> anyhow::Error {
    anyhow::anyhow!(REMOTE_ERROR)
}

fn require_success(response: Response) -> Result<Response> {
    let status = response.status();
    ensure!(
        status.is_success(),
        "远端拒绝备份请求（HTTP {}）",
        status.as_u16()
    );
    Ok(response)
}

async fn snippet_response(response: Response) -> Result<Value> {
    let response = require_success(response)?;
    let body = bounded_body(response, SNIPPET_LIMIT + 512 * 1024).await?;
    let value: Value = serde_json::from_slice(&body).map_err(|_| anyhow::anyhow!(REMOTE_FORMAT))?;
    ensure!(value["public"].as_bool() == Some(false), REMOTE_FORMAT);
    Ok(value)
}

async fn bounded_body(mut response: Response, limit: usize) -> Result<Vec<u8>> {
    ensure!(
        response
            .content_length()
            .is_none_or(|length| length <= limit as u64),
        REMOTE_FORMAT
    );
    let mut body = Vec::new();
    while let Some(chunk) = response.chunk().await.map_err(network_error)? {
        ensure!(chunk.len() <= limit - body.len(), REMOTE_FORMAT);
        body.extend_from_slice(&chunk);
    }
    Ok(body)
}

async fn load_archive(path: &Path, limit: usize) -> Result<Vec<u8>> {
    ensure!(path.is_absolute(), "需要绝对的本地备份路径");
    let path = PathBuf::from(path);
    tokio::task::spawn_blocking(move || {
        let mut bytes = Vec::new();
        open_backup_file(&path)
            .map_err(|_| anyhow::anyhow!("无法读取本地备份"))?
            .take((limit + 1) as u64)
            .read_to_end(&mut bytes)
            .map_err(|_| anyhow::anyhow!("无法读取本地备份"))?;
        ensure!(bytes.len() <= limit, REMOTE_FORMAT);
        parse_archive(&bytes)?;
        Ok(bytes)
    })
    .await
    .map_err(|_| anyhow::anyhow!(REMOTE_FORMAT))?
}

fn parse_archive(bytes: &[u8]) -> Result<PortableSnapshot> {
    read_zip(Cursor::new(bytes)).map_err(|_| anyhow::anyhow!(REMOTE_FORMAT))
}

fn publish_archive(path: &Path, bytes: &[u8]) -> Result<PortableSnapshot> {
    let snapshot = parse_archive(bytes)?;
    let parent = path.parent().context("需要本地备份目录")?;
    let mut staged =
        tempfile::NamedTempFile::new_in(parent).map_err(|_| anyhow::anyhow!("无法写入本地备份"))?;
    staged
        .write_all(bytes)
        .and_then(|()| staged.as_file().sync_all())
        .map_err(|_| anyhow::anyhow!("无法写入本地备份"))?;
    staged
        .persist_noclobber(path)
        .map_err(|_| anyhow::anyhow!("本地备份路径已存在或无法写入"))?;
    Ok(snapshot)
}

fn encrypt(archive: Vec<u8>, passphrase: SecretString) -> Result<String> {
    let mut recipient = age::scrypt::Recipient::new(passphrase);
    recipient.set_work_factor(WORK_FACTOR);
    let encryptor =
        age::Encryptor::with_recipients(std::iter::once(&recipient as &dyn age::Recipient))
            .map_err(|_| anyhow::anyhow!(REMOTE_FORMAT))?;
    let mut encrypted = Vec::new();
    let mut writer = encryptor
        .wrap_output(&mut encrypted)
        .map_err(|_| anyhow::anyhow!(REMOTE_FORMAT))?;
    writer
        .write_all(&archive)
        .and_then(|()| writer.finish().map(|_| ()))
        .map_err(|_| anyhow::anyhow!(REMOTE_FORMAT))?;
    let text = STANDARD.encode(encrypted);
    ensure!(text.len() <= SNIPPET_LIMIT, REMOTE_FORMAT);
    Ok(text)
}

fn decrypt(content: Vec<u8>, passphrase: SecretString) -> Result<Vec<u8>> {
    let encrypted = STANDARD
        .decode(content)
        .map_err(|_| anyhow::anyhow!(REMOTE_FORMAT))?;
    let mut identity = age::scrypt::Identity::new(passphrase);
    identity.set_max_work_factor(WORK_FACTOR);
    let decryptor = age::Decryptor::new_buffered(encrypted.as_slice())
        .map_err(|_| anyhow::anyhow!(DECRYPT_ERROR))?;
    ensure!(decryptor.is_scrypt(), DECRYPT_ERROR);
    let reader = decryptor
        .decrypt(std::iter::once(&identity as &dyn age::Identity))
        .map_err(|_| anyhow::anyhow!(DECRYPT_ERROR))?;
    let mut archive = Vec::new();
    reader
        .take((ARCHIVE_LIMIT + 1) as u64)
        .read_to_end(&mut archive)
        .map_err(|_| anyhow::anyhow!(DECRYPT_ERROR))?;
    ensure!(archive.len() <= ARCHIVE_LIMIT, REMOTE_FORMAT);
    Ok(archive)
}

#[cfg(test)]
#[path = "remote/tests.rs"]
mod tests;
