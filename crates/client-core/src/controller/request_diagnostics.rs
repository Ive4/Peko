use super::{Api, ApiResponseError, Connection, decode_json};
use anyhow::{Result, ensure};
use reqwest::{Method, StatusCode, Url};
use serde::{Deserialize, Serialize, de::DeserializeOwned};
use std::{net::IpAddr, time::Duration};

#[derive(Debug, Clone, Copy, Deserialize, Serialize)]
pub struct HistoryQuery {
    pub before: Option<u64>,
    pub limit: u16,
}

#[derive(Debug, Clone, Deserialize, Serialize)]
pub struct HistoryPage {
    pub epoch: String,
    pub enabled: Option<bool>,
    pub entries: Vec<RecordedConnection>,
    pub next_before: Option<u64>,
}

#[derive(Debug, Clone, Deserialize, Serialize)]
pub struct RecordedConnection {
    pub seq: u64,
    pub connection: Connection,
    pub diagnostic: Option<ConnectionDiagnostic>,
    pub end: Option<String>,
}

impl RecordedConnection {
    pub fn elapsed(&self) -> Option<Duration> {
        let start = chrono::DateTime::parse_from_rfc3339(&self.connection.start).ok()?;
        let end = chrono::DateTime::parse_from_rfc3339(self.end.as_deref()?).ok()?;
        end.signed_duration_since(start).to_std().ok()
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize, Serialize)]
#[serde(rename_all = "camelCase")]
pub enum ConnectionOutcome {
    Routing,
    Dialing,
    Connected,
    Rejected,
    RouteFailed,
    DialFailed,
    RelayFailed,
    Cancelled,
}

#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize)]
#[serde(tag = "status", rename_all = "camelCase")]
pub enum ConnectionDns {
    Resolved { answers: Vec<IpAddr> },
    NoAnswer,
    Failed,
}

#[derive(Debug, Clone, Deserialize, Serialize)]
pub struct ConnectionDiagnostic {
    pub outcome: ConnectionOutcome,
    pub policy: Option<Box<str>>,
    pub outbound: Option<Box<str>>,
    pub dns: Option<ConnectionDns>,
}

#[derive(Debug, Clone, Deserialize, Serialize)]
pub struct DnsCacheRecord {
    pub name: String,
    pub ips: Vec<IpAddr>,
    pub from_server: Option<String>,
    pub ttl: u64,
}

#[derive(Deserialize)]
struct MeowHistoryPage {
    epoch: uuid::Uuid,
    enabled: Option<bool>,
    entries: Vec<MeowHistoryEntry>,
    next_before: Option<u64>,
}

#[derive(Deserialize)]
struct MeowHistoryEntry {
    seq: u64,
    connection: MeowConnectionDetail,
}

#[derive(Deserialize)]
struct MeowConnectionDetail {
    #[serde(flatten)]
    connection: Connection,
    diagnostic: Option<ConnectionDiagnostic>,
    end: Option<String>,
}

// Legacy Meow could interpret /connections/history as /connections/{id}.
async fn legacy_history_route(mut response: reqwest::Response) -> Result<bool> {
    const LIMIT: usize = 128;
    #[derive(Deserialize)]
    #[serde(deny_unknown_fields)]
    struct LegacyError {
        message: String,
    }

    let mut body = Vec::new();
    while let Some(chunk) = response.chunk().await? {
        if chunk.len() > LIMIT - body.len() {
            return Ok(false);
        }
        body.extend_from_slice(&chunk);
    }
    Ok(serde_json::from_slice::<LegacyError>(&body)
        .is_ok_and(|error| error.message == "Body invalid"))
}

impl Api {
    async fn optional_diagnostics<T: DeserializeOwned + Send + 'static>(
        &self,
        url: Url,
    ) -> Result<Option<T>> {
        let response = self.read_response(url).await?;
        if response.status() == StatusCode::NOT_FOUND {
            return Ok(None);
        }
        decode_json(Self::checked(response).await?).await.map(Some)
    }

    pub async fn connection_history(&self, query: HistoryQuery) -> Result<Option<HistoryPage>> {
        let mut url = self.url(&["connections", "history"])?;
        let limit = query.limit.clamp(1, 128);
        url.query_pairs_mut()
            .append_pair("limit", &limit.to_string());
        if let Some(before) = query.before {
            url.query_pairs_mut()
                .append_pair("before", &before.to_string());
        }
        let response = self.read_response(url).await?;
        let page: MeowHistoryPage = match response.status() {
            StatusCode::NOT_FOUND => return Ok(None),
            StatusCode::BAD_REQUEST => {
                if legacy_history_route(response).await? {
                    return Ok(None);
                }
                return Err(ApiResponseError::status(StatusCode::BAD_REQUEST).into());
            }
            _ => decode_json(Self::checked(response).await?).await?,
        };
        ensure!(
            page.entries.len() <= usize::from(limit),
            "Meow 返回的连接历史超过分页上限"
        );
        Ok(Some(HistoryPage {
            epoch: page.epoch.to_string(),
            enabled: page.enabled,
            entries: page
                .entries
                .into_iter()
                .map(|entry| RecordedConnection {
                    seq: entry.seq,
                    connection: entry.connection.connection,
                    diagnostic: entry.connection.diagnostic,
                    end: entry.connection.end,
                })
                .collect(),
            next_before: page.next_before,
        }))
    }

    pub async fn set_request_diagnostics(&self, enabled: bool) -> Result<bool> {
        #[derive(Deserialize)]
        struct Ack {
            enabled: bool,
            #[serde(rename = "epoch")]
            _epoch: uuid::Uuid,
        }

        let response = self
            .request(Method::PATCH, self.url(&["connections", "history"])?)
            .json(&serde_json::json!({ "enabled": enabled }))
            .send()
            .await?;
        let ack: Ack = decode_json(Self::checked(response).await?).await?;
        Ok(ack.enabled)
    }

    pub async fn connection_diagnostic(&self, id: &str) -> Result<Option<ConnectionDiagnostic>> {
        // The static history route reserves this segment, and live Meow IDs are UUIDs.
        ensure!(!matches!(id, "" | "." | ".." | "history"), "无效的连接标识");
        Ok(self
            .optional_diagnostics::<MeowConnectionDetail>(self.url(&["connections", id])?)
            .await?
            .and_then(|detail| detail.diagnostic))
    }

    pub async fn dns_cache(&self, search: Option<&str>, limit: u16) -> Result<Vec<DnsCacheRecord>> {
        let mut url = self.url(&["dns", "results"])?;
        let limit = limit.min(1024);
        url.query_pairs_mut()
            .append_pair("limit", &limit.to_string());
        if let Some(search) = search {
            url.query_pairs_mut().append_pair("search", search);
        }
        let results: Vec<DnsCacheRecord> =
            decode_json(Self::checked(self.read_response(url).await?).await?).await?;
        ensure!(
            results.len() <= usize::from(limit),
            "Meow 返回的 DNS 缓存超过查询上限"
        );
        Ok(results)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn elapsed_requires_valid_start_and_end_in_chronological_order() {
        let mut record = RecordedConnection {
            seq: 1,
            connection: Connection {
                start: "2026-12-08T07:00:00-05:00".into(),
                ..Connection::default()
            },
            diagnostic: None,
            end: None,
        };
        assert_eq!(record.elapsed(), None);
        record.end = Some("invalid".into());
        assert_eq!(record.elapsed(), None);
        record.end = Some("2026-12-08T11:59:59Z".into());
        assert_eq!(record.elapsed(), None);
        record.end = Some("2026-12-08T12:00:00.125+00:00".into());
        assert_eq!(record.elapsed(), Some(Duration::from_millis(125)));
        record.connection.start = "".into();
        assert_eq!(record.elapsed(), None);
    }

    #[test]
    fn request_diagnostics_keep_policy_and_outbound_distinct() {
        let page: MeowHistoryPage = serde_json::from_str(
            r#"{
      "epoch":"00000000-0000-0000-0000-000000000001",
      "entries":[{"seq":9,"connection":{"id":"flow","closed":true,
        "end":"2026-12-08T12:00:00Z","rule":"Domain","chains":["leaf","policy"],
        "diagnostic":{"policy":"selected","outbound":"dialed","outcome":"dialFailed","dns":null}}}],
      "next_before":9
    }"#,
        )
        .unwrap();
        assert_eq!(page.next_before, Some(9));
        let entry = &page.entries[0];
        assert_eq!(&*entry.connection.connection.id, "flow");
        assert_eq!(
            entry.connection.end.as_deref(),
            Some("2026-12-08T12:00:00Z")
        );
        let diagnostic = entry.connection.diagnostic.as_ref().unwrap();
        assert_eq!(diagnostic.policy.as_deref(), Some("selected"));
        assert_eq!(diagnostic.outbound.as_deref(), Some("dialed"));
        assert_eq!(diagnostic.outcome, ConnectionOutcome::DialFailed);
        assert!(diagnostic.dns.is_none());
    }

    #[tokio::test]
    async fn request_diagnostics_preserve_live_access_and_controller_errors() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let api = Api::new(&crate::config::Settings {
            controller_port: listener.local_addr().unwrap().port(),
            secret: "fixture".into(),
            ..Default::default()
        })
        .unwrap();
        let server = tokio::spawn(async move {
            for (path, status, body) in [
                (
                    "/connections/history?limit=128&before=9",
                    "404 Not Found",
                    "{}",
                ),
                (
                    "/connections",
                    "200 OK",
                    r#"{"connections":[{"id":"live"}]}"#,
                ),
                (
                    "/connections/history?limit=1",
                    "400 Bad Request",
                    r#"{"message":"Body invalid"}"#,
                ),
                (
                    "/connections/history?limit=1",
                    "400 Bad Request",
                    r#"{"message":"query invalid"}"#,
                ),
                ("/connections/history?limit=1", "401 Unauthorized", "{}"),
                (
                    "/connections/invalid-id",
                    "400 Bad Request",
                    r#"{"message":"Body invalid"}"#,
                ),
                (
                    "/connections/path%2Fwith%3Fcharacters",
                    "404 Not Found",
                    "{}",
                ),
                (
                    "/dns/results?limit=1024&search=a%26b",
                    "200 OK",
                    r#"[{"name":"a.example","ips":["192.0.2.1"],"ttl":5},{"name":"b.example","ips":[],"from_server":null,"ttl":0}]"#,
                ),
            ] {
                let (mut stream, _) = listener.accept().await.unwrap();
                let mut request = Vec::new();
                while !request.ends_with(b"\r\n\r\n") {
                    request.push(stream.read_u8().await.unwrap());
                }
                let request = String::from_utf8(request).unwrap();
                assert!(
                    request.starts_with(&format!("GET {path} HTTP/1.1\r\n")),
                    "{request}"
                );
                assert!(
                    request
                        .to_ascii_lowercase()
                        .contains("authorization: bearer fixture")
                );
                stream.write_all(format!(
                "HTTP/1.1 {status}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}", body.len()
            ).as_bytes()).await.unwrap();
            }
        });
        assert!(
            api.connection_history(HistoryQuery {
                before: Some(9),
                limit: u16::MAX
            })
            .await
            .unwrap()
            .is_none()
        );
        assert_eq!(
            &*api
                .get::<super::super::Connections>("connections")
                .await
                .unwrap()
                .connections[0]
                .id,
            "live"
        );
        assert!(
            api.connection_history(HistoryQuery {
                before: None,
                limit: 1
            })
            .await
            .unwrap()
            .is_none()
        );
        let error = api
            .connection_history(HistoryQuery {
                before: None,
                limit: 1,
            })
            .await
            .unwrap_err();
        assert_eq!(super::super::response_status(&error), Some(400));
        let error = api
            .connection_history(HistoryQuery {
                before: None,
                limit: 1,
            })
            .await
            .unwrap_err();
        assert_eq!(super::super::response_status(&error), Some(401));
        let error = api.connection_diagnostic("invalid-id").await.unwrap_err();
        assert_eq!(super::super::response_status(&error), Some(400));
        assert!(
            api.connection_diagnostic("path/with?characters")
                .await
                .unwrap()
                .is_none()
        );
        let dns = api.dns_cache(Some("a&b"), u16::MAX).await.unwrap();
        assert_eq!(dns.len(), 2);
        assert!(dns.iter().all(|entry| entry.from_server.is_none()));
        server.await.unwrap();
    }
    #[tokio::test]
    async fn request_diagnostics_propagates_a_body_deadline() {
        use std::time::Duration;
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let mut api = Api::new(&crate::config::Settings {
            controller_port: listener.local_addr().unwrap().port(),
            ..Default::default()
        })
        .unwrap();
        api.client = crate::network::client_builder()
            .no_proxy()
            .timeout(Duration::from_millis(500))
            .build()
            .unwrap();
        let server = tokio::spawn(async move {
            let (mut stream, _) = listener.accept().await.unwrap();
            let mut request = Vec::new();
            while !request.ends_with(b"\r\n\r\n") {
                request.push(stream.read_u8().await.unwrap());
            }
            stream
                .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 512\r\n\r\n{")
                .await
                .unwrap();
            std::future::pending::<()>().await;
        });
        let error = api
            .connection_history(HistoryQuery {
                before: None,
                limit: 1,
            })
            .await
            .unwrap_err();
        assert!(format!("{error:#}").contains("timed out"), "{error:#}");
        server.abort();
    }
}
