use super::connection_json;
use crate::{args::Args, backend, messages, output};
use anyhow::{Context, Result};
use peko_client_core::{
    api::{
        Connection, ConnectionDiagnostic, ConnectionOutcome, DnsCacheRecord, HistoryPage,
        HistoryQuery, RecordedConnection,
    },
    config::Language,
};
use peko_client_runtime::control::{Command, Remote};
use serde::de::DeserializeOwned;
use serde_json::{Value, json};
use std::io;

const HISTORY_PAGE_SIZE: u16 = 128;
const DNS_CACHE_LIMIT: u16 = 256;

pub(super) async fn execute(args: &Args) -> Result<()> {
    let language = args.language();
    let remote = backend::connect(args, false)
        .await?
        .context(messages::request_diagnostics_backend_stopped(language))?;
    let result = match args.path.as_str() {
        "connection history" => {
            let entries = history(&remote, language)
                .await?
                .context(messages::request_diagnostics_history_unsupported(language))?;
            let items = entries
                .iter()
                .filter(|entry| !args.flag("failed") || failed(entry))
                .map(record_json)
                .collect::<Vec<_>>();
            json!({"total":items.len(),"items":items})
        }
        "connection diagnostics" => {
            let enabled = args.positional[0] == "on";
            let _: Value = request(
                &remote,
                language,
                Command::RequestDiagnosticsSet { enabled },
            )
            .await?;
            json!({"enabled":enabled})
        }
        "dns results" => {
            let entries: Vec<DnsCacheRecord> = request(
                &remote,
                language,
                Command::DnsCache {
                    search: args.get("filter").map(str::to_owned),
                    limit: DNS_CACHE_LIMIT,
                },
            )
            .await?;
            serde_json::to_value(entries)?
        }
        _ => unreachable!(),
    };
    output::emit(args, result)
}

pub(super) async fn enrich_live(remote: &Remote, connection: &Connection, row: &mut Value) {
    let diagnostic: Option<ConnectionDiagnostic> = remote
        .request(Command::ConnectionDiagnostic {
            id: connection.id.to_string(),
        })
        .await
        .unwrap_or_default();
    append_diagnostic(row, connection, diagnostic.as_ref());
    row["duration_ms"] = Value::Null;
}

pub(super) async fn archived_detail(
    remote: &Remote,
    language: Language,
    id: &str,
) -> Result<Option<Value>> {
    Ok(history(remote, language).await?.and_then(|entries| {
        entries
            .iter()
            .find(|entry| entry.connection.id.as_ref() == id)
            .map(record_json)
    }))
}

async fn history(remote: &Remote, language: Language) -> Result<Option<Vec<RecordedConnection>>> {
    let read_page = |before, epoch| {
        request::<Option<HistoryPage>>(
            remote,
            language,
            Command::ConnectionHistory {
                query: HistoryQuery {
                    before,
                    limit: HISTORY_PAGE_SIZE,
                },
                epoch,
            },
        )
    };
    let Some(first) = read_page(None, None).await? else {
        return Ok(None);
    };
    let mut entries = first.entries;
    if let Some(before) = first.next_before {
        // The owner's epoch binds the continuation to the same diagnostics session.
        let last = read_page(Some(before), Some(first.epoch))
            .await?
            .context(messages::request_diagnostics_history_unsupported(language))?;
        entries.extend(last.entries);
    }
    Ok(Some(entries))
}

fn failed(entry: &RecordedConnection) -> bool {
    entry.diagnostic.as_ref().is_some_and(|diagnostic| {
        matches!(
            diagnostic.outcome,
            ConnectionOutcome::Rejected
                | ConnectionOutcome::RouteFailed
                | ConnectionOutcome::DialFailed
                | ConnectionOutcome::RelayFailed
        )
    })
}

fn record_json(entry: &RecordedConnection) -> Value {
    let mut row = connection_json(&entry.connection);
    append_diagnostic(&mut row, &entry.connection, entry.diagnostic.as_ref());
    row["archived"] = json!(true);
    row["end"] = json!(entry.end);
    row["duration_ms"] = json!(entry.elapsed().map(|duration| duration.as_millis()));
    row
}

fn append_diagnostic(
    row: &mut Value,
    connection: &Connection,
    diagnostic: Option<&ConnectionDiagnostic>,
) {
    row["process"] = json!(connection.metadata.process);
    row["diagnostic"] = json!(diagnostic);
}

async fn request<T: DeserializeOwned + Send + 'static>(
    remote: &Remote,
    language: Language,
    operation: Command,
) -> Result<T> {
    let unsupported = match operation {
        Command::DnsCache { .. } => messages::request_diagnostics_dns_unsupported(language),
        Command::ConnectionHistory { .. } => {
            messages::request_diagnostics_history_unsupported(language)
        }
        _ => messages::request_diagnostics_unsupported(language),
    };
    remote
        .request(operation)
        .await
        .map_err(|error| diagnostic_error(error, language, unsupported))
}

fn with_diagnostic_causes(
    summary: &'static str,
    details: &str,
    language: Language,
) -> anyhow::Error {
    let details = details
        .split(": ")
        .map(|cause| peko_client_core::error_message::localize(cause, language))
        .collect::<Vec<_>>()
        .join(": ");
    anyhow::Error::msg(details).context(summary.trim_end_matches('.'))
}

fn diagnostic_error(
    error: anyhow::Error,
    language: Language,
    unsupported: &'static str,
) -> anyhow::Error {
    let detail = error.to_string();
    let unconfirmed = detail.strip_prefix("请求诊断状态无法读回：");
    let timed_out = error.is::<tokio::time::error::Elapsed>()
        || unconfirmed
            .unwrap_or(&detail)
            .split(": ")
            .any(|part| matches!(part, "deadline has elapsed" | "operation timed out"));
    if let Some(details) = unconfirmed {
        let error = with_diagnostic_causes(
            messages::request_diagnostics_unknown_state(language),
            details,
            language,
        );
        return if timed_out {
            io::Error::new(io::ErrorKind::TimedOut, error).into()
        } else {
            error
        };
    }
    // The local control protocol transports Meow errors as display text.
    let status = detail
        .split(": ")
        .find_map(|part| part.strip_prefix("Meow API 返回 "))
        .and_then(|part| part.split_whitespace().next())
        .and_then(|code| code.parse::<u16>().ok());
    match status {
        Some(401) => {
            return anyhow::Error::msg(messages::request_diagnostics_authentication(language));
        }
        Some(403) => return anyhow::Error::msg(messages::request_diagnostics_forbidden(language)),
        Some(404 | 405) => return anyhow::Error::msg(unsupported),
        _ => {}
    }
    if timed_out {
        return io::Error::new(
            io::ErrorKind::TimedOut,
            error.context(messages::request_diagnostics_timed_out(language)),
        )
        .into();
    }
    let (summary, cause) = detail
        .split_once(": ")
        .map_or((detail.as_str(), None), |(summary, cause)| {
            (summary, Some(cause))
        });
    let localized = match summary {
        "请先开启本次运行的请求诊断" => {
            messages::request_diagnostics_enable_first(language)
        }
        "请先启动内核" => messages::request_diagnostics_start_first(language),
        "当前内核不支持请求诊断开关" => unsupported,
        "内核未应用请求诊断开关" => messages::request_diagnostics_not_applied(language),
        "请求诊断状态未知，请重新设置" => {
            messages::request_diagnostics_unknown_state(language)
        }
        "请求诊断状态已变更，请重新查询" | "连接历史已变更，请从第一页重新查询" => {
            messages::request_diagnostics_changed(language)
        }
        _ => return error,
    };
    cause.map_or_else(
        || anyhow::Error::msg(localized),
        |details| with_diagnostic_causes(localized, details, language),
    )
}
