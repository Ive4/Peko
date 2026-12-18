use crate::{args::Args, backend, diagnostics, output};
use anyhow::Result;
use peko_client_core::doctor::{
    Category, DoctorOptions, DoctorReport, FixReport, FixRequest, SCHEMA,
};
use peko_client_runtime::doctor::{DoctorContext, fix, fix_with_callback, run, run_with_callback};
use serde_json::{Value, json};
use std::io::Write;

fn parse_categories(args: &Args) -> Option<Vec<Category>> {
    args.get("category").map(|raw| {
        let mut selected = Vec::new();
        for token in raw.split(',') {
            if let Some(category) = Category::parse(token)
                && !selected.contains(&category)
            {
                selected.push(category);
            }
        }
        selected
    })
}

fn parse_fix_ids(args: &Args) -> Vec<String> {
    let mut selected = Vec::new();
    if let Some(raw) = args.get("fix-id") {
        for token in raw.split(',') {
            let id = token.trim();
            if !id.is_empty() && !selected.iter().any(|existing| existing == id) {
                selected.push(id.to_owned());
            }
        }
    }
    selected
}

pub(crate) fn context_from_args(args: &Args, force_local_only: bool) -> Result<DoctorContext> {
    Ok(DoctorContext {
        data_root: backend::data_root(args)?,
        explicit_resources: args.get("resources").map(backend::absolute).transpose()?,
        options: DoctorOptions {
            online: !force_local_only && args.flag("online"),
            categories: if force_local_only {
                None
            } else {
                parse_categories(args)
            },
            language: args.language(),
            all_users: args.flag("all-users"),
        },
    })
}

fn sanitize(value: Value, show_secrets: bool) -> Value {
    if show_secrets {
        value
    } else {
        output::redact(value)
    }
}

async fn run_jsonl_to(
    ctx: DoctorContext,
    show_secrets: bool,
    out: &mut dyn Write,
) -> Result<DoctorReport> {
    let mut write_error: Option<std::io::Error> = None;
    let report = run_with_callback(ctx, |check| {
        if write_error.is_some() {
            return;
        }
        if let Ok(check_value) = serde_json::to_value(check) {
            let record = json!({
                "schema": SCHEMA,
                "command": "doctor",
                "data": {
                    "event": "check",
                    "check": sanitize(check_value, show_secrets),
                }
            });
            if let Err(error) = writeln!(out, "{record}") {
                write_error = Some(error);
            }
        }
    })
    .await;

    if let Some(error) = write_error {
        return Err(error.into());
    }

    let summary_record = json!({
        "schema": SCHEMA,
        "command": "doctor",
        "data": {
            "event": "summary",
            "report": sanitize(serde_json::to_value(&report)?, show_secrets),
        }
    });
    writeln!(out, "{summary_record}")?;
    Ok(report)
}

async fn run_fix_jsonl_to(
    ctx: DoctorContext,
    request: FixRequest,
    show_secrets: bool,
    out: &mut dyn Write,
) -> Result<FixReport> {
    let mut write_error: Option<std::io::Error> = None;
    let fix_report = fix_with_callback(ctx, request, |item| {
        if write_error.is_some() {
            return;
        }
        if let Ok(item_value) = serde_json::to_value(item) {
            let record = json!({
                "schema": SCHEMA,
                "command": "doctor",
                "data": {
                    "event": "fix",
                    "item": sanitize(item_value, show_secrets),
                }
            });
            if let Err(error) = writeln!(out, "{record}") {
                write_error = Some(error);
            }
        }
    })
    .await;

    if let Some(error) = write_error {
        return Err(error.into());
    }

    let summary_record = json!({
        "schema": SCHEMA,
        "command": "doctor",
        "data": {
            "event": "fix_summary",
            "fix_report": sanitize(serde_json::to_value(&fix_report)?, show_secrets),
        }
    });
    writeln!(out, "{summary_record}")?;
    Ok(fix_report)
}

pub(super) async fn execute(args: &Args) -> Result<()> {
    diagnostics::validate_output(args)?;
    let ctx = context_from_args(args, false)?;
    let fix_mode = args.flag("fix") || args.get("fix-id").is_some();

    if fix_mode {
        let request = FixRequest {
            fix_ids: parse_fix_ids(args),
            dry_run: args.flag("dry-run"),
            allow_privileged: args.flag("allow-privileged"),
        };
        if request.allow_privileged && !request.dry_run {
            output::confirm(
                args,
                args.language().text(
                    "即将执行需要管理员权限的修复项（可能弹出系统授权窗口），继续？",
                    "About to run privileged remediation (may prompt for administrator authorization). Continue?",
                ),
            )
            .await?;
        }
        let fix_report = if args.flag("jsonl") && args.get("output").is_none() {
            let mut stdout = std::io::stdout().lock();
            let result =
                run_fix_jsonl_to(ctx, request, args.flag("show-secrets"), &mut stdout).await?;
            drop(stdout);
            if result.counts.failed > 0 || result.report.counts.fail > 0 {
                diagnostics::failure_hint(Some(args));
            }
            result
        } else {
            let result = fix(ctx, request).await;
            output::emit(args, serde_json::to_value(&result)?)?;
            result
        };

        let strict_warn_or_unknown = args.flag("strict")
            && (fix_report.report.counts.warn + fix_report.report.counts.unknown) > 0;
        let failed = if fix_report.dry_run {
            args.flag("strict") && (fix_report.report.counts.fail > 0 || strict_warn_or_unknown)
        } else {
            fix_report.counts.failed > 0
                || fix_report.report.counts.fail > 0
                || strict_warn_or_unknown
        };
        if failed {
            return Err(crate::commands::DoctorFailed.into());
        }
        return Ok(());
    }

    let report = if args.flag("jsonl") && args.get("output").is_none() {
        let mut stdout = std::io::stdout().lock();
        let report = run_jsonl_to(ctx, args.flag("show-secrets"), &mut stdout).await?;
        drop(stdout);
        if report.counts.fail > 0 {
            diagnostics::failure_hint(Some(args));
        }
        report
    } else {
        let report = run(ctx).await;
        output::emit(args, serde_json::to_value(&report)?)?;
        report
    };

    if report.counts.fail > 0
        || (args.flag("strict") && (report.counts.warn + report.counts.unknown) > 0)
    {
        return Err(crate::commands::DoctorFailed.into());
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::args::parse;

    fn write_stale_control_endpoint(root: &std::path::Path) -> std::path::PathBuf {
        let control = root.join("control.json");
        std::fs::write(
            &control,
            serde_json::to_vec(&json!({
                "protocol": peko_client_runtime::control::PROTOCOL,
                "port": 65531,
                "pid": 999_999,
                "owner": "daemon",
                "token": "0".repeat(64)
            }))
            .unwrap(),
        )
        .unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&control, std::fs::Permissions::from_mode(0o600)).unwrap();
        }
        control
    }

    #[tokio::test]
    async fn doctor_rejects_output_inside_data_directory_before_writing() {
        let temp = tempfile::tempdir().unwrap();
        let root = temp.path();
        let inside_output = root.join("doctor.json");
        let parsed = parse([
            "doctor".to_owned(),
            "--data-dir".to_owned(),
            root.to_string_lossy().into_owned(),
            "--output".to_owned(),
            inside_output.to_string_lossy().into_owned(),
        ])
        .unwrap();
        let error = execute(&parsed).await.unwrap_err();
        assert!(!inside_output.exists());
        assert!(
            format!("{error:#}").contains("数据目录之外")
                || format!("{error:#}").contains("outside")
        );
    }

    #[tokio::test]
    async fn doctor_keeps_nonexistent_data_dir_absent_and_emits_schema_one_report() {
        let temp = tempfile::tempdir().unwrap();
        let missing = temp.path().join("absent-cli-doctor-root");
        let output_dir = tempfile::tempdir().unwrap();
        let out_file = output_dir.path().join("doctor-report.json");
        let parsed = parse([
            "doctor".to_owned(),
            "--data-dir".to_owned(),
            missing.to_string_lossy().into_owned(),
            "--category".to_owned(),
            "storage".to_owned(),
            "--output".to_owned(),
            out_file.to_string_lossy().into_owned(),
            "--lang".to_owned(),
            "en".to_owned(),
            "--quiet".to_owned(),
        ])
        .unwrap();
        execute(&parsed).await.unwrap();
        assert!(!missing.exists());
        let saved: Value = serde_json::from_slice(&std::fs::read(&out_file).unwrap()).unwrap();
        assert_eq!(saved["schema"], 1);
        assert_eq!(saved["command"], "doctor");
        assert_eq!(saved["data"]["schema"], 1);
        assert!(
            saved["data"]["checks"]
                .as_array()
                .unwrap()
                .iter()
                .any(|c| c["id"] == "storage.data_dir")
        );
    }

    #[tokio::test]
    async fn doctor_jsonl_streams_check_events_then_summary() {
        let temp = tempfile::tempdir().unwrap();
        let missing = temp.path().join("absent-jsonl-doctor-root");
        let parsed = parse([
            "doctor".to_owned(),
            "--data-dir".to_owned(),
            missing.to_string_lossy().into_owned(),
            "--category".to_owned(),
            "storage".to_owned(),
            "--jsonl".to_owned(),
            "--lang".to_owned(),
            "en".to_owned(),
        ])
        .unwrap();
        let ctx = context_from_args(&parsed, false).unwrap();
        let mut buffer = Vec::new();
        let report = run_jsonl_to(ctx, false, &mut buffer).await.unwrap();
        assert!(!missing.exists());

        let text = String::from_utf8(buffer).unwrap();
        let lines: Vec<Value> = text
            .lines()
            .map(|line| serde_json::from_str::<Value>(line).unwrap())
            .collect();
        assert!(lines.len() >= 2);
        for check_line in &lines[..lines.len() - 1] {
            assert_eq!(check_line["schema"], 1);
            assert_eq!(check_line["command"], "doctor");
            assert_eq!(check_line["data"]["event"], "check");
            assert!(check_line["data"]["check"]["id"].is_string());
        }
        let summary_line = lines.last().unwrap();
        assert_eq!(summary_line["schema"], 1);
        assert_eq!(summary_line["command"], "doctor");
        assert_eq!(summary_line["data"]["event"], "summary");
        assert_eq!(
            summary_line["data"]["report"]["checks"]
                .as_array()
                .unwrap()
                .len(),
            report.checks.len()
        );
    }

    #[tokio::test]
    async fn doctor_fix_dry_run_preserves_stale_endpoint_and_emits_plan() {
        let temp = tempfile::tempdir().unwrap();
        let control = write_stale_control_endpoint(temp.path());
        let output_dir = tempfile::tempdir().unwrap();
        let out_file = output_dir.path().join("fix-dry-run.json");
        let parsed = parse([
            "doctor".to_owned(),
            "--data-dir".to_owned(),
            temp.path().to_string_lossy().into_owned(),
            "--category".to_owned(),
            "runtime".to_owned(),
            "--fix".to_owned(),
            "--dry-run".to_owned(),
            "--output".to_owned(),
            out_file.to_string_lossy().into_owned(),
            "--lang".to_owned(),
            "en".to_owned(),
            "--quiet".to_owned(),
        ])
        .unwrap();

        execute(&parsed).await.unwrap();
        assert!(control.exists());
        let saved: Value = serde_json::from_slice(&std::fs::read(&out_file).unwrap()).unwrap();
        assert_eq!(saved["schema"], 1);
        assert_eq!(saved["command"], "doctor");
        assert_eq!(saved["data"]["schema"], 1);
        assert_eq!(saved["data"]["dry_run"], true);
        assert!(saved["data"]["counts"]["planned"].as_u64().unwrap() >= 1);
    }

    #[tokio::test]
    async fn doctor_fix_removes_stale_endpoint_and_reports_pass() {
        let temp = tempfile::tempdir().unwrap();
        let control = write_stale_control_endpoint(temp.path());
        let output_dir = tempfile::tempdir().unwrap();
        let out_file = output_dir.path().join("fix-apply.json");
        let parsed = parse([
            "doctor".to_owned(),
            "--data-dir".to_owned(),
            temp.path().to_string_lossy().into_owned(),
            "--category".to_owned(),
            "runtime".to_owned(),
            "--fix".to_owned(),
            "--output".to_owned(),
            out_file.to_string_lossy().into_owned(),
            "--lang".to_owned(),
            "en".to_owned(),
            "--quiet".to_owned(),
        ])
        .unwrap();

        execute(&parsed).await.unwrap();
        assert!(!control.exists());
        let saved: Value = serde_json::from_slice(&std::fs::read(&out_file).unwrap()).unwrap();
        assert!(saved["data"]["counts"]["applied"].as_u64().unwrap() >= 1);
        let backend = saved["data"]["report"]["checks"]
            .as_array()
            .unwrap()
            .iter()
            .find(|c| c["id"] == "runtime.backend")
            .unwrap();
        assert_eq!(backend["status"], "pass");
    }

    #[tokio::test]
    async fn doctor_fix_jsonl_streams_fix_events_then_fix_summary() {
        let temp = tempfile::tempdir().unwrap();
        let control = write_stale_control_endpoint(temp.path());
        let parsed = parse([
            "doctor".to_owned(),
            "--data-dir".to_owned(),
            temp.path().to_string_lossy().into_owned(),
            "--category".to_owned(),
            "runtime".to_owned(),
            "--fix-id".to_owned(),
            "runtime.clean_stale_endpoint".to_owned(),
            "--jsonl".to_owned(),
            "--lang".to_owned(),
            "en".to_owned(),
        ])
        .unwrap();
        let ctx = context_from_args(&parsed, false).unwrap();
        let request = FixRequest {
            fix_ids: parse_fix_ids(&parsed),
            dry_run: false,
            allow_privileged: false,
        };
        let mut buffer = Vec::new();
        let fix_report = run_fix_jsonl_to(ctx, request, false, &mut buffer)
            .await
            .unwrap();
        assert!(!control.exists());

        let text = String::from_utf8(buffer).unwrap();
        let lines: Vec<Value> = text
            .lines()
            .map(|line| serde_json::from_str::<Value>(line).unwrap())
            .collect();
        assert!(lines.len() >= 2);
        for item_line in &lines[..lines.len() - 1] {
            assert_eq!(item_line["schema"], 1);
            assert_eq!(item_line["command"], "doctor");
            assert_eq!(item_line["data"]["event"], "fix");
            assert!(item_line["data"]["item"]["fix_id"].is_string());
        }
        let summary_line = lines.last().unwrap();
        assert_eq!(summary_line["schema"], 1);
        assert_eq!(summary_line["command"], "doctor");
        assert_eq!(summary_line["data"]["event"], "fix_summary");
        assert_eq!(
            summary_line["data"]["fix_report"]["items"]
                .as_array()
                .unwrap()
                .len(),
            fix_report.items.len()
        );
    }
}
