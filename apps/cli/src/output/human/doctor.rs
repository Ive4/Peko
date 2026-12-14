use super::fields::clean;
use anyhow::Result;
use peko_client_core::config::Language;
use peko_client_core::doctor::{CategorySummary, DoctorReport, FixReport, Status};
use serde_json::Value;
use std::io::Write;

fn write_category_header(
    out: &mut dyn Write,
    summary: &CategorySummary,
    language: Language,
) -> Result<()> {
    let mut parts = Vec::new();
    for (count, zh, en) in [
        (summary.pass, "通过", "pass"),
        (summary.warn, "警告", "warn"),
        (summary.fail, "失败", "fail"),
        (summary.unknown, "未知", "unknown"),
        (summary.skipped, "跳过", "skipped"),
    ] {
        if count > 0 {
            parts.push(match language {
                Language::SimplifiedChinese => format!("{count} {zh}"),
                _ => format!("{count} {en}"),
            });
        }
    }
    writeln!(
        out,
        "[{} ({})] {}",
        clean(&summary.title),
        summary.category.id(),
        parts.join(" · ")
    )?;
    Ok(())
}

fn write_report(out: &mut dyn Write, report: &DoctorReport, language: Language) -> Result<()> {
    let mode = if report.online {
        language.text("本地 + 在线回环", "Local + online loopback")
    } else {
        language.text(
            "仅本地检测（传入 --online 可附加外网回环检查）",
            "Local checks only (pass --online for loopback probes)",
        )
    };
    writeln!(
        out,
        "{}  [{}] {}  ·  {}  ·  {} ms",
        language.text("环境体检", "Environment Doctor"),
        report.overall.tag(),
        report.overall.label(language),
        mode,
        report.elapsed_ms,
    )?;

    for category in &report.categories {
        let checks: Vec<_> = report
            .checks
            .iter()
            .filter(|check| check.category == category.category)
            .collect();
        if checks.is_empty() {
            continue;
        }
        writeln!(out)?;
        write_category_header(out, category, language)?;
        for check in checks {
            if matches!(check.status, Status::Pass | Status::Skipped) {
                writeln!(
                    out,
                    "  [{}] {} — {}",
                    check.status.tag(),
                    clean(&check.title),
                    clean(&check.summary),
                )?;
                continue;
            }
            writeln!(
                out,
                "  [{}] {} ({})",
                check.status.tag(),
                clean(&check.title),
                clean(&check.id),
            )?;
            writeln!(out, "    {}", clean(&check.summary))?;
            if !check.evidence.is_empty() {
                let evidence = check
                    .evidence
                    .iter()
                    .map(|entry| format!("{}={}", clean(&entry.label), clean(&entry.value)))
                    .collect::<Vec<_>>()
                    .join(", ");
                writeln!(
                    out,
                    "    {}{}",
                    language.text("证据：", "Evidence: "),
                    evidence,
                )?;
            }
            if let Some(remediation) = &check.remediation {
                writeln!(
                    out,
                    "    {}{}",
                    language.text("建议修复：", "Suggested fix: "),
                    clean(&remediation.summary),
                )?;
                for (index, step) in remediation.steps.iter().enumerate() {
                    writeln!(out, "      {}. {}", index + 1, clean(step))?;
                }
                if let Some(command) = &remediation.command {
                    writeln!(
                        out,
                        "    {}{}",
                        language.text("命令：", "Command: "),
                        clean(command),
                    )?;
                }
                if let Some(blocked) = &remediation.blocked_reason {
                    writeln!(
                        out,
                        "    {}{}",
                        language.text("限制：", "Blocked: "),
                        clean(blocked),
                    )?;
                }
            }
        }
    }

    writeln!(out)?;
    writeln!(
        out,
        "{}",
        match language {
            Language::SimplifiedChinese => format!(
                "汇总：通过 {} · 警告 {} · 失败 {} · 未知 {} · 跳过 {}",
                report.counts.pass,
                report.counts.warn,
                report.counts.fail,
                report.counts.unknown,
                report.counts.skipped,
            ),
            _ => format!(
                "Summary: Pass {} · Warn {} · Fail {} · Unknown {} · Skipped {}",
                report.counts.pass,
                report.counts.warn,
                report.counts.fail,
                report.counts.unknown,
                report.counts.skipped,
            ),
        }
    )?;
    if !report.online {
        writeln!(
            out,
            "{}",
            language.text(
                "提示：运行 peko-cli doctor --online 可附加本地代理外网闭环与 DNS 对照检查。",
                "Tip: run peko-cli doctor --online to include proxy loopback and DNS comparison probes.",
            )
        )?;
    }
    Ok(())
}

fn write_fix_report(out: &mut dyn Write, fix_report: &FixReport, language: Language) -> Result<()> {
    let heading = if fix_report.dry_run {
        language.text("修复预览 (dry-run)", "Remediation Plan (dry-run)")
    } else {
        language.text("自动修复结果", "Remediation Results")
    };
    let scope = if fix_report.allow_privileged {
        language.text("含特权引导", "With privileged fixes")
    } else {
        language.text("仅安全自动修复", "Safe automatic fixes only")
    };
    writeln!(
        out,
        "{heading}  ·  {scope}  ·  {} ms",
        fix_report.elapsed_ms
    )?;

    if fix_report.items.is_empty() {
        writeln!(
            out,
            "  {}",
            language.text(
                "未发现可执行或匹配的修复项。",
                "No applicable or matching remediation items found.",
            )
        )?;
    } else {
        for item in &fix_report.items {
            if item.check_id.is_empty() {
                writeln!(
                    out,
                    "  [{}] {} — {}",
                    item.status.tag(),
                    clean(&item.fix_id),
                    item.status.label(language),
                )?;
            } else {
                writeln!(
                    out,
                    "  [{}] {} ({}) — {}",
                    item.status.tag(),
                    clean(&item.fix_id),
                    clean(&item.check_id),
                    item.status.label(language),
                )?;
            }
            writeln!(out, "    {}", clean(&item.summary))?;
            if let Some(detail) = &item.detail {
                writeln!(
                    out,
                    "    {}{}",
                    language.text("详情：", "Detail: "),
                    clean(detail),
                )?;
            }
            if let Some(command) = &item.command {
                writeln!(
                    out,
                    "    {}{}",
                    language.text("命令：", "Command: "),
                    clean(command),
                )?;
            }
        }
    }

    writeln!(out)?;
    writeln!(
        out,
        "{}",
        match language {
            Language::SimplifiedChinese => format!(
                "修复汇总：待执行 {} · 已修复 {} · 已跳过 {} · 受限 {} · 失败 {}",
                fix_report.counts.planned,
                fix_report.counts.applied,
                fix_report.counts.skipped,
                fix_report.counts.blocked,
                fix_report.counts.failed,
            ),
            _ => format!(
                "Fix Summary: Planned {} · Applied {} · Skipped {} · Blocked {} · Failed {}",
                fix_report.counts.planned,
                fix_report.counts.applied,
                fix_report.counts.skipped,
                fix_report.counts.blocked,
                fix_report.counts.failed,
            ),
        }
    )?;
    writeln!(out)?;
    writeln!(
        out,
        "--- {} ---",
        if fix_report.dry_run {
            language.text("当前体检状态", "Current Environment State")
        } else {
            language.text("修复后体检结果", "Post-Fix Verification")
        }
    )?;
    write_report(out, &fix_report.report, language)
}

pub(super) fn write(out: &mut dyn Write, value: &Value, language: Language) -> Result<()> {
    if value.get("items").is_some() && value.get("report").is_some() {
        let fix_report: FixReport = serde_json::from_value(value.clone())?;
        return write_fix_report(out, &fix_report, language);
    }
    let report: DoctorReport = serde_json::from_value(value.clone())?;
    write_report(out, &report, language)
}

#[cfg(test)]
mod tests {
    use super::*;
    use peko_client_core::doctor::{
        ActionKind, Category, CheckResult, EvidenceEntry, FixItemResult, FixItemStatus, FixTier,
        Remediation,
    };

    fn sample_report(language: Language) -> DoctorReport {
        let pass = CheckResult::pass(
            "storage.data_dir",
            Category::Storage,
            language.text("数据目录", "Data directory"),
            language.text("目录可读可写。", "Directory is readable and writable."),
            2,
        );
        let issue = CheckResult::issue(
            "network.mixed_port",
            Category::Network,
            language.text("混合端口", "Mixed port"),
            Status::Fail,
            language.text("端口已被占用。", "Port is already in use."),
            "mixed_port_in_use",
            4,
        )
        .with_evidence(vec![
            EvidenceEntry::new("mixed_port", "7890"),
            EvidenceEntry::new("suggested_port", "7891"),
        ])
        .with_remediation(Remediation {
            tier: FixTier::SafeAuto,
            fix_id: Some("network.switch_mixed_port".into()),
            action: ActionKind::Fix,
            action_target: Some("7891".into()),
            summary: language
                .text("切换到空闲端口 7891。", "Switch to free port 7891.")
                .to_owned(),
            steps: vec![
                language
                    .text(
                        "关闭冲突进程或更换端口",
                        "Stop conflicting app or switch port",
                    )
                    .to_owned(),
            ],
            command: Some("peko-cli config set mixed_port 7891".into()),
            blocked_reason: Some(
                language
                    .text("Claude 保护启用中。", "Claude protection is active.")
                    .to_owned(),
            ),
        });
        DoctorReport::from_checks(vec![pass, issue], false, 6, language)
    }

    #[test]
    fn renders_doctor_report_cleanly_in_chinese_and_english() {
        for (language, expected_fragments) in [
            (
                Language::SimplifiedChinese,
                [
                    "环境体检",
                    "[FAIL] 异常",
                    "[OK] 数据目录",
                    "[FAIL] 混合端口 (network.mixed_port)",
                    "证据：mixed_port=7890, suggested_port=7891",
                    "建议修复：切换到空闲端口 7891。",
                    "命令：peko-cli config set mixed_port 7891",
                    "限制：Claude 保护启用中。",
                    "汇总：通过 1 · 警告 0 · 失败 1",
                ],
            ),
            (
                Language::English,
                [
                    "Environment Doctor",
                    "[FAIL] Fail",
                    "[OK] Data directory",
                    "[FAIL] Mixed port (network.mixed_port)",
                    "Evidence: mixed_port=7890, suggested_port=7891",
                    "Suggested fix: Switch to free port 7891.",
                    "Command: peko-cli config set mixed_port 7891",
                    "Blocked: Claude protection is active.",
                    "Summary: Pass 1 · Warn 0 · Fail 1",
                ],
            ),
        ] {
            let value = serde_json::to_value(sample_report(language)).unwrap();
            let mut buffer = Vec::new();
            write(&mut buffer, &value, language).unwrap();
            let rendered = String::from_utf8(buffer).unwrap();
            assert!(
                !rendered.contains('\x1b'),
                "unexpected ANSI escape: {rendered}"
            );
            for fragment in expected_fragments {
                assert!(
                    rendered.contains(fragment),
                    "missing `{fragment}` in:\n{rendered}"
                );
            }
        }
    }

    #[test]
    fn renders_doctor_fix_report_cleanly_in_chinese_and_english() {
        for (language, dry_run, expected_fragments) in [
            (
                Language::SimplifiedChinese,
                true,
                vec![
                    "修复预览 (dry-run)",
                    "[PLAN] runtime.clean_stale_endpoint (runtime.backend) — 待执行",
                    "[BLOCKED] privilege.tun_env (privilege.tun_env) — 受限",
                    "修复汇总：待执行 1 · 已修复 0 · 已跳过 0 · 受限 1 · 失败 0",
                    "当前体检状态",
                ],
            ),
            (
                Language::English,
                false,
                vec![
                    "Remediation Results",
                    "[FIXED] runtime.clean_stale_endpoint (runtime.backend) — Applied",
                    "[FAIL] network.repair_system_proxy (network.proxy_drift) — Failed",
                    "Fix Summary: Planned 0 · Applied 1 · Skipped 0 · Blocked 0 · Failed 1",
                    "Post-Fix Verification",
                ],
            ),
        ] {
            let items = if dry_run {
                vec![
                    FixItemResult {
                        check_id: "runtime.backend".into(),
                        fix_id: "runtime.clean_stale_endpoint".into(),
                        tier: FixTier::SafeAuto,
                        status: FixItemStatus::Planned,
                        summary: language.text("待清理。", "Planned.").to_owned(),
                        detail: None,
                        command: None,
                        elapsed_ms: 0,
                    },
                    FixItemResult {
                        check_id: "privilege.tun_env".into(),
                        fix_id: "privilege.tun_env".into(),
                        tier: FixTier::PrivilegedGuided,
                        status: FixItemStatus::Blocked,
                        summary: language.text("受限。", "Blocked.").to_owned(),
                        detail: Some(
                            language
                                .text("需管理员授权。", "Requires admin.")
                                .to_owned(),
                        ),
                        command: Some("peko-cli proxy tun".into()),
                        elapsed_ms: 0,
                    },
                ]
            } else {
                vec![
                    FixItemResult {
                        check_id: "runtime.backend".into(),
                        fix_id: "runtime.clean_stale_endpoint".into(),
                        tier: FixTier::SafeAuto,
                        status: FixItemStatus::Applied,
                        summary: language.text("已清理。", "Removed.").to_owned(),
                        detail: None,
                        command: None,
                        elapsed_ms: 1,
                    },
                    FixItemResult {
                        check_id: "network.proxy_drift".into(),
                        fix_id: "network.repair_system_proxy".into(),
                        tier: FixTier::SafeAuto,
                        status: FixItemStatus::Failed,
                        summary: language.text("失败。", "Failed.").to_owned(),
                        detail: Some("io error".into()),
                        command: Some("peko-cli proxy off".into()),
                        elapsed_ms: 2,
                    },
                ]
            };
            let fix_report = FixReport::new(dry_run, false, 10, items, sample_report(language));
            let value = serde_json::to_value(&fix_report).unwrap();
            let mut buffer = Vec::new();
            write(&mut buffer, &value, language).unwrap();
            let rendered = String::from_utf8(buffer).unwrap();
            assert!(
                !rendered.contains('\x1b'),
                "unexpected ANSI escape: {rendered}"
            );
            for fragment in expected_fragments {
                assert!(
                    rendered.contains(fragment),
                    "missing `{fragment}` in:\n{rendered}"
                );
            }
        }
    }
}
