#[cfg(target_os = "android")]
use crate::android::MobileIntent;
#[cfg(not(target_os = "android"))]
use crate::test_ui::MobileIntent;
use anyhow::{Result, ensure};
use peko_mobile_runtime::core::{config::Language, protection::READ_ONLY_NOTICE};

pub(crate) fn check(
    intent: MobileIntent,
    value: &str,
    configured: bool,
    pending: bool,
    language: Language,
) -> Result<()> {
    ensure!(
        !(configured || pending) || allowed(intent, value),
        "{}",
        language.text(
            READ_ONLY_NOTICE,
            "Disable Claude protection first; network changes and updates are locked while protection is active",
        )
    );
    Ok(())
}

fn allowed(intent: MobileIntent, value: &str) -> bool {
    if intent == MobileIntent::RuleSet {
        return matches!(value, "preview" | "references");
    }
    matches!(
        intent,
        MobileIntent::Navigate
            | MobileIntent::RestartCore
            | MobileIntent::Appearance
            | MobileIntent::AppearanceStyle
            | MobileIntent::ThemeChoice
            | MobileIntent::ImportTheme
            | MobileIntent::RemoveTheme
            | MobileIntent::ExportThemePrompt
            | MobileIntent::HideSeasonalGreeting
            | MobileIntent::Accent
            | MobileIntent::TextScale
            | MobileIntent::Language
            | MobileIntent::NodeSort
            | MobileIntent::ClearLogs
            | MobileIntent::OverviewNetworkRefresh
            | MobileIntent::OverviewServicesRefresh
            | MobileIntent::OverviewPrivacy
            | MobileIntent::Query
            | MobileIntent::NodePage
            | MobileIntent::GroupExpansion
            | MobileIntent::GroupPage
            | MobileIntent::GroupPagination
            | MobileIntent::ProfilePage
            | MobileIntent::ProfilePagination
            | MobileIntent::ProfileNew
            | MobileIntent::ProfileClose
            | MobileIntent::PickFile
            | MobileIntent::ProfileClearFile
            | MobileIntent::ImportPluginOpen
            | MobileIntent::ImportMode
            | MobileIntent::ImportPluginSelect
            | MobileIntent::ImportPluginInput
            | MobileIntent::ImportPluginField
            | MobileIntent::ImportPluginClearSecret
            | MobileIntent::EditProfileOpen
            | MobileIntent::ConnectionPage
            | MobileIntent::RulePage
            | MobileIntent::RuleFilter
            | MobileIntent::RuleSelect
            | MobileIntent::ConnectionSort
            | MobileIntent::ConnectionDetail
            | MobileIntent::Copy
            | MobileIntent::LogLevel
            | MobileIntent::ExportLogs
            | MobileIntent::ExportDiagnostics
            | MobileIntent::CopyDiagnostics
            | MobileIntent::ReportIssue
            | MobileIntent::Probe
            | MobileIntent::NetworkTool
            | MobileIntent::ProbeCancel
            | MobileIntent::SiteStart
            | MobileIntent::SiteCancel
            | MobileIntent::SiteCategory
            | MobileIntent::SiteFilter
            | MobileIntent::SiteRetest
            | MobileIntent::SiteProbe
            | MobileIntent::SiteDetail
            | MobileIntent::ClaudeStart
            | MobileIntent::ClaudeBrowserRetry
            | MobileIntent::ClaudeCancel
            | MobileIntent::ExportReport
            | MobileIntent::NodeDelay
            | MobileIntent::GroupDelay
            | MobileIntent::DelayAll
            | MobileIntent::SystemNotification
            | MobileIntent::CancelUpdate
            | MobileIntent::OpenRelease
            | MobileIntent::OpenGuide
            | MobileIntent::OpenWebsite
            | MobileIntent::SameIpEditor
            | MobileIntent::SameIpPreviewRefresh
    ) || (intent == MobileIntent::ClaudeProtection && value == "false")
        || (intent == MobileIntent::ApplicationPolicy
            && matches!(
                value,
                "open" | "refresh" | "query" | "filter" | "system" | "edit" | "cancel" | "close"
            ))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rule_set_preview_and_references_remain_available_during_protection() {
        for (configured, pending) in [(true, false), (false, true)] {
            let check = |value| {
                super::check(
                    MobileIntent::RuleSet,
                    value,
                    configured,
                    pending,
                    Language::English,
                )
            };
            for value in ["preview", "references"] {
                assert!(check(value).is_ok());
            }
            for value in [
                "https",
                "document",
                "refresh",
                "refresh-all",
                "import-preset",
                "apply-scheme",
                "bind",
                "unbind",
                "remove",
            ] {
                assert!(check(value).is_err());
            }
        }
    }

    #[test]
    fn connection_close_is_blocked_while_protection_is_configured_or_changing() {
        for (configured, pending) in [(false, false), (true, false), (false, true), (true, true)] {
            let check =
                |intent, value| super::check(intent, value, configured, pending, Language::English);
            assert_eq!(
                check(MobileIntent::CloseConnection, "connection-id").is_ok(),
                !(configured || pending)
            );
            assert_eq!(
                check(MobileIntent::CloseAll, "").is_ok(),
                !(configured || pending)
            );
            assert!(check(MobileIntent::ConnectionDetail, "connection-id").is_ok());
            assert!(check(MobileIntent::Copy, "connection:connection-id").is_ok());
            assert_eq!(
                check(MobileIntent::GeoSource, "DustinWin Full").is_ok(),
                !(configured || pending)
            );
            assert_eq!(
                check(MobileIntent::FakeIpFilterPreset, "DustinWin Lite").is_ok(),
                !(configured || pending)
            );
            assert_eq!(
                check(MobileIntent::GroupAutoSwitchPolicy, "conservative").is_ok(),
                !(configured || pending)
            );
            assert_eq!(
                check(MobileIntent::CoreLogLevel, "debug").is_ok(),
                !(configured || pending)
            );
            assert!(check(MobileIntent::ImportPluginOpen, "").is_ok());
            assert!(check(MobileIntent::EditProfileOpen, "sub-1").is_ok());
            assert!(check(MobileIntent::SameIpEditor, "true").is_ok());
            assert!(check(MobileIntent::SameIpPreviewRefresh, "").is_ok());
            assert_eq!(
                check(MobileIntent::SameIpMerge, "true").is_ok(),
                !(configured || pending)
            );
            assert_eq!(
                check(MobileIntent::SameIpMergeDomains, "false").is_ok(),
                !(configured || pending)
            );
            assert_eq!(
                check(MobileIntent::SameIpPriorityMove, "trojan").is_ok(),
                !(configured || pending)
            );
            assert_eq!(
                check(MobileIntent::SameIpPriorityReset, "").is_ok(),
                !(configured || pending)
            );
            assert_eq!(
                check(MobileIntent::SameIpPriorityApply, "").is_ok(),
                !(configured || pending)
            );
            assert_eq!(
                check(MobileIntent::ImportPluginAction, "install").is_ok(),
                !(configured || pending)
            );
            assert_eq!(
                check(MobileIntent::ImportPluginReauth, "sub-1").is_ok(),
                !(configured || pending)
            );
        }
    }
}
