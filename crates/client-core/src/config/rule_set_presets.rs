//! Built-in rule set presets and schemes from DustinWin/ruleset_geodata.
use super::Language;
use super::rule_sets::{Behavior, Format, RuleSet, RuleSetSource, SNAPSHOT_LIMIT};
use crate::network::Route;
use anyhow::{Context, Result, bail, ensure};
use reqwest::Url;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::time::Duration;

pub const DUSTINWIN_RULESET_RELEASE_API: &str =
    "https://api.github.com/repos/DustinWin/ruleset_geodata/releases/tags/mihomo-ruleset";
pub const DUSTINWIN_RULESET_DOWNLOAD_BASE: &str =
    "https://github.com/DustinWin/ruleset_geodata/releases/download/mihomo-ruleset/";

const RELEASE_JSON_LIMIT: usize = 1024 * 1024;

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum PresetProvider {
    DustinWin,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum PresetCategory {
    Ads,
    Local,
    ChinaServices,
    AiAndGames,
    Media,
    Network,
    Routing,
    FakeIp,
}

impl PresetCategory {
    pub fn label(self, language: Language) -> &'static str {
        match self {
            Self::Ads => language.text("广告拦截", "Ad Blocking"),
            Self::Local => language.text("本地与 BT", "Local & P2P"),
            Self::ChinaServices => language.text("国内常用服务", "China Services"),
            Self::AiAndGames => language.text("AI 与游戏", "AI & Gaming"),
            Self::Media => language.text("流媒体", "Streaming Media"),
            Self::Network => language.text("测速与通信", "Network & Messaging"),
            Self::Routing => language.text("国内外分流", "Domain & IP Routing"),
            Self::FakeIp => language.text("Fake-IP 过滤", "Fake-IP Filter"),
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum PresetTargetRole {
    Direct,
    Reject,
    Proxy,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct RuleSetPreset {
    pub key: &'static str,
    pub slug: &'static str,
    pub name_zh: &'static str,
    pub name_en: &'static str,
    pub desc_zh: &'static str,
    pub desc_en: &'static str,
    pub category: PresetCategory,
    pub behavior: Behavior,
    pub default_role: PresetTargetRole,
    pub routing_eligible: bool,
}

impl RuleSetPreset {
    pub fn name(self, language: Language) -> &'static str {
        language.text(self.name_zh, self.name_en)
    }

    pub fn description(self, language: Language) -> &'static str {
        language.text(self.desc_zh, self.desc_en)
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct RuleSetScheme {
    pub id: &'static str,
    pub name_zh: &'static str,
    pub name_en: &'static str,
    pub desc_zh: &'static str,
    pub desc_en: &'static str,
    pub keys: &'static [&'static str],
}

impl RuleSetScheme {
    pub fn name(self, language: Language) -> &'static str {
        language.text(self.name_zh, self.name_en)
    }

    pub fn description(self, language: Language) -> &'static str {
        language.text(self.desc_zh, self.desc_en)
    }
}

pub const DUSTINWIN_PRESETS: &[RuleSetPreset] = &[
    RuleSetPreset {
        key: "dustinwin/ads",
        slug: "ads",
        name_zh: "广告域名 (ads)",
        name_en: "Ad Domains (ads)",
        desc_zh: "anti-AD 广告与隐私追踪拦截域名集",
        desc_en: "Ad and tracker blocking domains from anti-AD",
        category: PresetCategory::Ads,
        behavior: Behavior::Domain,
        default_role: PresetTargetRole::Reject,
        routing_eligible: true,
    },
    RuleSetPreset {
        key: "dustinwin/private",
        slug: "private",
        name_zh: "私有网络域名 (private)",
        name_en: "Private Domains (private)",
        desc_zh: "局域网保留域名及常用本地面板域名",
        desc_en: "Private local domains and common dashboard hosts",
        category: PresetCategory::Local,
        behavior: Behavior::Domain,
        default_role: PresetTargetRole::Direct,
        routing_eligible: true,
    },
    RuleSetPreset {
        key: "dustinwin/privateip",
        slug: "privateip",
        name_zh: "私有网络 IP (privateip)",
        name_en: "Private IP CIDRs (privateip)",
        desc_zh: "内网与保留地址 IP 段",
        desc_en: "Private and reserved IP ranges",
        category: PresetCategory::Local,
        behavior: Behavior::IpCidr,
        default_role: PresetTargetRole::Direct,
        routing_eligible: true,
    },
    RuleSetPreset {
        key: "dustinwin/trackerslist",
        slug: "trackerslist",
        name_zh: "BT Tracker 域名 (trackerslist)",
        name_en: "BT Trackers (trackerslist)",
        desc_zh: "常用 BT Tracker 服务器域名，建议直连",
        desc_en: "BitTorrent tracker domains, usually routed direct",
        category: PresetCategory::Local,
        behavior: Behavior::Domain,
        default_role: PresetTargetRole::Direct,
        routing_eligible: true,
    },
    RuleSetPreset {
        key: "dustinwin/microsoft-cn",
        slug: "microsoft-cn",
        name_zh: "微软中国服务 (microsoft-cn)",
        name_en: "Microsoft CN (microsoft-cn)",
        desc_zh: "国内可直连的微软服务域名",
        desc_en: "Microsoft domains reachable directly in Mainland China",
        category: PresetCategory::ChinaServices,
        behavior: Behavior::Domain,
        default_role: PresetTargetRole::Direct,
        routing_eligible: true,
    },
    RuleSetPreset {
        key: "dustinwin/apple-cn",
        slug: "apple-cn",
        name_zh: "苹果中国服务 (apple-cn)",
        name_en: "Apple CN (apple-cn)",
        desc_zh: "国内 CDN 与苹果中国区服务域名",
        desc_en: "Apple China CDN and App Store domains",
        category: PresetCategory::ChinaServices,
        behavior: Behavior::Domain,
        default_role: PresetTargetRole::Direct,
        routing_eligible: true,
    },
    RuleSetPreset {
        key: "dustinwin/google-cn",
        slug: "google-cn",
        name_zh: "谷歌国内可用服务 (google-cn)",
        name_en: "Google CN (google-cn)",
        desc_zh: "Google CN 与 FCM 推送等国内直连域名",
        desc_en: "Google CN and FCM push domains",
        category: PresetCategory::ChinaServices,
        behavior: Behavior::Domain,
        default_role: PresetTargetRole::Direct,
        routing_eligible: true,
    },
    RuleSetPreset {
        key: "dustinwin/games-cn",
        slug: "games-cn",
        name_zh: "国内游戏服务 (games-cn)",
        name_en: "China Games (games-cn)",
        desc_zh: "游戏平台下载加速与国服域名",
        desc_en: "China game servers and game CDN download domains",
        category: PresetCategory::ChinaServices,
        behavior: Behavior::Domain,
        default_role: PresetTargetRole::Direct,
        routing_eligible: true,
    },
    RuleSetPreset {
        key: "dustinwin/ai",
        slug: "ai",
        name_zh: "AI 平台 (ai)",
        name_en: "AI Platforms (ai)",
        desc_zh: "OpenAI、Claude、Gemini 等海外 AI 服务域名",
        desc_en: "OpenAI, Claude, Gemini, and other AI service domains",
        category: PresetCategory::AiAndGames,
        behavior: Behavior::Domain,
        default_role: PresetTargetRole::Proxy,
        routing_eligible: true,
    },
    RuleSetPreset {
        key: "dustinwin/games",
        slug: "games",
        name_zh: "海外游戏平台 (games)",
        name_en: "Global Games (games)",
        desc_zh: "Steam、Epic、主机商店等海外游戏平台域名",
        desc_en: "International game storefronts and platform domains",
        category: PresetCategory::AiAndGames,
        behavior: Behavior::Domain,
        default_role: PresetTargetRole::Proxy,
        routing_eligible: true,
    },
    RuleSetPreset {
        key: "dustinwin/netflix",
        slug: "netflix",
        name_zh: "Netflix 域名 (netflix)",
        name_en: "Netflix Domains (netflix)",
        desc_zh: "Netflix 流媒体域名",
        desc_en: "Netflix streaming domains",
        category: PresetCategory::Media,
        behavior: Behavior::Domain,
        default_role: PresetTargetRole::Proxy,
        routing_eligible: true,
    },
    RuleSetPreset {
        key: "dustinwin/netflixip",
        slug: "netflixip",
        name_zh: "Netflix IP (netflixip)",
        name_en: "Netflix IP CIDRs (netflixip)",
        desc_zh: "Netflix ASN 所属 IP 段",
        desc_en: "Netflix ASN IP CIDR ranges",
        category: PresetCategory::Media,
        behavior: Behavior::IpCidr,
        default_role: PresetTargetRole::Proxy,
        routing_eligible: true,
    },
    RuleSetPreset {
        key: "dustinwin/disney",
        slug: "disney",
        name_zh: "Disney+ 域名 (disney)",
        name_en: "Disney+ Domains (disney)",
        desc_zh: "Disney+ 流媒体域名",
        desc_en: "Disney+ streaming domains",
        category: PresetCategory::Media,
        behavior: Behavior::Domain,
        default_role: PresetTargetRole::Proxy,
        routing_eligible: true,
    },
    RuleSetPreset {
        key: "dustinwin/max",
        slug: "max",
        name_zh: "Max 域名 (max)",
        name_en: "Max Domains (max)",
        desc_zh: "HBO / Max 流媒体域名",
        desc_en: "HBO / Max streaming domains",
        category: PresetCategory::Media,
        behavior: Behavior::Domain,
        default_role: PresetTargetRole::Proxy,
        routing_eligible: true,
    },
    RuleSetPreset {
        key: "dustinwin/primevideo",
        slug: "primevideo",
        name_zh: "Prime Video 域名 (primevideo)",
        name_en: "Prime Video Domains (primevideo)",
        desc_zh: "Amazon Prime Video 流媒体域名",
        desc_en: "Amazon Prime Video streaming domains",
        category: PresetCategory::Media,
        behavior: Behavior::Domain,
        default_role: PresetTargetRole::Proxy,
        routing_eligible: true,
    },
    RuleSetPreset {
        key: "dustinwin/appletv",
        slug: "appletv",
        name_zh: "Apple TV+ 域名 (appletv)",
        name_en: "Apple TV+ Domains (appletv)",
        desc_zh: "Apple TV+ 流媒体域名",
        desc_en: "Apple TV+ streaming domains",
        category: PresetCategory::Media,
        behavior: Behavior::Domain,
        default_role: PresetTargetRole::Proxy,
        routing_eligible: true,
    },
    RuleSetPreset {
        key: "dustinwin/youtube",
        slug: "youtube",
        name_zh: "YouTube 域名 (youtube)",
        name_en: "YouTube Domains (youtube)",
        desc_zh: "YouTube 视频及图片 CDN 域名",
        desc_en: "YouTube video and media CDN domains",
        category: PresetCategory::Media,
        behavior: Behavior::Domain,
        default_role: PresetTargetRole::Proxy,
        routing_eligible: true,
    },
    RuleSetPreset {
        key: "dustinwin/tiktok",
        slug: "tiktok",
        name_zh: "TikTok 域名 (tiktok)",
        name_en: "TikTok Domains (tiktok)",
        desc_zh: "TikTok 海外版域名",
        desc_en: "TikTok international domains",
        category: PresetCategory::Media,
        behavior: Behavior::Domain,
        default_role: PresetTargetRole::Proxy,
        routing_eligible: true,
    },
    RuleSetPreset {
        key: "dustinwin/bilibili",
        slug: "bilibili",
        name_zh: "哔哩哔哩域名 (bilibili)",
        name_en: "Bilibili Domains (bilibili)",
        desc_zh: "Bilibili 视频与番剧相关域名",
        desc_en: "Bilibili video and regional domains",
        category: PresetCategory::Media,
        behavior: Behavior::Domain,
        default_role: PresetTargetRole::Direct,
        routing_eligible: true,
    },
    RuleSetPreset {
        key: "dustinwin/spotify",
        slug: "spotify",
        name_zh: "Spotify 域名 (spotify)",
        name_en: "Spotify Domains (spotify)",
        desc_zh: "Spotify 音乐流媒体域名",
        desc_en: "Spotify music streaming domains",
        category: PresetCategory::Media,
        behavior: Behavior::Domain,
        default_role: PresetTargetRole::Proxy,
        routing_eligible: true,
    },
    RuleSetPreset {
        key: "dustinwin/media",
        slug: "media",
        name_zh: "海外媒体聚合 (media)",
        name_en: "Global Media (media)",
        desc_zh: "其他常见海外影音与娱乐媒体域名",
        desc_en: "General international entertainment and media domains",
        category: PresetCategory::Media,
        behavior: Behavior::Domain,
        default_role: PresetTargetRole::Proxy,
        routing_eligible: true,
    },
    RuleSetPreset {
        key: "dustinwin/networktest",
        slug: "networktest",
        name_zh: "网络测速与 IP 检测 (networktest)",
        name_en: "Network Speedtest (networktest)",
        desc_zh: "IPv6 测试、测速站点与 IP 归属地检测域名",
        desc_en: "Speedtest, IPv6 check, and IP geolocation test domains",
        category: PresetCategory::Network,
        behavior: Behavior::Domain,
        default_role: PresetTargetRole::Direct,
        routing_eligible: true,
    },
    RuleSetPreset {
        key: "dustinwin/telegramip",
        slug: "telegramip",
        name_zh: "Telegram IP (telegramip)",
        name_en: "Telegram IP CIDRs (telegramip)",
        desc_zh: "Telegram 官方及 ASN IP 段",
        desc_en: "Telegram official and ASN IP CIDR ranges",
        category: PresetCategory::Network,
        behavior: Behavior::IpCidr,
        default_role: PresetTargetRole::Proxy,
        routing_eligible: true,
    },
    RuleSetPreset {
        key: "dustinwin/tld-proxy",
        slug: "tld-proxy",
        name_zh: "海外顶级域名 (tld-proxy)",
        name_en: "Foreign TLDs (tld-proxy)",
        desc_zh: "常见非中国地区专用顶级域名后缀",
        desc_en: "Non-Mainland-China top-level domain suffixes",
        category: PresetCategory::Routing,
        behavior: Behavior::Domain,
        default_role: PresetTargetRole::Proxy,
        routing_eligible: true,
    },
    RuleSetPreset {
        key: "dustinwin/gfw",
        slug: "gfw",
        name_zh: "GFW 名单域名 (gfw)",
        name_en: "GFW List Domains (gfw)",
        desc_zh: "基于 GFWList 的常见受限代理域名",
        desc_en: "GFWList proxy domain collection",
        category: PresetCategory::Routing,
        behavior: Behavior::Domain,
        default_role: PresetTargetRole::Proxy,
        routing_eligible: true,
    },
    RuleSetPreset {
        key: "dustinwin/proxy",
        slug: "proxy",
        name_zh: "海外代理域名 (proxy)",
        name_en: "Proxy Domains (proxy)",
        desc_zh: "geolocation-!cn 与 GFWList 合并的海外域名集",
        desc_en: "Combined geolocation-!cn and GFWList proxy domains",
        category: PresetCategory::Routing,
        behavior: Behavior::Domain,
        default_role: PresetTargetRole::Proxy,
        routing_eligible: true,
    },
    RuleSetPreset {
        key: "dustinwin/cn",
        slug: "cn",
        name_zh: "国内域名完整版 (cn)",
        name_en: "China Domains Full (cn)",
        desc_zh: "v2fly cn 与 dnsmasq-china-list 合并的完整国内域名",
        desc_en: "Full Mainland China domains from v2fly and dnsmasq-china-list",
        category: PresetCategory::Routing,
        behavior: Behavior::Domain,
        default_role: PresetTargetRole::Direct,
        routing_eligible: true,
    },
    RuleSetPreset {
        key: "dustinwin/cn-lite",
        slug: "cn-lite",
        name_zh: "国内域名精简版 (cn-lite)",
        name_en: "China Domains Lite (cn-lite)",
        desc_zh: "仅含 v2fly cn 精选数据的轻量国内域名",
        desc_en: "Compact Mainland China domains from v2fly cn",
        category: PresetCategory::Routing,
        behavior: Behavior::Domain,
        default_role: PresetTargetRole::Direct,
        routing_eligible: true,
    },
    RuleSetPreset {
        key: "dustinwin/cnip",
        slug: "cnip",
        name_zh: "国内 IP (cnip)",
        name_en: "China IP CIDRs (cnip)",
        desc_zh: "苍狼山庄 IPNetDB 与 china-operator-ip 合并国内 IP 段",
        desc_en: "Mainland China IP CIDR ranges",
        category: PresetCategory::Routing,
        behavior: Behavior::IpCidr,
        default_role: PresetTargetRole::Direct,
        routing_eligible: true,
    },
    RuleSetPreset {
        key: "dustinwin/fakeip-filter",
        slug: "fakeip-filter",
        name_zh: "Fake-IP 过滤完整版 (fakeip-filter)",
        name_en: "Fake-IP Filter Full (fakeip-filter)",
        desc_zh: "仅用于 DNS Fake-IP 排除的域名列表（包含 NTP/STUN 与常用排除）",
        desc_en: "DNS Fake-IP exclusion list only (NTP/STUN and common filters)",
        category: PresetCategory::FakeIp,
        behavior: Behavior::Domain,
        default_role: PresetTargetRole::Direct,
        routing_eligible: false,
    },
    RuleSetPreset {
        key: "dustinwin/fakeip-filter-lite",
        slug: "fakeip-filter-lite",
        name_zh: "Fake-IP 过滤精简版 (fakeip-filter-lite)",
        name_en: "Fake-IP Filter Lite (fakeip-filter-lite)",
        desc_zh: "仅含 NTP 与 STUN 域名的精简 Fake-IP 过滤列表",
        desc_en: "Compact DNS Fake-IP exclusion list (NTP and STUN only)",
        category: PresetCategory::FakeIp,
        behavior: Behavior::Domain,
        default_role: PresetTargetRole::Direct,
        routing_eligible: false,
    },
];

pub const DUSTINWIN_SCHEMES: &[RuleSetScheme] = &[
    RuleSetScheme {
        id: "dustinwin-full",
        name_zh: "DustinWin Full（全分组分流）",
        name_en: "DustinWin Full",
        desc_zh: "完整规则集组合：去广告、AI、流媒体、游戏平台、国内外域名与 IP 分流（27 项）",
        desc_en: "Complete rule set bundle with ad blocking, AI, media, games, and CN/global routing (27 sets)",
        keys: &[
            "private",
            "ads",
            "microsoft-cn",
            "apple-cn",
            "google-cn",
            "games-cn",
            "games",
            "netflix",
            "disney",
            "max",
            "primevideo",
            "appletv",
            "youtube",
            "tiktok",
            "bilibili",
            "spotify",
            "media",
            "ai",
            "networktest",
            "tld-proxy",
            "gfw",
            "proxy",
            "cn",
            "privateip",
            "cnip",
            "telegramip",
            "netflixip",
        ],
    },
    RuleSetScheme {
        id: "dustinwin-full-noads",
        name_zh: "DustinWin Full NoAds（无广告全分组）",
        name_en: "DustinWin Full (No Ads)",
        desc_zh: "完整分流方案但去掉广告拦截规则集（26 项）",
        desc_en: "Full routing bundle without the ad-blocking rule set (26 sets)",
        keys: &[
            "private",
            "microsoft-cn",
            "apple-cn",
            "google-cn",
            "games-cn",
            "games",
            "netflix",
            "disney",
            "max",
            "primevideo",
            "appletv",
            "youtube",
            "tiktok",
            "bilibili",
            "spotify",
            "media",
            "ai",
            "networktest",
            "tld-proxy",
            "gfw",
            "proxy",
            "cn",
            "privateip",
            "cnip",
            "telegramip",
            "netflixip",
        ],
    },
    RuleSetScheme {
        id: "dustinwin-lite",
        name_zh: "DustinWin Lite（精简分流）",
        name_en: "DustinWin Lite",
        desc_zh: "去广告、国内常用服务、AI 与国内外域名/IP 分流，不含细分子流媒体和游戏平台（15 项）",
        desc_en: "Ad blocking, CN services, AI, and CN/global routing without per-platform media sets (15 sets)",
        keys: &[
            "private",
            "ads",
            "microsoft-cn",
            "apple-cn",
            "google-cn",
            "games-cn",
            "ai",
            "networktest",
            "tld-proxy",
            "gfw",
            "proxy",
            "cn",
            "privateip",
            "cnip",
            "telegramip",
        ],
    },
    RuleSetScheme {
        id: "dustinwin-blacklist",
        name_zh: "DustinWin Blacklist（GFW 黑名单模式）",
        name_en: "DustinWin Blacklist (GFW)",
        desc_zh: "仅拦截广告并代理 GFW/AI/Telegram，其余流量直连或由原订阅规则兜底（10 项）",
        desc_en: "Proxies GFW, AI, and Telegram while routing domestic services direct (10 sets)",
        keys: &[
            "private",
            "ads",
            "microsoft-cn",
            "apple-cn",
            "google-cn",
            "games-cn",
            "ai",
            "gfw",
            "privateip",
            "telegramip",
        ],
    },
    RuleSetScheme {
        id: "dustinwin-light",
        name_zh: "DustinWin Light（轻量分流）",
        name_en: "DustinWin Light",
        desc_zh: "仅含私有网络、精简国内外域名与国内 IP 分流（5 项）",
        desc_en: "Minimal routing with private networks, compact CN domains, proxy domains, and CN IP (5 sets)",
        keys: &["private", "cn-lite", "proxy", "privateip", "cnip"],
    },
];

pub fn preset_tag(slug: &str, format: Format) -> String {
    let ext = match format {
        Format::Mrs => "mrs",
        Format::Text => "list",
        Format::Yaml => "yaml",
    };
    format!("dustinwin:{slug}:{ext}")
}

pub fn asset_name(slug: &str, format: Format) -> Result<String> {
    let ext = match format {
        Format::Mrs => "mrs",
        Format::Text => "list",
        Format::Yaml => bail!("DustinWin 预设规则集仅支持 mrs 或 text 格式"),
    };
    Ok(format!("{slug}.{ext}"))
}

pub fn asset_url(slug: &str, format: Format) -> Result<Url> {
    let name = asset_name(slug, format)?;
    Url::parse(&format!("{DUSTINWIN_RULESET_DOWNLOAD_BASE}{name}"))
        .context("预设规则集下载地址无效")
}

pub fn find_preset(key_or_slug: &str) -> Option<&'static RuleSetPreset> {
    let trimmed = key_or_slug.trim();
    DUSTINWIN_PRESETS
        .iter()
        .find(|preset| preset.key == trimmed || preset.slug == trimmed)
}

pub fn find_scheme(id: &str) -> Option<&'static RuleSetScheme> {
    let trimmed = id.trim();
    DUSTINWIN_SCHEMES.iter().find(|scheme| scheme.id == trimmed)
}

pub fn dustinwin_asset_for_set(set: &RuleSet) -> Option<String> {
    if let Some(preset) = &set.preset
        && let Some(rest) = preset.strip_prefix("dustinwin:")
        && let Some((slug, ext)) = rest.rsplit_once(':')
        && find_preset(slug).is_some()
        && matches!(
            (set.format, ext),
            (Format::Mrs, "mrs") | (Format::Text, "list")
        )
    {
        return Some(format!("{slug}.{ext}"));
    }
    if let RuleSetSource::Https(url) = &set.source
        && let Some(name) = url.as_str().strip_prefix(DUSTINWIN_RULESET_DOWNLOAD_BASE)
        && let Some((slug, ext)) = name.rsplit_once('.')
        && find_preset(slug).is_some()
        && matches!(
            (set.format, ext),
            (Format::Mrs, "mrs") | (Format::Text, "list")
        )
    {
        return Some(name.to_owned());
    }
    None
}

#[derive(Debug, Clone, Deserialize)]
pub struct ReleaseAssetInfo {
    pub name: String,
    pub size: u64,
    pub digest: Option<String>,
    pub browser_download_url: String,
    #[serde(default)]
    pub updated_at: Option<String>,
}

#[derive(Deserialize)]
struct ReleasePayload {
    assets: Vec<ReleaseAssetInfo>,
}

fn release_client(
    route: &Route,
    read_timeout: Duration,
    total_timeout: Duration,
) -> Result<reqwest::Client> {
    Ok(route
        .apply(
            crate::network::client_builder()
                .user_agent(format!("peko/{}", crate::VERSION))
                .connect_timeout(Duration::from_secs(10))
                .read_timeout(read_timeout)
                .timeout(total_timeout),
        )?
        .build()?)
}

pub async fn fetch_release_assets(
    endpoint: &str,
    routes: &[Route],
) -> Result<Vec<ReleaseAssetInfo>> {
    let mut errors = Vec::new();
    for route in routes {
        match fetch_release_assets_route(route, endpoint).await {
            Ok(assets) => return Ok(assets),
            Err(error) => errors.push(format!("{}：{error:#}", route.label)),
        }
    }
    bail!("规则集发布信息获取失败：{}", errors.join("；"));
}

async fn fetch_release_assets_route(
    route: &Route,
    endpoint: &str,
) -> Result<Vec<ReleaseAssetInfo>> {
    let client = release_client(route, Duration::from_secs(30), Duration::from_secs(30))?;
    let mut response = client
        .get(endpoint)
        .timeout(Duration::from_secs(30))
        .send()
        .await
        .map_err(|error| crate::network::request_error(error, "获取规则集发布信息"))?
        .error_for_status()?;
    crate::download::require_complete_response(&response)?;
    let mut bytes = Vec::new();
    while let Some(chunk) = response.chunk().await? {
        if chunk.len() > RELEASE_JSON_LIMIT.saturating_sub(bytes.len()) {
            bail!("规则集发布信息超过大小限制");
        }
        bytes.extend_from_slice(&chunk);
    }
    let release: ReleasePayload = serde_json::from_slice(&bytes)?;
    Ok(release.assets)
}

pub fn sha256_bytes(bytes: &[u8]) -> [u8; 32] {
    Sha256::digest(bytes).into()
}

pub fn parse_sha256_digest(digest: Option<&str>) -> Result<[u8; 32]> {
    let hex = digest
        .and_then(|value| value.strip_prefix("sha256:"))
        .context("规则集发布缺少 SHA256 校验信息")?;
    ensure!(
        hex.len() == 64 && hex.bytes().all(|b| b.is_ascii_hexdigit()),
        "规则集 SHA256 校验信息无效"
    );
    let mut out = [0u8; 32];
    for (index, slot) in out.iter_mut().enumerate() {
        let pos = index * 2;
        *slot = u8::from_str_radix(&hex[pos..pos + 2], 16).context("规则集 SHA256 校验信息无效")?;
    }
    Ok(out)
}

pub async fn download_verified_asset(
    asset: &ReleaseAssetInfo,
    routes: &[Route],
    allow_non_github_in_test: bool,
) -> Result<Vec<u8>> {
    ensure!(
        asset.size > 0 && asset.size <= SNAPSHOT_LIMIT as u64,
        "规则集 {} 大小无效或超过 8 MiB",
        asset.name
    );
    let expected = parse_sha256_digest(asset.digest.as_deref())?;
    let url = Url::parse(&asset.browser_download_url)?;
    if !allow_non_github_in_test {
        ensure!(
            url.scheme() == "https" && url.host_str() == Some("github.com"),
            "规则集下载源不是官方 HTTPS 发布"
        );
    }
    let mut errors = Vec::new();
    for (index, route) in routes.iter().enumerate() {
        let has_fallback = index + 1 < routes.len();
        for attempt in 0..2 {
            let result = async {
                let client =
                    release_client(route, Duration::from_secs(15), Duration::from_secs(60))?;
                let mut response = crate::download::response(client.get(url.clone()))
                    .await?
                    .error_for_status()?;
                crate::download::require_complete_response(&response)?;
                if response
                    .content_length()
                    .is_some_and(|size| size != asset.size)
                {
                    bail!("规则集大小与发布信息不一致");
                }
                let mut bytes = Vec::with_capacity(asset.size as usize);
                let mut watchdog = crate::download::Watchdog::new(crate::download::monitor_slow(
                    has_fallback,
                    attempt,
                ));
                let mut hash = Sha256::new();
                while let Some(chunk) = watchdog
                    .chunk(&mut response)
                    .await
                    .context("规则集传输失败")?
                {
                    let chunk = chunk.as_ref();
                    let next_len = bytes.len() as u64 + chunk.len() as u64;
                    if next_len > asset.size || next_len > SNAPSHOT_LIMIT as u64 {
                        bail!("规则集超过预期大小");
                    }
                    hash.update(chunk);
                    bytes.extend_from_slice(chunk);
                }
                ensure!(
                    bytes.len() as u64 == asset.size,
                    "规则集大小与发布信息不一致"
                );
                let actual: [u8; 32] = hash.finalize().into();
                ensure!(actual == expected, "规则集 SHA256 校验失败");
                Ok::<_, anyhow::Error>(bytes)
            }
            .await;
            match result {
                Ok(bytes) => return Ok(bytes),
                Err(error) => {
                    let reconnect = crate::download::retry_same_route(&error, attempt);
                    errors.push(format!("{}：{error:#}", route.label));
                    if !reconnect {
                        break;
                    }
                    tokio::time::sleep(Duration::from_millis(500)).await;
                }
            }
        }
    }
    bail!("规则集 {} 下载失败：{}", asset.name, errors.join("；"))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::BTreeSet;
    use uuid::Uuid;

    #[test]
    fn catalog_presets_and_schemes_are_well_formed() {
        let mut keys = BTreeSet::new();
        let mut slugs = BTreeSet::new();
        for preset in DUSTINWIN_PRESETS {
            assert!(keys.insert(preset.key), "duplicate key {}", preset.key);
            assert!(slugs.insert(preset.slug), "duplicate slug {}", preset.slug);
            assert_eq!(preset.key, format!("dustinwin/{}", preset.slug));
            assert!(find_preset(preset.key).is_some());
            assert!(find_preset(preset.slug).is_some());
            assert!(asset_url(preset.slug, Format::Mrs).is_ok());
            assert!(asset_url(preset.slug, Format::Text).is_ok());
            assert!(asset_url(preset.slug, Format::Yaml).is_err());
        }
        assert_eq!(DUSTINWIN_PRESETS.len(), 31);
        assert_eq!(
            DUSTINWIN_PRESETS
                .iter()
                .filter(|preset| preset.routing_eligible)
                .count(),
            29
        );
        for scheme in DUSTINWIN_SCHEMES {
            assert!(find_scheme(scheme.id).is_some());
            let mut seen = BTreeSet::new();
            for slug in scheme.keys {
                let preset = find_preset(slug).expect("scheme slug exists");
                assert!(preset.routing_eligible, "{slug} must be routing_eligible");
                assert!(seen.insert(*slug), "duplicate {slug} in {}", scheme.id);
            }
        }
    }

    #[test]
    fn dustinwin_asset_detection_supports_preset_tag_and_official_url() {
        let mut tagged = RuleSet {
            id: crate::config::rule_sets::RuleSetId(Uuid::new_v4()),
            label: "AI".into(),
            source: RuleSetSource::Https(asset_url("ai", Format::Mrs).unwrap()),
            format: Format::Mrs,
            behavior: Behavior::Domain,
            revision: None,
            preset: Some(preset_tag("ai", Format::Mrs)),
        };
        assert_eq!(dustinwin_asset_for_set(&tagged).as_deref(), Some("ai.mrs"));
        tagged.preset = None;
        assert_eq!(dustinwin_asset_for_set(&tagged).as_deref(), Some("ai.mrs"));
        tagged.source = RuleSetSource::Https(Url::parse("https://example.test/ai.mrs").unwrap());
        assert_eq!(dustinwin_asset_for_set(&tagged), None);
    }

    #[tokio::test]
    async fn download_verified_asset_checks_digest_and_github_origin() {
        let payload = b"example.test\n".to_vec();
        let digest = format!("sha256:{}", crate::file_hash::hex(Sha256::digest(&payload)));
        let non_github = ReleaseAssetInfo {
            name: "ai.list".into(),
            size: payload.len() as u64,
            digest: Some(digest.clone()),
            browser_download_url: "https://mirror.example.invalid/ai.list".into(),
            updated_at: None,
        };
        let routes = [Route {
            label: "测试",
            proxy: None,
        }];
        let err = download_verified_asset(&non_github, &routes, false)
            .await
            .unwrap_err();
        assert!(format!("{err:#}").contains("官方 HTTPS"), "{err:#}");

        let (url, server) = crate::download::tests::serve_responses(vec![
            format!(
                "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\nexample.test\n",
                payload.len()
            )
            .into_bytes(),
        ])
        .await;
        let ok_asset = ReleaseAssetInfo {
            name: "ai.list".into(),
            size: payload.len() as u64,
            digest: Some(digest),
            browser_download_url: url.clone(),
            updated_at: None,
        };
        let got = download_verified_asset(&ok_asset, &routes, true)
            .await
            .unwrap();
        assert_eq!(got, payload);
        server.await.unwrap();

        let (bad_url, bad_server) = crate::download::tests::serve_responses(vec![
            format!(
                "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\ntampered.test",
                payload.len()
            )
            .into_bytes(),
        ])
        .await;
        let bad_asset = ReleaseAssetInfo {
            name: "ai.list".into(),
            size: payload.len() as u64,
            digest: ok_asset.digest,
            browser_download_url: bad_url,
            updated_at: None,
        };
        let err = download_verified_asset(&bad_asset, &routes, true)
            .await
            .unwrap_err();
        assert!(format!("{err:#}").contains("SHA256"), "{err:#}");
        bad_server.await.unwrap();
    }
}
