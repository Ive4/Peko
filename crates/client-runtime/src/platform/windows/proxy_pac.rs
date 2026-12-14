//! Windows current-user automatic proxy configuration via WinINet.
#![warn(clippy::undocumented_unsafe_blocks)]

use super::{ProxyState, ProxyValue};
use anyhow::{Context, Result, bail, ensure};
use std::{io, ptr};
use windows_sys::Win32::Networking::WinInet::{
    INTERNET_OPTION_PER_CONNECTION_OPTION, INTERNET_OPTION_PROXY_SETTINGS_CHANGED,
    INTERNET_OPTION_REFRESH, INTERNET_PER_CONN_AUTOCONFIG_URL, INTERNET_PER_CONN_FLAGS,
    INTERNET_PER_CONN_FLAGS_UI, INTERNET_PER_CONN_OPTION_LISTW, INTERNET_PER_CONN_OPTIONW,
    INTERNET_PER_CONN_OPTIONW_0, InternetQueryOptionW, InternetSetOptionW,
    PROXY_TYPE_AUTO_PROXY_URL, PROXY_TYPE_DIRECT,
};

pub(super) const FLAGS_KEY: &str = "WinInetFlags";
const URL_KEY: &str = "AutoConfigURL";

fn options(entries: &mut [INTERNET_PER_CONN_OPTIONW]) -> INTERNET_PER_CONN_OPTION_LISTW {
    INTERNET_PER_CONN_OPTION_LISTW {
        dwSize: size_of::<INTERNET_PER_CONN_OPTION_LISTW>() as u32,
        pszConnection: ptr::null_mut(),
        dwOptionCount: entries.len() as u32,
        dwOptionError: 0,
        pOptions: entries.as_mut_ptr(),
    }
}

fn query_flags(option: u32) -> io::Result<u32> {
    let mut entries = [INTERNET_PER_CONN_OPTIONW {
        dwOption: option,
        Value: INTERNET_PER_CONN_OPTIONW_0 { dwValue: 0 },
    }];
    let mut list = options(&mut entries);
    let mut size = list.dwSize;
    // SAFETY: The null handle and connection select the current user's LAN
    // settings. WinINet fills the live list and its single DWORD entry synchronously.
    unsafe {
        if InternetQueryOptionW(
            ptr::null(),
            INTERNET_OPTION_PER_CONNECTION_OPTION,
            ptr::from_mut(&mut list).cast(),
            &mut size,
        ) == 0
        {
            return Err(io::Error::last_os_error());
        }
        Ok(entries[0].Value.dwValue)
    }
}

pub(in crate::platform) fn read_pac() -> Result<ProxyState> {
    let url = super::read()?.remove(URL_KEY).flatten();
    let flags = query_flags(INTERNET_PER_CONN_FLAGS_UI)
        .or_else(|_| query_flags(INTERNET_PER_CONN_FLAGS))
        .context("读取 Windows 自动代理配置失败")?;
    Ok(ProxyState::from([
        (FLAGS_KEY.into(), Some(ProxyValue::Number(flags))),
        (URL_KEY.into(), url),
    ]))
}

pub(in crate::platform) fn has_enabled_pac_url(state: &ProxyState, url: &str) -> bool {
    matches!(state.get(FLAGS_KEY), Some(Some(ProxyValue::Number(flags))) if flags & PROXY_TYPE_AUTO_PROXY_URL != 0)
        && matches!(state.get(URL_KEY), Some(Some(ProxyValue::Text(active))) if active == url)
}

pub(in crate::platform) fn desired_pac(url: &str) -> ProxyState {
    ProxyState::from([
        (
            FLAGS_KEY.into(),
            Some(ProxyValue::Number(
                PROXY_TYPE_DIRECT | PROXY_TYPE_AUTO_PROXY_URL,
            )),
        ),
        (URL_KEY.into(), Some(ProxyValue::Text(url.into()))),
    ])
}

pub(in crate::platform) fn disable_pac_patch(
    current: &ProxyState,
    original: &ProxyState,
) -> Option<ProxyState> {
    let Some(Some(ProxyValue::Number(flags))) = current.get(FLAGS_KEY) else {
        return None;
    };
    if flags & PROXY_TYPE_AUTO_PROXY_URL == 0 {
        return None;
    }
    let restored_flags = match original.get(FLAGS_KEY) {
        Some(Some(ProxyValue::Number(orig_flags)))
            if orig_flags & PROXY_TYPE_AUTO_PROXY_URL != 0 =>
        {
            *orig_flags
        }
        _ => (flags & !PROXY_TYPE_AUTO_PROXY_URL) | PROXY_TYPE_DIRECT,
    };
    let restored_url = original.get(URL_KEY).cloned().unwrap_or(None);
    Some(ProxyState::from([
        (FLAGS_KEY.into(), Some(ProxyValue::Number(restored_flags))),
        (URL_KEY.into(), restored_url),
    ]))
}

pub(super) fn write(state: &ProxyState) -> Result<()> {
    let Some(ProxyValue::Number(flags)) = state.get(FLAGS_KEY).and_then(Option::as_ref) else {
        bail!("无效的 Windows 代理连接标志");
    };
    let url = match state.get(URL_KEY) {
        Some(Some(ProxyValue::Text(url))) => url,
        Some(None) => "",
        _ => bail!("无效的 Windows 自动代理配置地址"),
    };
    ensure!(!url.contains('\0'), "无效的 Windows 自动代理配置地址");
    let mut wide_url: Vec<u16> = url.encode_utf16().chain([0]).collect();
    let mut entries = [
        INTERNET_PER_CONN_OPTIONW {
            dwOption: INTERNET_PER_CONN_AUTOCONFIG_URL,
            Value: INTERNET_PER_CONN_OPTIONW_0 {
                pszValue: wide_url.as_mut_ptr(),
            },
        },
        INTERNET_PER_CONN_OPTIONW {
            dwOption: INTERNET_PER_CONN_FLAGS,
            Value: INTERNET_PER_CONN_OPTIONW_0 { dwValue: *flags },
        },
    ];
    let mut list = options(&mut entries);
    // SAFETY: The writable list, entries and NUL-terminated URL all outlive
    // this synchronous call. Null handles select current-user LAN settings.
    let set = unsafe {
        InternetSetOptionW(
            ptr::null(),
            INTERNET_OPTION_PER_CONNECTION_OPTION,
            ptr::from_mut(&mut list).cast(),
            list.dwSize,
        )
    };
    if set == 0 {
        return Err(io::Error::last_os_error()).context("写入 Windows 自动代理配置失败");
    }
    // SAFETY: Both notification options expect null handles/buffers and length zero.
    unsafe {
        if InternetSetOptionW(
            ptr::null(),
            INTERNET_OPTION_PROXY_SETTINGS_CHANGED,
            ptr::null(),
            0,
        ) == 0
        {
            return Err(io::Error::last_os_error()).context("通知 Windows 自动代理配置变更失败");
        }
        InternetSetOptionW(ptr::null(), INTERNET_OPTION_REFRESH, ptr::null(), 0);
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use windows_sys::Win32::Networking::WinInet::PROXY_TYPE_AUTO_DETECT;

    #[test]
    fn pac_native_switch_detects_live_url_with_user_added_flags() {
        let app = "http://127.0.0.1:7890/app/proxy.pac";
        let mut state = desired_pac(app);
        state.insert(
            FLAGS_KEY.into(),
            Some(ProxyValue::Number(
                PROXY_TYPE_AUTO_PROXY_URL | PROXY_TYPE_AUTO_DETECT,
            )),
        );
        assert!(has_enabled_pac_url(&state, app));
        assert!(!has_enabled_pac_url(&state, "https://external.test/pac"));
        state.insert(
            FLAGS_KEY.into(),
            Some(ProxyValue::Number(PROXY_TYPE_DIRECT)),
        );
        assert!(!has_enabled_pac_url(&state, app));
    }

    #[test]
    fn disable_pac_patch_clears_auto_proxy_flag_while_preserving_auto_detect() {
        let app = "http://127.0.0.1:7890/app/proxy.pac";
        let mut current = desired_pac(app);
        current.insert(
            FLAGS_KEY.into(),
            Some(ProxyValue::Number(
                PROXY_TYPE_DIRECT | PROXY_TYPE_AUTO_PROXY_URL | PROXY_TYPE_AUTO_DETECT,
            )),
        );
        let original = ProxyState::from([
            (
                FLAGS_KEY.into(),
                Some(ProxyValue::Number(PROXY_TYPE_DIRECT)),
            ),
            (URL_KEY.into(), None),
        ]);
        let patch = disable_pac_patch(&current, &original).unwrap();
        assert_eq!(
            patch[FLAGS_KEY],
            Some(ProxyValue::Number(
                PROXY_TYPE_DIRECT | PROXY_TYPE_AUTO_DETECT
            ))
        );
        assert_eq!(patch[URL_KEY], None);
    }
}
