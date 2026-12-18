//! Native tray uses AppKit's main thread on macOS, its own thread elsewhere.
use crate::{config::Language, engine::ProxySelection, messages};
use std::{
    sync::{OnceLock, mpsc},
    time::{Duration, Instant},
};
use tokio::sync::{Mutex, mpsc as async_channel, watch};
use tray_icon::{
    Icon, MouseButton, MouseButtonState, TrayIconBuilder, TrayIconEvent,
    menu::{CheckMenuItem, Menu, MenuEvent, MenuItem, Submenu},
};
#[cfg(target_os = "macos")]
mod mac_render;
mod startup_diagnostics;

const NATIVE_START_TIMEOUT: Duration =
    Duration::from_secs(if cfg!(target_os = "linux") { 15 } else { 5 });
pub const FOREGROUND_START_TIMEOUT: Duration = if cfg!(target_os = "linux") {
    Duration::from_secs(180)
} else {
    NATIVE_START_TIMEOUT
};
pub const BACKGROUND_START_TIMEOUT: Duration =
    Duration::from_secs(if cfg!(target_os = "linux") { 240 } else { 120 });

#[derive(Debug, Clone)]
pub enum Command {
    Show,
    ToggleVpn,
    Rule,
    Global,
    Direct,
    SystemProxy,
    Tun,
    Pac,
    ProxyOff,
    RefreshNodes,
    Select(String, String),
    ToggleTraySpeed,
    #[cfg(target_os = "macos")]
    ToggleTraySpeedHideIcon,
    #[cfg(windows)]
    OpenCmd,
    #[cfg(windows)]
    OpenPwsh,
    Exit,
}
struct Events {
    sender: async_channel::UnboundedSender<Command>,
    receiver: Mutex<async_channel::UnboundedReceiver<Command>>,
    commands: std::sync::Mutex<Vec<(tray_icon::menu::MenuId, Command)>>,
}
static EVENTS: OnceLock<Events> = OnceLock::new();

pub async fn next() -> Option<Command> {
    EVENTS.get()?.receiver.lock().await.recv().await
}

/// Starts before fonts and Geo data are loaded. A login session may not have
/// its StatusNotifier host yet; retry without blocking the GUI thread.
pub struct Startup {
    ready: mpsc::Receiver<Result<Guard, String>>,
    cancel: mpsc::Sender<()>,
    diagnostics: std::sync::Arc<std::sync::Mutex<startup_diagnostics::Diagnostics>>,
    language: Language,
}

impl Startup {
    #[cfg(not(target_os = "macos"))]
    pub fn new(timeout: Duration, language: Language) -> Self {
        let (ready_tx, ready) = mpsc::channel();
        let (cancel, cancelled) = mpsc::channel();
        let started = Instant::now();
        let diagnostics = std::sync::Arc::new(std::sync::Mutex::new(
            startup_diagnostics::Diagnostics::new(timeout),
        ));
        let report = diagnostics.clone();
        std::thread::spawn(move || {
            let deadline = started + timeout;
            loop {
                if !matches!(cancelled.try_recv(), Err(mpsc::TryRecvError::Empty)) {
                    return;
                }
                report.lock().unwrap().attempt();
                match start(language) {
                    Ok(guard) => {
                        report.lock().unwrap().success();
                        // A dropped receiver also drops the guard and native icon.
                        let _ = ready_tx.send(Ok(guard));
                        return;
                    }
                    Err(error) => {
                        let remaining = deadline.saturating_duration_since(Instant::now());
                        report
                            .lock()
                            .unwrap()
                            .failure(&error.to_string(), remaining.is_zero());
                        if remaining.is_zero() {
                            let _ = ready_tx.send(Err(error.to_string()));
                            return;
                        }
                        if !matches!(
                            cancelled.recv_timeout(remaining.min(Duration::from_millis(250))),
                            Err(mpsc::RecvTimeoutError::Timeout)
                        ) {
                            return;
                        }
                    }
                }
            }
        });
        Self {
            ready,
            cancel,
            diagnostics,
            language,
        }
    }

    #[cfg(target_os = "macos")]
    pub fn new(timeout: Duration, language: Language) -> Self {
        let (sender, ready) = mpsc::channel();
        let (cancel, cancelled) = mpsc::channel();
        let diagnostics = std::sync::Arc::new(std::sync::Mutex::new(
            startup_diagnostics::Diagnostics::new(timeout),
        ));
        MAC_PENDING.lock().unwrap().push(MacPending {
            ready: sender,
            cancelled,
            timeout,
            deadline: None,
            diagnostics: diagnostics.clone(),
            language,
        });
        Self {
            ready,
            cancel,
            diagnostics,
            language,
        }
    }

    pub fn diagnostics(&self) -> serde_json::Value {
        self.diagnostics.lock().unwrap().snapshot()
    }

    pub fn poll(&self) -> Option<Result<Guard, String>> {
        match self.ready.try_recv() {
            Ok(result) => Some(result),
            Err(mpsc::TryRecvError::Empty) => None,
            Err(mpsc::TryRecvError::Disconnected) => {
                Some(Err(messages::tray_startup_ended(self.language).into()))
            }
        }
    }
}

impl Drop for Startup {
    fn drop(&mut self) {
        let _ = self.cancel.send(());
    }
}

pub struct Guard {
    shutdown: Option<Box<dyn FnOnce() + Send>>,
    updates: watch::Sender<State>,
    thread_id: u32,
}

pub use peko_client_runtime::tray_model::Nodes;

#[derive(Clone, PartialEq, Eq)]
struct State {
    language: Language,
    mode: String,
    proxy: ProxySelection,
    saved_proxy: ProxySelection,
    running: bool,
    starting: bool,
    reloading: bool,
    protected: bool,
    error: bool,
    nodes: Option<std::sync::Arc<Nodes>>,
    speed_enabled: bool,
    hide_icon: bool,
    speed: Option<(u64, u64)>,
}

impl State {
    fn new(language: Language) -> Self {
        Self {
            language,
            mode: String::new(),
            proxy: ProxySelection::off(),
            saved_proxy: ProxySelection::off(),
            running: false,
            starting: false,
            reloading: false,
            protected: false,
            error: false,
            nodes: None,
            speed_enabled: false,
            hide_icon: false,
            speed: None,
        }
    }

    #[cfg(test)]
    fn status(&self) -> crate::icons::Status {
        crate::icons::status_from_state(
            self.running,
            self.starting,
            self.reloading,
            self.proxy.tun,
            self.protected,
            self.error,
        )
    }

    fn visual(&self) -> crate::icons::TrayVisual {
        crate::icons::tray_visual_from_state(
            self.running,
            self.starting,
            self.reloading,
            self.proxy.system_proxy,
            self.proxy.tun,
            self.proxy.pac,
            self.protected,
            self.error,
        )
    }
}

#[cfg(not(target_os = "macos"))]
fn tray_icon(visual: crate::icons::TrayVisual) -> Icon {
    Icon::from_rgba(
        crate::icons::status_tray_pixels(visual).to_vec(),
        crate::icons::TRAY_STATUS_SIZE,
        crate::icons::TRAY_STATUS_SIZE,
    )
    .expect("committed tray icons must contain valid RGBA pixels")
}

#[cfg(target_os = "macos")]
fn mac_tray_icon(visual: crate::icons::TrayVisual, frame: usize, dark_menu_bar: bool) -> Icon {
    Icon::from_rgba(
        crate::icons::macos_visual_frame_rgba(visual, frame, dark_menu_bar),
        crate::icons::MACOS_TRAY_SIZE,
        crate::icons::MACOS_TRAY_SIZE,
    )
    .expect("committed macOS tray frames must contain valid RGBA pixels")
}

fn format_speed_line(up: u64, down: u64) -> String {
    format!(
        "↑ {}  ↓ {}",
        crate::icons::format_compact_speed(up),
        crate::icons::format_compact_speed(down)
    )
}

fn update_title_and_tooltip(icon: &tray_icon::TrayIcon, state: &State) {
    let title = state.speed.map(|(up, down)| format_speed_line(up, down));
    #[cfg(target_os = "macos")]
    icon.set_title(None::<&str>);
    #[cfg(target_os = "linux")]
    icon.set_title(Some(title.as_deref().unwrap_or("Peko")));
    let tooltip = title
        .as_ref()
        .map_or_else(|| "Peko".into(), |s| format!("Peko · {s}"));
    let _ = icon.set_tooltip(Some(tooltip));
}

#[cfg(not(target_os = "macos"))]
fn update_icon(icon: &tray_icon::TrayIcon, visual: &mut crate::icons::TrayVisual, state: &State) {
    let next = state.visual();
    if next != *visual {
        let result = icon.set_icon(Some(tray_icon(next)));
        if result.is_ok() {
            *visual = next;
        }
    }
    update_title_and_tooltip(icon, state);
}

#[cfg(target_os = "macos")]
fn render_mac_icon(
    icon: &tray_icon::TrayIcon,
    visual: crate::icons::TrayVisual,
    frame: usize,
    state: &State,
    dark_menu_bar: bool,
    speed_cache: &mut Option<mac_render::SpeedMaskCache>,
) {
    if let Some((up, down)) = state.speed {
        let cache = speed_cache.get_or_insert_with(mac_render::SpeedMaskCache::default);
        let (mask, text_w, text_h) = cache.get_or_render(up, down);
        if state.hide_icon {
            let (rgba, w, h) =
                crate::icons::macos_compose_speed_rgba(mask, text_w, text_h, [0, 0, 0], None);
            if let Ok(image) = Icon::from_rgba(rgba, w, h) {
                let _ = icon.set_icon_templated(Some(image));
                return;
            }
        } else {
            let text_rgb = if dark_menu_bar {
                [255, 255, 255]
            } else {
                [24, 24, 24]
            };
            let (rgba, w, h) = crate::icons::macos_compose_speed_rgba(
                mask,
                text_w,
                text_h,
                text_rgb,
                Some((visual, frame, dark_menu_bar)),
            );
            if let Ok(image) = Icon::from_rgba(rgba, w, h) {
                let _ = icon.set_icon(Some(image));
                return;
            }
        }
    }
    let _ = icon.set_icon(Some(mac_tray_icon(visual, frame, dark_menu_bar)));
}

#[cfg(target_os = "macos")]
fn update_mac_icon(
    icon: &tray_icon::TrayIcon,
    animator: &mut crate::icons::MacTrayAnimator,
    state: &State,
    dark_menu_bar: bool,
    speed_cache: &mut Option<mac_render::SpeedMaskCache>,
) {
    let visual = state.visual();
    let _ = animator.sync(visual.animation_status(), Instant::now());
    let (_, frame) = animator.current();
    render_mac_icon(icon, visual, frame, state, dark_menu_bar, speed_cache);
    update_title_and_tooltip(icon, state);
}

impl Guard {
    pub fn update(&self, snapshot: &crate::engine::Snapshot, language: Language) {
        self.publish(snapshot, language, false);
    }

    /// Native check items toggle before their command is delivered. Reapply
    /// confirmed state even when clicking an already-selected mode.
    pub fn refresh(&self, snapshot: &crate::engine::Snapshot, language: Language) {
        self.publish(snapshot, language, true);
    }

    pub fn nodes(&self, nodes: Option<Nodes>) {
        self.updates
            .send_modify(|state| state.nodes = nodes.map(std::sync::Arc::new));
        self.wake();
    }
    pub fn speed(&self, snapshot: &crate::engine::Snapshot, enabled: bool, hide_icon: bool) {
        let speed =
            (enabled && snapshot.running).then_some((snapshot.upload_rate, snapshot.download_rate));
        if self.updates.send_if_modified(|state| {
            if state.speed == speed
                && state.speed_enabled == enabled
                && state.hide_icon == hide_icon
                && state.running == snapshot.running
            {
                false
            } else {
                state.speed = speed;
                state.speed_enabled = enabled;
                state.hide_icon = hide_icon;
                state.running = snapshot.running;
                true
            }
        }) {
            self.wake();
        }
    }

    pub fn set_activity(&self, starting: bool, reloading: bool, protected: bool, error: bool) {
        if self.updates.send_if_modified(|state| {
            if state.starting == starting
                && state.reloading == reloading
                && state.protected == protected
                && state.error == error
            {
                false
            } else {
                state.starting = starting;
                state.reloading = reloading;
                state.protected = protected;
                state.error = error;
                true
            }
        }) {
            self.wake();
        }
    }

    pub fn set_saved_proxy(&self, selection: ProxySelection) {
        let selection = selection.normalized();
        if self.updates.send_if_modified(|state| {
            if state.saved_proxy == selection {
                false
            } else {
                state.saved_proxy = selection;
                true
            }
        }) {
            self.wake();
        }
    }

    fn publish(&self, snapshot: &crate::engine::Snapshot, language: Language, force: bool) {
        let proxy = snapshot.proxy_selection();
        let changed = self.updates.send_if_modified(|current| {
            if !force
                && current.language == language
                && current.mode == snapshot.mode
                && current.proxy == proxy
                && current.running == snapshot.running
            {
                false
            } else {
                current.language = language;
                current.mode.clone_from(&snapshot.mode);
                current.proxy = proxy;
                current.running = snapshot.running;
                if !snapshot.running {
                    current.nodes = None;
                    current.speed = None;
                }
                true
            }
        });
        if !changed {
            return;
        }
        self.wake();
    }

    fn wake(&self) {
        #[cfg(windows)]
        unsafe {
            windows_sys::Win32::UI::WindowsAndMessaging::PostThreadMessageW(
                self.thread_id,
                windows_sys::Win32::UI::WindowsAndMessaging::WM_APP + 1,
                0,
                0,
            );
        }
        #[cfg(not(windows))]
        let _ = self.thread_id;
    }
}

struct Checks {
    language: Language,
    show: MenuItem,
    vpn_toggle: MenuItem,
    routing_mode: Submenu,
    modes: [(CheckMenuItem, &'static str); 3],
    proxy_mode: Submenu,
    system_proxy: CheckMenuItem,
    tun: CheckMenuItem,
    pac: CheckMenuItem,
    off: CheckMenuItem,
    nodes: Submenu,
    node_items: Vec<CheckMenuItem>,
    last_nodes: Option<std::sync::Arc<Nodes>>,
    nodes_ready: bool,
    traffic: MenuItem,
    toggle_speed: CheckMenuItem,
    #[cfg(target_os = "macos")]
    toggle_hide_icon: CheckMenuItem,
    #[cfg(windows)]
    open_cmd: MenuItem,
    #[cfg(windows)]
    open_pwsh: MenuItem,
    exit: MenuItem,
}

impl Checks {
    fn update(&mut self, state: State) {
        let language = state.language;
        let language_changed = self.language != language;
        if language_changed {
            self.language = language;
            self.show.set_text(messages::tray_show(language));
            self.routing_mode.set_text(messages::tray_mode(language));
            for ((item, _), text) in self.modes.iter().zip([
                messages::tray_rule(language),
                messages::tray_global(language),
                messages::tray_direct(language),
            ]) {
                item.set_text(text);
            }
            self.proxy_mode
                .set_text(messages::tray_proxy_mode(language));
            self.system_proxy
                .set_text(messages::tray_system_proxy(language));
            self.tun.set_text(messages::tray_tun(language));
            self.pac.set_text(messages::tray_pac(language));
            self.off.set_text(messages::tray_off(language));
            self.toggle_speed
                .set_text(messages::tray_speed_toggle(language));
            #[cfg(target_os = "macos")]
            self.toggle_hide_icon
                .set_text(messages::tray_speed_hide_icon(language));
            #[cfg(windows)]
            {
                self.open_cmd.set_text(messages::tray_open_cmd(language));
                self.open_pwsh.set_text(messages::tray_open_pwsh(language));
            }
            self.exit.set_text(messages::tray_close(language));
        }
        self.vpn_toggle.set_text(if state.running {
            messages::tray_stop_vpn(language)
        } else {
            messages::tray_start_vpn(language)
        });
        self.vpn_toggle
            .set_enabled(!state.protected && !state.starting && !state.reloading);
        for (item, mode) in &self.modes {
            item.set_checked(state.running && state.mode == *mode);
            item.set_enabled(state.running);
        }
        let shown_proxy = if state.running {
            state.proxy
        } else {
            state.saved_proxy
        };
        let proxy_enabled =
            state.running && !state.protected && !state.starting && !state.reloading;
        self.system_proxy.set_checked(shown_proxy.system_proxy);
        self.system_proxy.set_enabled(proxy_enabled);
        self.tun.set_checked(shown_proxy.tun);
        self.tun.set_enabled(proxy_enabled);
        self.pac.set_checked(shown_proxy.pac);
        self.pac.set_enabled(proxy_enabled);
        self.off.set_checked(state.running && state.proxy.is_off());
        self.off.set_enabled(proxy_enabled);
        self.traffic.set_text(if !state.speed_enabled {
            messages::tray_speed_off(language).into()
        } else if let Some((up, down)) = state.speed {
            format_speed_line(up, down)
        } else {
            messages::tray_speed_stopped(language).into()
        });
        if self.toggle_speed.is_checked() != state.speed_enabled {
            self.toggle_speed.set_checked(state.speed_enabled);
        }
        #[cfg(target_os = "macos")]
        {
            if self.toggle_hide_icon.is_checked() != state.hide_icon {
                self.toggle_hide_icon.set_checked(state.hide_icon);
            }
            if self.toggle_hide_icon.is_enabled() != state.speed_enabled {
                self.toggle_hide_icon.set_enabled(state.speed_enabled);
            }
        }
        if language_changed || !self.nodes_ready || self.last_nodes != state.nodes {
            self.nodes_ready = true;
            if let Some(events) = EVENTS.get() {
                let mut commands = events.commands.lock().unwrap();
                commands.retain(|(_, command)| !matches!(command, Command::Select(..)));
                while self.nodes.remove_at(0).is_some() {}
                self.node_items.clear();
                if let Some(nodes) = &state.nodes {
                    self.nodes.set_text(if nodes.locked {
                        messages::tray_locked_group(language, &nodes.group)
                    } else {
                        messages::tray_node_group(language, &nodes.group)
                    });
                    for name in &nodes.names {
                        let item = CheckMenuItem::new(
                            name,
                            state.running && !nodes.locked,
                            name == &nodes.selected,
                            None,
                        );
                        if self.nodes.append(&item).is_ok() {
                            commands.push((
                                item.id().clone(),
                                Command::Select(nodes.group.clone(), name.clone()),
                            ));
                            self.node_items.push(item);
                        }
                    }
                    if nodes.total > nodes.names.len() {
                        let _ = self.nodes.append(&MenuItem::new(
                            messages::tray_more_nodes(language),
                            false,
                            None,
                        ));
                    }
                } else {
                    self.nodes.set_text(messages::tray_nodes(language));
                    let _ = self.nodes.append(&MenuItem::new(
                        messages::tray_no_group(language),
                        false,
                        None,
                    ));
                }
                let refresh =
                    MenuItem::new(messages::tray_refresh_nodes(language), state.running, None);
                let _ = self.nodes.append(&refresh);
                commands.retain(|(_, command)| !matches!(command, Command::RefreshNodes));
                commands.push((refresh.id().clone(), Command::RefreshNodes));
            }
            self.last_nodes = state.nodes;
        }
        // Native menu items toggle before the core accepts the selection.
        // Restore confirmed marks even when the group contents did not change.
        if let Some(nodes) = &self.last_nodes {
            for (item, name) in self.node_items.iter().zip(&nodes.names) {
                let selected = name == &nodes.selected;
                if item.is_checked() != selected {
                    item.set_checked(selected);
                }
                if item.is_enabled() != (state.running && !nodes.locked) {
                    item.set_enabled(state.running && !nodes.locked);
                }
            }
        }
    }
}
impl Drop for Guard {
    fn drop(&mut self) {
        if let Some(stop) = self.shutdown.take() {
            stop();
        }
    }
}

#[cfg(not(target_os = "macos"))]
fn start(language: Language) -> anyhow::Result<Guard> {
    #[cfg(any(windows, target_os = "linux"))]
    crate::platform::ensure_tray_available()?;
    let events = events();
    let (ready_tx, ready_rx) = mpsc::sync_channel(1);
    let (stop_tx, stop_rx) = mpsc::channel::<()>();
    // Only the newest state matters; a stalled tray must not accumulate polls.
    let (update_tx, mut update_rx) = watch::channel(State::new(language));
    std::thread::spawn(move || {
        #[cfg(windows)]
        let thread_id = unsafe {
            // Ensure the native message queue exists before publishing the thread id.
            let mut message = std::mem::zeroed();
            windows_sys::Win32::UI::WindowsAndMessaging::PeekMessageW(
                &mut message,
                std::ptr::null_mut(),
                0,
                0,
                0,
            );
            windows_sys::Win32::System::Threading::GetCurrentThreadId()
        };
        let created = create_native(events, language);
        match created {
            Ok((icon, mut checks)) => {
                let mut icon_visual = crate::icons::TrayVisual::Idle;
                #[cfg(windows)]
                let ready = ready_tx.send(Ok(thread_id));
                #[cfg(not(windows))]
                let ready = ready_tx.send(Ok(0u32));
                if ready.is_err() {
                    return;
                }
                #[cfg(windows)]
                unsafe {
                    use windows_sys::Win32::UI::WindowsAndMessaging::*;
                    let mut message = std::mem::zeroed();
                    while GetMessageW(&mut message, std::ptr::null_mut(), 0, 0) > 0 {
                        if update_rx.has_changed().unwrap_or(false) {
                            let state = update_rx.borrow_and_update().clone();
                            update_icon(&icon, &mut icon_visual, &state);
                            checks.update(state);
                        }
                        TranslateMessage(&message);
                        DispatchMessageW(&message);
                    }
                }
                #[cfg(not(windows))]
                loop {
                    if stop_rx.try_recv().is_ok() {
                        break;
                    }
                    match update_rx.has_changed() {
                        Ok(true) => {
                            let state = update_rx.borrow_and_update().clone();
                            update_icon(&icon, &mut icon_visual, &state);
                            checks.update(state);
                        }
                        Ok(false) => {}
                        Err(_) => break,
                    }
                    std::thread::sleep(std::time::Duration::from_millis(100));
                }
                drop(icon);
            }
            Err(error) => {
                let _ = ready_tx.send(Err(error.to_string()));
            }
        }
        drop(stop_rx);
    });
    let id = ready_rx
        .recv_timeout(NATIVE_START_TIMEOUT)
        .map_err(|e| anyhow::anyhow!(e))?
        .map_err(|e| anyhow::anyhow!(e))?;
    Ok(Guard {
        updates: update_tx,
        thread_id: id,
        shutdown: Some(Box::new(move || {
            #[cfg(windows)]
            unsafe {
                windows_sys::Win32::UI::WindowsAndMessaging::PostThreadMessageW(
                    id,
                    windows_sys::Win32::UI::WindowsAndMessaging::WM_QUIT,
                    0,
                    0,
                );
            }
            #[cfg(not(windows))]
            let _ = id;
            let _ = stop_tx.send(());
        })),
    })
}

fn events() -> &'static Events {
    EVENTS.get_or_init(|| {
        let (sender, receiver) = async_channel::unbounded_channel();
        // Native handlers can only be set once. Keep the current menu IDs
        // separately so a retried creation never retains a failed menu.
        MenuEvent::set_event_handler(Some(|event: MenuEvent| {
            if let Some(events) = EVENTS.get()
                && let Ok(commands) = events.commands.lock()
                && let Some((_, command)) = commands.iter().find(|(id, _)| *id == event.id)
            {
                let _ = events.sender.send(command.clone());
            }
        }));
        TrayIconEvent::set_event_handler(Some(|event| {
            if matches!(
                event,
                TrayIconEvent::Click {
                    button: MouseButton::Left,
                    button_state: MouseButtonState::Up,
                    ..
                } | TrayIconEvent::DoubleClick {
                    button: MouseButton::Left,
                    ..
                }
            ) && let Some(events) = EVENTS.get()
            {
                let _ = events.sender.send(Command::Show);
            }
        }));
        Events {
            sender,
            receiver: Mutex::new(receiver),
            commands: std::sync::Mutex::new(Vec::new()),
        }
    })
}

fn create_native(
    events: &Events,
    language: Language,
) -> anyhow::Result<(tray_icon::TrayIcon, Checks)> {
    let menu = Menu::new();
    let mut commands = Vec::new();
    let show = MenuItem::new(messages::tray_show(language), true, None);
    menu.append(&show)?;
    commands.push((show.id().clone(), Command::Show));
    let vpn_toggle = MenuItem::new(messages::tray_start_vpn(language), true, None);
    menu.append(&vpn_toggle)?;
    commands.push((vpn_toggle.id().clone(), Command::ToggleVpn));
    let modes = Submenu::new(messages::tray_mode(language), true);
    let rule = CheckMenuItem::new(messages::tray_rule(language), false, false, None);
    let global = CheckMenuItem::new(messages::tray_global(language), false, false, None);
    let direct = CheckMenuItem::new(messages::tray_direct(language), false, false, None);
    for (item, command) in [
        (&rule, Command::Rule),
        (&global, Command::Global),
        (&direct, Command::Direct),
    ] {
        modes.append(item)?;
        commands.push((item.id().clone(), command));
    }
    menu.append(&modes)?;
    let proxy_modes = Submenu::new(messages::tray_proxy_mode(language), true);
    let system_proxy =
        CheckMenuItem::new(messages::tray_system_proxy(language), false, false, None);
    let tun = CheckMenuItem::new(messages::tray_tun(language), false, false, None);
    let pac = CheckMenuItem::new(messages::tray_pac(language), false, false, None);
    let off = CheckMenuItem::new(messages::tray_off(language), true, true, None);
    proxy_modes.append_items(&[&system_proxy, &tun, &pac, &off])?;
    menu.append(&proxy_modes)?;
    let nodes = Submenu::new(messages::tray_nodes(language), true);
    let refresh = MenuItem::new(messages::tray_load_nodes(language), true, None);
    nodes.append(&refresh)?;
    menu.append(&nodes)?;
    commands.push((refresh.id().clone(), Command::RefreshNodes));
    let traffic = MenuItem::new(messages::tray_speed_off(language), false, None);
    menu.append(&traffic)?;
    let toggle_speed = CheckMenuItem::new(messages::tray_speed_toggle(language), true, false, None);
    menu.append(&toggle_speed)?;
    commands.push((toggle_speed.id().clone(), Command::ToggleTraySpeed));
    #[cfg(target_os = "macos")]
    let toggle_hide_icon = {
        let item = CheckMenuItem::new(messages::tray_speed_hide_icon(language), false, false, None);
        menu.append(&item)?;
        commands.push((item.id().clone(), Command::ToggleTraySpeedHideIcon));
        item
    };
    #[cfg(windows)]
    let (open_cmd, open_pwsh) = {
        let open_cmd = MenuItem::new(messages::tray_open_cmd(language), true, None);
        let open_pwsh = MenuItem::new(messages::tray_open_pwsh(language), true, None);
        menu.append(&open_cmd)?;
        menu.append(&open_pwsh)?;
        commands.push((open_cmd.id().clone(), Command::OpenCmd));
        commands.push((open_pwsh.id().clone(), Command::OpenPwsh));
        (open_cmd, open_pwsh)
    };
    let exit = MenuItem::new(messages::tray_close(language), true, None);
    menu.append(&exit)?;
    commands.push((system_proxy.id().clone(), Command::SystemProxy));
    commands.push((tun.id().clone(), Command::Tun));
    commands.push((pac.id().clone(), Command::Pac));
    commands.push((off.id().clone(), Command::ProxyOff));
    commands.push((exit.id().clone(), Command::Exit));
    let checks = Checks {
        language,
        show,
        vpn_toggle,
        routing_mode: modes,
        modes: [(rule, "rule"), (global, "global"), (direct, "direct")],
        proxy_mode: proxy_modes,
        system_proxy,
        tun,
        pac,
        off,
        nodes,
        node_items: Vec::new(),
        last_nodes: None,
        nodes_ready: false,
        traffic,
        toggle_speed,
        #[cfg(target_os = "macos")]
        toggle_hide_icon,
        #[cfg(windows)]
        open_cmd,
        #[cfg(windows)]
        open_pwsh,
        exit,
    };
    let builder = TrayIconBuilder::new()
        .with_tooltip("Peko")
        .with_menu(Box::new(menu))
        .with_menu_on_left_click(false);
    // A text title beside the icon wastes scarce menu-bar space on notched Macs.
    // The colored status icon adapts to light/dark menu bars alongside optional speed text.
    #[cfg(target_os = "macos")]
    let builder = builder.with_icon(mac_tray_icon(crate::icons::TrayVisual::Idle, 0, true));
    #[cfg(not(target_os = "macos"))]
    let builder = builder
        .with_title("Peko")
        .with_icon(tray_icon(crate::icons::TrayVisual::Idle));
    let icon = builder.build()?;
    #[cfg(target_os = "macos")]
    configure_mac_item(&icon);
    *events.commands.lock().unwrap() = commands;
    Ok((icon, checks))
}

#[cfg(target_os = "macos")]
struct MacPending {
    ready: mpsc::Sender<Result<Guard, String>>,
    cancelled: mpsc::Receiver<()>,
    timeout: Duration,
    deadline: Option<Instant>,
    diagnostics: std::sync::Arc<std::sync::Mutex<startup_diagnostics::Diagnostics>>,
    language: Language,
}
#[cfg(target_os = "macos")]
static MAC_PENDING: std::sync::Mutex<Vec<MacPending>> = std::sync::Mutex::new(Vec::new());
#[cfg(target_os = "macos")]
struct MacNative {
    icon: tray_icon::TrayIcon,
    checks: Checks,
    animator: crate::icons::MacTrayAnimator,
    updates: watch::Receiver<State>,
    stop: mpsc::Receiver<()>,
    retry_after: Instant,
    last_dark_bar: bool,
    speed_mask_cache: Option<mac_render::SpeedMaskCache>,
}
#[cfg(target_os = "macos")]
thread_local! {
    static MAC_NATIVE: std::cell::RefCell<Option<MacNative>> = const { std::cell::RefCell::new(None) };
}
/// Called by the native desktop adapter after AppKit's event loop has started.
/// Native creation, mutation and final destruction all stay on this thread.
#[cfg(target_os = "macos")]
pub fn pump() {
    assert!(
        unsafe { libc::pthread_main_np() } != 0,
        "AppKit tray must stay on the main thread"
    );
    MAC_NATIVE.with_borrow_mut(|native| {
        if let Some(value) = native {
            if !matches!(value.stop.try_recv(), Err(mpsc::TryRecvError::Empty)) {
                *native = None;
            } else {
                let dark_bar = mac_render::menu_bar_is_dark(&value.icon);
                let appearance_changed = dark_bar != value.last_dark_bar;
                value.last_dark_bar = dark_bar;
                if value.updates.has_changed().unwrap_or(false) {
                    let state = value.updates.borrow_and_update().clone();
                    update_mac_icon(
                        &value.icon,
                        &mut value.animator,
                        &state,
                        dark_bar,
                        &mut value.speed_mask_cache,
                    );
                    value.checks.update(state);
                } else {
                    let state = value.updates.borrow();
                    if !(state.speed.is_some() && state.hide_icon) {
                        let stepped = value.animator.poll(Instant::now());
                        if stepped.is_some() || appearance_changed {
                            let frame = stepped.unwrap_or_else(|| value.animator.current()).1;
                            render_mac_icon(
                                &value.icon,
                                state.visual(),
                                frame,
                                &state,
                                dark_bar,
                                &mut value.speed_mask_cache,
                            );
                        }
                    }
                }
                let now = Instant::now();
                if now >= value.retry_after && !mac_item_healthy(&value.icon) {
                    // A successful builder alone does not prove that AppKit
                    // installed its status window. Recover a lost native item
                    // while preserving its owner, menu IDs and confirmed state.
                    value.retry_after = now + Duration::from_secs(5);
                    let repair = value
                        .icon
                        .set_visible(false)
                        .and_then(|()| value.icon.set_visible(true));
                    let language = value.updates.borrow().language;
                    if let Err(error) = repair {
                        eprintln!("{}", messages::tray_recovery_failed(language, error));
                    } else {
                        configure_mac_item(&value.icon);
                        eprintln!("{}", messages::tray_recovered(language));
                    }
                }
            }
        }
    });
    MAC_PENDING.lock().unwrap().retain_mut(|pending| {
        if !matches!(pending.cancelled.try_recv(), Err(mpsc::TryRecvError::Empty)) {
            return false;
        }
        // Mac startup waits for the GUI loop, unlike the background-thread
        // implementation. Cold fonts/Geo loading must not consume this budget.
        let deadline = *pending
            .deadline
            .get_or_insert_with(|| Instant::now() + pending.timeout);
        pending.diagnostics.lock().unwrap().attempt();
        match start(pending.language) {
            Ok(guard) => {
                pending.diagnostics.lock().unwrap().success();
                let _ = pending.ready.send(Ok(guard));
                false
            }
            Err(error) if Instant::now() >= deadline => {
                pending
                    .diagnostics
                    .lock()
                    .unwrap()
                    .failure(&error.to_string(), true);
                let _ = pending.ready.send(Err(error.to_string()));
                false
            }
            Err(error) => {
                pending
                    .diagnostics
                    .lock()
                    .unwrap()
                    .failure(&error.to_string(), false);
                true
            }
        }
    });
}
/// Advances the animated macOS menu-bar cat icon on AppKit's main thread.
#[cfg(target_os = "macos")]
pub fn pump_animation() {
    assert!(
        unsafe { libc::pthread_main_np() } != 0,
        "AppKit tray must stay on the main thread"
    );
    MAC_NATIVE.with_borrow_mut(|native| {
        if let Some(value) = native {
            let dark_bar = mac_render::menu_bar_is_dark(&value.icon);
            let appearance_changed = dark_bar != value.last_dark_bar;
            value.last_dark_bar = dark_bar;
            let state = value.updates.borrow();
            if state.speed.is_some() && state.hide_icon {
                return;
            }
            let stepped = value.animator.poll(Instant::now());
            if stepped.is_some() || appearance_changed {
                let frame = stepped.unwrap_or_else(|| value.animator.current()).1;
                render_mac_icon(
                    &value.icon,
                    state.visual(),
                    frame,
                    &state,
                    dark_bar,
                    &mut value.speed_mask_cache,
                );
            }
        }
    });
}
#[cfg(target_os = "macos")]
fn start(language: Language) -> anyhow::Result<Guard> {
    anyhow::ensure!(
        unsafe { libc::pthread_main_np() } != 0,
        messages::tray_main_thread(language)
    );
    let mtm = objc2_foundation::MainThreadMarker::new().unwrap();
    anyhow::ensure!(
        objc2_app_kit::NSApplication::sharedApplication(mtm).isRunning(),
        messages::tray_waiting_for_event_loop(language)
    );
    anyhow::ensure!(
        MAC_NATIVE.with_borrow(Option::is_none),
        messages::tray_already_started(language)
    );
    let (icon, checks) = create_native(events(), language)?;
    let last_dark_bar = mac_render::menu_bar_is_dark(&icon);
    if !last_dark_bar {
        let _ = icon.set_icon(Some(mac_tray_icon(
            crate::icons::TrayVisual::Idle,
            0,
            false,
        )));
    }
    let (updates, receiver) = watch::channel(State::new(language));
    let (stop, stopped) = mpsc::channel();
    MAC_NATIVE.with_borrow_mut(|native| {
        *native = Some(MacNative {
            icon,
            checks,
            animator: crate::icons::MacTrayAnimator::new(
                crate::icons::Status::Idle,
                Instant::now(),
            ),
            updates: receiver,
            stop: stopped,
            retry_after: Instant::now(),
            last_dark_bar,
            speed_mask_cache: None,
        })
    });
    Ok(Guard {
        updates,
        thread_id: 0,
        shutdown: Some(Box::new(move || {
            let _ = stop.send(());
        })),
    })
}

#[cfg(target_os = "macos")]
fn configure_mac_item(icon: &tray_icon::TrayIcon) {
    use objc2_app_kit::NSAutoresizingMaskOptions;
    let mtm = objc2_foundation::MainThreadMarker::new().unwrap();
    if let Some(item) = icon.ns_status_item() {
        item.setVisible(true);
        if let Some(button) = item.button(mtm) {
            for view in button.subviews() {
                // tray-icon snapshots the button's initial frame, which
                // can have zero height before AppKit finishes its layout. Keep
                // its mouse-event view attached to the final button bounds.
                if view.class().name() == c"TaoTrayTarget" {
                    view.setAutoresizingMask(
                        NSAutoresizingMaskOptions::ViewWidthSizable
                            | NSAutoresizingMaskOptions::ViewHeightSizable,
                    );
                    view.setFrame(button.bounds());
                }
            }
        }
    }
}

#[cfg(target_os = "macos")]
fn mac_item_healthy(icon: &tray_icon::TrayIcon) -> bool {
    let mtm = objc2_foundation::MainThreadMarker::new().unwrap();
    icon.ns_status_item().is_some_and(|item| {
        item.isVisible()
            && item.button(mtm).is_some_and(|button| {
                button.image().is_some()
                    && button.window().is_some_and(|window| {
                        // Fullscreen and automatic menu-bar hiding are normal;
                        // do not continually recreate an intentionally hidden bar.
                        window.isVisible() || !objc2_app_kit::NSMenu::menuBarVisible(mtm)
                    })
            })
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn publishes_language_changes_without_a_network_change() {
        let (updates, mut receiver) = watch::channel(State::new(Language::English));
        let guard = Guard {
            shutdown: None,
            updates,
            thread_id: 0,
        };
        let snapshot = crate::engine::Snapshot::default();

        guard.update(&snapshot, Language::English);
        assert!(!receiver.has_changed().unwrap());
        for language in [Language::SimplifiedChinese, Language::English] {
            guard.update(&snapshot, language);
            assert!(receiver.has_changed().unwrap());
            assert_eq!(receiver.borrow_and_update().language, language);
        }
    }

    #[test]
    fn set_activity_updates_status_and_notifies_receiver() {
        let (updates, mut receiver) = watch::channel(State::new(Language::English));
        let guard = Guard {
            shutdown: None,
            updates,
            thread_id: 0,
        };
        let mut snapshot = crate::engine::Snapshot::default();
        assert_eq!(receiver.borrow().status(), crate::icons::Status::Idle);

        guard.set_activity(true, false, false, false);
        assert!(receiver.has_changed().unwrap());
        assert_eq!(
            receiver.borrow_and_update().status(),
            crate::icons::Status::Starting
        );

        snapshot.running = true;
        snapshot.tun = true;
        guard.update(&snapshot, Language::English);
        guard.set_activity(false, false, false, false);
        assert!(receiver.has_changed().unwrap());
        assert_eq!(
            receiver.borrow_and_update().status(),
            crate::icons::Status::Tun
        );

        guard.set_activity(false, false, true, false);
        assert!(receiver.has_changed().unwrap());
        assert_eq!(
            receiver.borrow_and_update().status(),
            crate::icons::Status::Guard
        );

        guard.set_activity(false, false, true, true);
        assert!(receiver.has_changed().unwrap());
        assert_eq!(
            receiver.borrow_and_update().status(),
            crate::icons::Status::Error
        );
        assert_eq!(receiver.borrow().visual(), crate::icons::TrayVisual::Error);
    }

    #[test]
    fn set_saved_proxy_and_visual_distinguish_local_port_and_system_proxy() {
        let (updates, mut receiver) = watch::channel(State::new(Language::English));
        let guard = Guard {
            shutdown: None,
            updates,
            thread_id: 0,
        };
        let mut snapshot = crate::engine::Snapshot::default();
        assert_eq!(receiver.borrow().visual(), crate::icons::TrayVisual::Idle);

        let saved = ProxySelection::off().with_system_proxy(true).with_tun(true);
        guard.set_saved_proxy(saved);
        assert!(receiver.has_changed().unwrap());
        assert_eq!(receiver.borrow_and_update().saved_proxy, saved);
        assert_eq!(receiver.borrow().visual(), crate::icons::TrayVisual::Idle);

        snapshot.running = true;
        guard.update(&snapshot, Language::English);
        assert!(receiver.has_changed().unwrap());
        assert_eq!(
            receiver.borrow_and_update().visual(),
            crate::icons::TrayVisual::LocalProxy
        );

        snapshot.system_proxy = true;
        guard.update(&snapshot, Language::English);
        assert!(receiver.has_changed().unwrap());
        assert_eq!(
            receiver.borrow_and_update().visual(),
            crate::icons::TrayVisual::SystemProxy
        );

        snapshot.system_proxy = false;
        snapshot.pac = true;
        guard.update(&snapshot, Language::English);
        assert!(receiver.has_changed().unwrap());
        assert_eq!(
            receiver.borrow_and_update().visual(),
            crate::icons::TrayVisual::SystemProxy
        );

        snapshot.tun = true;
        guard.update(&snapshot, Language::English);
        assert!(receiver.has_changed().unwrap());
        assert_eq!(
            receiver.borrow_and_update().visual(),
            crate::icons::TrayVisual::Tun
        );
    }

    #[test]
    fn tray_speed_requires_running_core_and_tracks_hide_icon_flag() {
        let (updates, mut receiver) = watch::channel(State::new(Language::English));
        let guard = Guard {
            shutdown: None,
            updates,
            thread_id: 0,
        };
        let mut snapshot = crate::engine::Snapshot {
            upload_rate: 1024,
            download_rate: 4096,
            ..Default::default()
        };

        // Core stopped: speed readout stays None even when tray_speed and hide_icon are true.
        guard.speed(&snapshot, true, true);
        assert!(receiver.has_changed().unwrap());
        let state = receiver.borrow_and_update().clone();
        assert!(state.speed_enabled);
        assert!(state.hide_icon);
        assert_eq!(state.speed, None);

        // Core running: speed activates and preserves hide_icon.
        snapshot.running = true;
        guard.speed(&snapshot, true, true);
        assert!(receiver.has_changed().unwrap());
        let state = receiver.borrow_and_update().clone();
        assert_eq!(state.speed, Some((1024, 4096)));
        assert!(state.hide_icon);

        // Turning off tray_speed clears speed immediately.
        guard.speed(&snapshot, false, true);
        assert!(receiver.has_changed().unwrap());
        let state = receiver.borrow_and_update().clone();
        assert!(!state.speed_enabled);
        assert_eq!(state.speed, None);
    }

    #[test]
    fn guard_update_clears_stale_speed_when_core_stops() {
        let (updates, mut receiver) = watch::channel(State::new(Language::English));
        let guard = Guard {
            shutdown: None,
            updates,
            thread_id: 0,
        };
        let mut snapshot = crate::engine::Snapshot {
            running: true,
            upload_rate: 2048,
            download_rate: 8192,
            ..Default::default()
        };

        guard.update(&snapshot, Language::English);
        guard.speed(&snapshot, true, true);
        let state = receiver.borrow_and_update().clone();
        assert_eq!(state.speed, Some((2048, 8192)));

        // Calling `update` with `running = false` must immediately restore the icon by
        // clearing `speed`, even if `speed()` is not called separately afterwards.
        snapshot.running = false;
        guard.update(&snapshot, Language::English);
        assert!(receiver.has_changed().unwrap());
        let state = receiver.borrow_and_update().clone();
        assert!(!state.running);
        assert_eq!(state.speed, None);
        assert_eq!(state.visual(), crate::icons::TrayVisual::Idle);
    }
}
