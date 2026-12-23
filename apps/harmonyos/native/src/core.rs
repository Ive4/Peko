use crate::core_ipc::Ipc;
use anyhow::{Result, ensure};
use serde_json::{Value, json};
use std::{
    net::{Ipv4Addr, TcpListener},
    path::Path,
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
    thread::{self, JoinHandle},
};

pub(crate) trait CoreAbi: Send + Sync + 'static {
    fn run(&self, settings: &str, cancelled: &AtomicBool) -> Result<()>;
    fn start_tun(&self, fd: i32, settings: &str, generation: Option<&str>) -> Result<()>;
    fn stop_tun(&self);
    fn stop_core(&self);
}

pub(crate) struct NativeCore<A: CoreAbi, F> {
    abi: Arc<A>,
    cancelled: Arc<AtomicBool>,
    exited: Arc<AtomicBool>,
    worker: Option<JoinHandle<()>>,
    ipc: Option<Ipc>,
    tun: Option<F>,
    stop_signalled: bool,
}

impl<A: CoreAbi, F> NativeCore<A, F> {
    pub(crate) fn new(abi: Arc<A>, cancelled: Arc<AtomicBool>) -> Self {
        Self {
            abi,
            cancelled,
            exited: Arc::new(AtomicBool::new(false)),
            worker: None,
            ipc: None,
            tun: None,
            stop_signalled: false,
        }
    }

    pub(crate) fn connect(&mut self, home: &Path, token: &str, protected: bool) -> Result<()> {
        ensure!(protected, "Unprotected VPN Extension process");
        ensure!(home.is_absolute(), "Core home must be absolute");
        ensure!(self.worker.is_none(), "Core already started");
        ensure!(
            token.len() == 64 && token.bytes().all(|byte| byte.is_ascii_hexdigit()),
            "Invalid Core token"
        );
        ensure!(
            !self.cancelled.load(Ordering::Acquire),
            "Core session cancelled"
        );
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0))?;
        let settings =
            json!({"address": listener.local_addr()?.to_string(), "token":token}).to_string();
        let abi = self.abi.clone();
        let cancelled = self.cancelled.clone();
        let exited = self.exited.clone();
        self.worker = Some(
            thread::Builder::new()
                .name("HarmonyMeow".into())
                .spawn(move || {
                    struct MarkExited(Arc<AtomicBool>);
                    impl Drop for MarkExited {
                        fn drop(&mut self) {
                            self.0.store(true, Ordering::Release);
                        }
                    }
                    let _mark_exited = MarkExited(exited);
                    let _ = abi.run(&settings, &cancelled);
                })?,
        );
        self.ipc = Some(Ipc::accept(listener, token, &self.cancelled, &self.exited)?);
        self.call("initClash", json!({"home-dir":home}), json!(true))?;
        self.call("startListener", Value::Null, json!(true))
    }

    pub(crate) fn validate_config(&mut self, path: &Path) -> Result<()> {
        ensure!(path.is_absolute(), "Prepared profile path must be absolute");
        self.call("validateConfig", json!(path), json!(""))
    }

    pub(crate) fn apply_config(&mut self, yaml: &str) -> Result<()> {
        // A source-free overlay is a complete document. updateConfig merges nested maps.
        self.call(
            "setupConfig",
            json!({"base":{"sources":[],"overlay":yaml}}),
            json!(""),
        )
    }

    #[cfg_attr(not(target_env = "ohos"), allow(dead_code))]
    pub(crate) fn update_config(&mut self, patch: Value) -> Result<()> {
        self.call("updateConfig", patch, json!(""))
    }

    pub(crate) fn start_tun(
        &mut self,
        original: F,
        fd: i32,
        options: &str,
        generation: Option<&str>,
    ) -> Result<()> {
        ensure!(
            self.tun.is_none() && self.is_running(),
            "Core cannot attach this VPN session"
        );
        self.abi.start_tun(fd, options, generation)?;
        self.tun = Some(original);
        ensure!(self.is_running(), "Core stopped while attaching VPN");
        Ok(())
    }

    pub(crate) fn is_running(&self) -> bool {
        self.worker.is_some()
            && !self.cancelled.load(Ordering::Acquire)
            && !self.exited.load(Ordering::Acquire)
    }

    pub(crate) fn stop_tun(&mut self) {
        if let Some(original) = self.tun.take() {
            self.abi.stop_tun();
            drop(original);
        }
    }

    pub(crate) fn request_stop(&mut self) {
        self.stop_tun();
        self.cancelled.store(true, Ordering::Release);
        if self.worker.is_some() && !self.stop_signalled {
            self.stop_signalled = true;
            self.abi.stop_core();
            self.ipc.take();
        }
    }

    pub(crate) fn stop_core(&mut self) {
        self.request_stop();
        if let Some(worker) = self.worker.take() {
            let _ = worker.join();
        }
    }

    fn call(&mut self, method: &str, arguments: Value, expected: Value) -> Result<()> {
        ensure!(self.is_running(), "Core is stopped");
        self.ipc
            .as_mut()
            .expect("Authenticated Core connection")
            .call(method, arguments, expected, &self.cancelled)
    }
}

impl<A: CoreAbi, F> Drop for NativeCore<A, F> {
    fn drop(&mut self) {
        self.stop_core();
    }
}
