use super::{Request, capture, runtime, security};
use anyhow::{Context, Result, ensure};
use std::path::PathBuf;
use uuid::Uuid;
use windows_sys::Win32::{Foundation::WAIT_TIMEOUT, System::Threading::WaitForSingleObject};

pub(super) type Prepared = (capture::Pending, runtime::Snapshot);

pub(super) struct Reservations<T = Prepared> {
    entries: Vec<Reservation<T>>,
}

impl<T> Default for Reservations<T> {
    fn default() -> Self {
        Self {
            entries: Vec::new(),
        }
    }
}

struct Reservation<T> {
    request: capture::Request,
    owner: security::Handle,
    keeper: Option<security::Handle>,
    pid: u32,
    directory: PathBuf,
    prepared: Option<T>,
}

fn live(process: &security::Handle) -> bool {
    // SAFETY: The caller retains the process handle for the duration of the wait.
    unsafe { WaitForSingleObject(process.raw(), 0) == WAIT_TIMEOUT }
}

impl<T> Reservation<T> {
    fn live(&self) -> bool {
        live(&self.owner) && self.keeper.as_ref().is_some_and(live)
    }

    fn invalidate(&mut self) {
        self.keeper = None;
        self.prepared = None;
    }
}

impl<T> Reservations<T> {
    pub(super) fn reap(&mut self) -> bool {
        // Keep the latest order while the authenticated owner stays alive,
        // even after cancellation or consumption. A delayed request cannot
        // then displace a newer request after that request has been used.
        self.entries.retain(|entry| live(&entry.owner));
        let mut live_reservation = false;
        for entry in &mut self.entries {
            if entry.live() {
                live_reservation = true;
            } else {
                entry.invalidate();
            }
        }
        live_reservation
    }

    pub(super) fn begin(
        &mut self,
        request: capture::Request,
        owner: security::Handle,
        keeper: security::Handle,
        pid: u32,
        directory: PathBuf,
    ) -> Result<()> {
        self.reap();
        ensure!(
            pid != 0
                && request.order != 0
                && !request.generation.is_nil()
                && live(&owner)
                && live(&keeper),
            "Windows capture reservation owner is unavailable"
        );
        ensure!(
            !self
                .entries
                .iter()
                .any(|entry| entry.request.generation == request.generation),
            "Windows capture generation already reserved"
        );
        let previous = self.entries.iter().position(|entry| entry.pid == pid);
        if let Some(index) = previous {
            ensure!(
                self.entries[index].request.order < request.order,
                "Windows capture reservation was superseded"
            );
        }
        ensure!(
            self.entries
                .iter()
                .filter(|entry| entry.pid != pid && entry.live())
                .count()
                < 3,
            "Windows capture reservations are full"
        );
        let reservation = Reservation {
            request,
            owner,
            keeper: Some(keeper),
            pid,
            directory,
            prepared: None,
        };
        if let Some(index) = previous {
            self.entries[index] = reservation;
        } else {
            self.entries.push(reservation);
        }
        Ok(())
    }

    pub(super) fn publish(&mut self, pid: u32, generation: Uuid, prepared: T) -> Result<()> {
        let entry = self
            .entries
            .iter_mut()
            .find(|entry| {
                entry.pid == pid
                    && entry.request.generation == generation
                    && entry.live()
                    && entry.prepared.is_none()
            })
            .context("Windows capture preparation was canceled or superseded")?;
        entry.prepared = Some(prepared);
        Ok(())
    }

    pub(super) fn forget(&mut self, pid: u32, generation: Uuid) {
        if let Some(entry) = self
            .entries
            .iter_mut()
            .find(|entry| entry.pid == pid && entry.request.generation == generation)
        {
            entry.invalidate();
        }
    }

    pub(super) fn cancel(&mut self, generation: Uuid, requester: &security::Handle) -> Result<()> {
        if let Some(entry) = self
            .entries
            .iter_mut()
            .find(|entry| entry.request.generation == generation)
        {
            ensure!(
                !entry.live()
                    || security::user(entry.owner.raw())? == security::user(requester.raw())?,
                "Windows capture owner changed"
            );
            entry.invalidate();
        }
        Ok(())
    }

    pub(super) fn consume(
        &mut self,
        capture: &capture::Request,
        pid: u32,
        request: &Request,
    ) -> Result<T> {
        let entry = self
            .entries
            .iter_mut()
            .find(|entry| {
                entry.pid == pid
                    && &entry.request == capture
                    && entry.live()
                    && entry.directory == request.directory
                    && request.config == request.directory.join("config.yaml")
            })
            .context("Windows capture reservation is absent or canceled")?;
        let prepared = entry
            .prepared
            .take()
            .context("Windows capture reservation is not ready")?;
        entry.invalidate();
        Ok(prepared)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::windows::process::CommandExt;
    use windows_sys::Win32::System::Threading::CREATE_NO_WINDOW;

    fn request(order: u64) -> capture::Request {
        capture::Request {
            generation: Uuid::new_v4(),
            scope: Default::default(),
            order,
        }
    }

    fn bridge() -> Request {
        Request {
            protocol: 1,
            directory: r"C:\data".into(),
            config: r"C:\data\config.yaml".into(),
            capture: None,
            reserve_capture: false,
            capture_rundown: None,
            reserve_config_digest: None,
            stop_when_idle: false,
        }
    }

    #[test]
    fn application_capture_windows_late_prepare_cannot_evict_acknowledged_successor() {
        let pid = std::process::id();
        let mut reservations = Reservations::default();
        let previous = request(1);
        let next = request(2);
        for capture in [&previous, &next] {
            reservations
                .begin(
                    capture.clone(),
                    security::process(pid).unwrap(),
                    security::process(pid).unwrap(),
                    pid,
                    bridge().directory,
                )
                .unwrap();
        }
        reservations
            .publish(pid, next.generation, "acknowledged")
            .unwrap();
        assert!(
            reservations
                .publish(pid, previous.generation, "late")
                .is_err()
        );
        reservations.forget(pid, previous.generation);
        assert_eq!(
            reservations.consume(&next, pid, &bridge()).unwrap(),
            "acknowledged"
        );
        assert!(
            reservations
                .begin(
                    previous,
                    security::process(pid).unwrap(),
                    security::process(pid).unwrap(),
                    pid,
                    bridge().directory,
                )
                .is_err()
        );
    }

    #[test]
    fn application_capture_windows_rundown_cancels_an_in_progress_reservation() {
        let pid = std::process::id();
        let requester = security::process(pid).unwrap();
        let mut reservations = Reservations::default();
        let preparing = request(1);
        reservations
            .begin(
                preparing.clone(),
                security::process(pid).unwrap(),
                security::process(pid).unwrap(),
                pid,
                bridge().directory,
            )
            .unwrap();
        reservations
            .cancel(preparing.generation, &requester)
            .unwrap();
        assert!(reservations.publish(pid, preparing.generation, ()).is_err());
        assert!(reservations.consume(&preparing, pid, &bridge()).is_err());
    }

    #[test]
    fn application_capture_windows_reservation_binds_scope_generation_owner_and_keeper() {
        let pid = std::process::id();
        let mut reservations = Reservations::default();
        let capture = request(1);
        let mut keeper = std::process::Command::new("cmd.exe")
            .creation_flags(CREATE_NO_WINDOW)
            .args(["/D", "/C", "more", ">NUL"])
            .stdin(std::process::Stdio::piped())
            .stdout(std::process::Stdio::null())
            .spawn()
            .unwrap();
        reservations
            .begin(
                capture.clone(),
                security::process(pid).unwrap(),
                security::process(keeper.id()).unwrap(),
                pid,
                bridge().directory,
            )
            .unwrap();
        reservations.publish(pid, capture.generation, ()).unwrap();
        assert!(
            reservations
                .consume(&capture, pid.wrapping_add(1), &bridge())
                .is_err()
        );
        assert!(reservations.consume(&request(1), pid, &bridge()).is_err());
        let mut wrong = bridge();
        wrong.config = wrong.directory.join("other.yaml");
        assert!(reservations.consume(&capture, pid, &wrong).is_err());
        keeper.wait().unwrap();
        assert!(reservations.consume(&capture, pid, &bridge()).is_err());
    }
}
