use crate::engine::Engine;
use peko_client_core::runtime::diagnostics::Task;
use peko_client_core::subscription::schedule::Schedule;
use std::{
    sync::Weak,
    time::{Duration, SystemTime, UNIX_EPOCH},
};
use tokio::sync::{Mutex, watch};

pub(super) fn start(
    engine: Weak<Mutex<Engine>>,
    mut shutdown: watch::Receiver<bool>,
) -> tokio::task::JoinHandle<()> {
    tokio::spawn(async move {
        let mut schedule = Schedule::default();
        let mut geo_schedule = peko_client_core::geodata::Schedule::default();
        let mut tick = tokio::time::interval(Duration::from_secs(30));
        tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
        loop {
            tokio::select! {
                _ = tick.tick() => {},
                _ = shutdown.changed() => break,
            }
            if *shutdown.borrow() {
                break;
            }
            let Some(shared) = engine.upgrade() else {
                break;
            };
            crate::engine::pac_subscription::scheduled_refresh(&shared, shutdown.clone()).await;
            if *shutdown.borrow() {
                break;
            }
            let geo_due = {
                let owner = shared.lock().await;
                let now = SystemTime::now()
                    .duration_since(UNIX_EPOCH)
                    .unwrap_or_default()
                    .as_secs();
                !owner.is_remote()
                    && !owner.exit_requested()
                    && geo_schedule.due(&owner.settings, &owner.geo_manifest, now)
            };
            if geo_due {
                if let Err(error) =
                    Engine::update_geo_cancellable(&shared, Some(shutdown.clone())).await
                    && !*shutdown.borrow()
                {
                    let owner = shared.lock().await;
                    owner.record_failure(&format!("Geo 数据定时更新失败，已保留原数据：{error}"));
                }
                if *shutdown.borrow() {
                    break;
                }
            }
            let pending = {
                let mut owner = shared.lock().await;
                let now = SystemTime::now()
                    .duration_since(UNIX_EPOCH)
                    .unwrap_or_default()
                    .as_secs();
                match owner.prepare_scheduled_subscription(&mut schedule, now) {
                    Ok(pending) => pending,
                    Err(error) => {
                        let mut task = Task::start("subscription", true);
                        task.stage("prepare");
                        owner.subscription_error("prepare", &error);
                        task.result(&Err::<(), _>(error));
                        None
                    }
                }
            };
            let Some((mut job, pending, port)) = pending else {
                continue;
            };
            let mut disconnected = Some(shutdown.clone());
            let mut task = Task::start("subscription", true);
            task.stage("download");
            let result = task
                .run(job.download(
                    async {
                        let url = reqwest::Url::parse(&pending.profile.source)?;
                        crate::subscription::download(
                            &url,
                            port,
                            pending.profile.age_secret_key.as_ref(),
                        )
                        .await
                    },
                    &mut disconnected,
                ))
                .await;
            if *shutdown.borrow() {
                break;
            }
            match result {
                Ok(download) => {
                    let prepared = {
                        let owner = shared.lock().await;
                        if job.ensure_current(&disconnected).is_err() {
                            task.finish("superseded");
                            continue;
                        }
                        if !pending
                            .is_current(&owner.settings, &owner.profiles, &owner.store)
                            .unwrap_or(false)
                        {
                            task.finish("superseded");
                            continue;
                        }
                        owner.prepare_import_validation(Some(&pending.profile.id), &download.raw)
                    };
                    let prevalidated = match prepared {
                        Ok(Some(prepared)) => {
                            match job.download(prepared.validate(), &mut disconnected).await {
                                Ok(checked) => Ok(Some(checked)),
                                Err(error) => Err(error),
                            }
                        }
                        Ok(None) => Ok(None),
                        Err(error) => Err(error),
                    };
                    if *shutdown.borrow() {
                        break;
                    }
                    let mut owner = shared.lock().await;
                    if job.ensure_current(&disconnected).is_err() {
                        task.finish("superseded");
                        continue;
                    }
                    task.stage("apply");
                    let outcome = match prevalidated {
                        Ok(checked) => {
                            owner
                                .update_subscription_with_prevalidated(
                                    &pending,
                                    download,
                                    checked.as_ref(),
                                )
                                .await
                        }
                        Err(error) => Err(error),
                    };
                    if let Err(error) = &outcome {
                        owner.subscription_error("apply", error);
                    }
                    if matches!(outcome, Ok(false)) {
                        task.finish("superseded");
                    } else {
                        task.result(&outcome);
                    }
                }
                Err(error) => {
                    let mut owner = shared.lock().await;
                    if job.ensure_current(&disconnected).is_err() {
                        task.finish("superseded");
                        continue;
                    }
                    match pending.is_current(&owner.settings, &owner.profiles, &owner.store) {
                        Ok(false) => {
                            task.finish("superseded");
                        }
                        Ok(true) => {
                            owner.subscription_error("download", &error);
                            task.result(&Err::<(), _>(error));
                        }
                        Err(error) => {
                            task.stage("prepare");
                            owner.subscription_error("prepare", &error);
                            task.result(&Err::<(), _>(error));
                        }
                    }
                }
            }
        }
    })
}
