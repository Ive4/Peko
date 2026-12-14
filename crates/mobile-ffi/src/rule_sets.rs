use super::{ApplyStage, Recovery, Session, core, effective_ipv6, mobile_runtime_with_catalog};
use anyhow::{Context, Result, ensure};
use core::config::{
    atomic_write, read_runtime_config,
    rule_sets::{
        Binding, Catalog, REFRESH_FAILED_RECOVERY_UNCONFIRMED, REFRESH_FAILED_SNAPSHOT_KEPT,
        RuleSet, RuleSetId, RuleSetImport, RuleSetStatus,
    },
};
use serde_json::json;
use std::path::Path;

pub(super) fn verify_bound_snapshots(
    catalog: &Catalog,
    profile: &str,
    runtime: &Path,
) -> Result<()> {
    for binding in catalog.view(profile).bindings {
        let set = catalog.find(binding.set_id)?;
        set.snapshot_bytes(runtime)
            .with_context(|| format!("规则集快照不可用，请刷新或解除绑定：{}", set.label))?;
    }
    Ok(())
}

impl Session {
    pub fn rule_set_catalog(&self) -> Result<Catalog> {
        Catalog::load(&self.store.root)
    }

    fn mutable_catalog(&self, generation: u64) -> Result<Catalog> {
        self.ensure_storage_ready()?;
        self.settings.require_mutable()?;
        let catalog = self.rule_set_catalog()?;
        catalog.check_generation(generation)?;
        Ok(catalog)
    }

    pub fn import_rule_set(
        &mut self,
        generation: u64,
        draft: &RuleSetImport,
        bytes: &[u8],
    ) -> Result<RuleSetId> {
        let mut catalog = self.mutable_catalog(generation)?;
        let previous = draft.id.map(|id| catalog.find(id).cloned()).transpose()?;
        let result = (|| {
            let set = catalog.candidate(draft, bytes, generation)?;
            self.native.validate_rule_set_snapshot(&set, bytes)?;
            let now = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)?
                .as_secs();
            catalog.select(set.clone(), now)?;
            let raw = self.rule_set_runtime(&catalog)?;
            let same_revision = previous
                .as_ref()
                .is_some_and(|old| old.snapshot_path() == set.snapshot_path());
            let changed_snapshot = if same_revision {
                set.restore_snapshot(&self.store.runtime(), bytes)?
            } else {
                set.install_snapshot(&self.store.runtime(), bytes)?
            };
            let repair_active = changed_snapshot
                && same_revision
                && self
                    .settings
                    .active_profile
                    .as_deref()
                    .is_some_and(|profile| {
                        catalog
                            .view(profile)
                            .bindings
                            .iter()
                            .any(|binding| binding.set_id == set.id)
                    });
            if let Err(error) =
                self.commit_rule_set_catalog(generation, &catalog, &raw, repair_active)
            {
                // An unconfirmed restore may still be using the candidate's file.
                if changed_snapshot
                    && !same_revision
                    && !error
                        .downcast_ref::<Recovery>()
                        .is_some_and(|r| r.critical())
                    && self.ensure_storage_ready().is_ok()
                {
                    self.retire_rule_set_snapshot(&set);
                }
                return Err(error);
            }
            if let Some(old) = &previous
                && old.snapshot_path() != set.snapshot_path()
            {
                self.retire_rule_set_snapshot(old);
            }
            Ok(set.id)
        })();
        if let (Some(id), Err(error)) = (draft.id, result.as_ref())
            && let Err(status_error) = self.record_rule_set_failure(generation, id, error)
        {
            return result.with_context(|| {
                format!("Could not save rule set refresh status: {status_error:#}")
            });
        }
        result
    }

    pub fn bind_rule_sets(
        &mut self,
        generation: u64,
        profile: &str,
        bindings: Vec<Binding>,
    ) -> Result<()> {
        let mut catalog = self.mutable_catalog(generation)?;
        ensure!(
            self.profiles.iter().any(|p| p.id == profile),
            "Unknown profile"
        );
        if bindings.is_empty() {
            catalog.bindings.remove(profile);
        } else {
            catalog.bindings.insert(profile.into(), bindings);
        }
        verify_bound_snapshots(&catalog, profile, &self.store.runtime())?;
        catalog.advance()?;
        let raw = self.rule_set_runtime(&catalog)?;
        self.commit_rule_set_catalog(generation, &catalog, &raw, false)
    }

    pub fn remove_rule_set(&mut self, generation: u64, id: RuleSetId) -> Result<()> {
        let mut catalog = self.mutable_catalog(generation)?;
        let old = catalog.find(id)?.clone();
        catalog.remove(id)?;
        let raw = self.rule_set_runtime(&catalog)?;
        self.commit_rule_set_catalog(generation, &catalog, &raw, false)?;
        self.retire_rule_set_snapshot(&old);
        Ok(())
    }

    pub fn import_rule_set_batch(
        &mut self,
        generation: u64,
        items: &[(&RuleSetImport, &[u8])],
        unchanged_ids: &[RuleSetId],
        reused_ids: &[RuleSetId],
        scheme_bindings: Option<(&str, &[(String, String)])>,
    ) -> Result<core::config::rule_sets::RuleSetBatchImportResult> {
        let mut catalog = self.mutable_catalog(generation)?;
        if let Some((profile_id, _)) = scheme_bindings {
            ensure!(
                self.profiles.iter().any(|profile| profile.id == profile_id),
                "Unknown profile"
            );
        }
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)?
            .as_secs();
        let runtime = self.store.runtime();
        let mut staged: Vec<(RuleSet, Option<RuleSet>, &[u8], bool)> =
            Vec::with_capacity(items.len());
        for &(draft, bytes) in items {
            let previous = draft.id.map(|id| catalog.find(id).cloned()).transpose()?;
            let set = catalog.candidate(draft, bytes, catalog.generation)?;
            self.native.validate_rule_set_snapshot(&set, bytes)?;
            let same_revision = previous
                .as_ref()
                .is_some_and(|old| old.snapshot_path() == set.snapshot_path());
            catalog.select(set.clone(), now)?;
            staged.push((set, previous, bytes, same_revision));
        }
        for &id in unchanged_ids {
            catalog.find(id)?;
            catalog.record_unchanged(id, now);
        }
        if let Some((profile_id, targets)) = scheme_bindings {
            let mut merged = catalog
                .bindings
                .get(profile_id)
                .cloned()
                .unwrap_or_default();
            let mut scheme_set_ids = std::collections::BTreeSet::new();
            let mut ordered_scheme_bindings = Vec::with_capacity(targets.len());
            for (tag, target) in targets {
                let set = catalog
                    .find_by_preset(tag)
                    .with_context(|| format!("Missing preset rule set {tag}"))?;
                scheme_set_ids.insert(set.id);
                ordered_scheme_bindings.push(Binding {
                    set_id: set.id,
                    target: target.clone(),
                });
            }
            merged.retain(|binding| !scheme_set_ids.contains(&binding.set_id));
            merged.extend(ordered_scheme_bindings);
            catalog.bindings.insert(profile_id.to_owned(), merged);
            if staged.is_empty() {
                catalog.advance()?;
            }
        }
        let raw = self.rule_set_runtime(&catalog)?;
        let mut written_new: Vec<(RuleSet, bool)> = Vec::with_capacity(staged.len());
        let write_result = (|| -> Result<()> {
            for (set, _, bytes, same_revision) in &staged {
                let changed = if *same_revision {
                    set.restore_snapshot(&runtime, bytes)?
                } else {
                    set.install_snapshot(&runtime, bytes)?;
                    true
                };
                written_new.push((set.clone(), changed && !*same_revision));
            }
            Ok(())
        })();
        if let Err(error) = write_result {
            for (set, remove_if_failed) in &written_new {
                if *remove_if_failed {
                    self.retire_rule_set_snapshot(set);
                }
            }
            return Err(error);
        }
        if let Err(error) = self.commit_rule_set_catalog(generation, &catalog, &raw, false) {
            if !error
                .downcast_ref::<Recovery>()
                .is_some_and(|recovery| matches!(recovery, Recovery::RuntimeFailed))
            {
                for (set, remove_if_failed) in &written_new {
                    if *remove_if_failed {
                        self.retire_rule_set_snapshot(set);
                    }
                }
            }
            return Err(error);
        }
        for (set, previous, _, same_revision) in &staged {
            if !same_revision && let Some(old) = previous {
                self.retire_rule_set_snapshot(old);
            }
            let _ = set;
        }
        Ok(core::config::rule_sets::RuleSetBatchImportResult {
            imported: staged.iter().map(|(set, _, _, _)| set.id).collect(),
            reused: reused_ids.to_vec(),
            skipped_unchanged: unchanged_ids.len(),
        })
    }

    pub fn record_rule_set_batch_status(
        &self,
        generation: u64,
        unchanged_ids: &[RuleSetId],
        failures: &[RuleSetId],
    ) -> Result<()> {
        let mut catalog = self.mutable_catalog(generation)?;
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)?
            .as_secs();
        for &id in unchanged_ids {
            catalog.find(id)?;
            catalog.record_unchanged(id, now);
        }
        for &id in failures {
            catalog.find(id)?;
            catalog
                .status
                .entry(id)
                .or_insert(RuleSetStatus {
                    id,
                    last_success_unix: None,
                    last_error: None,
                    pending_activation: false,
                })
                .last_error = Some(REFRESH_FAILED_SNAPSHOT_KEPT.into());
        }
        atomic_write(
            &self.store.root.join("rule-sets.json"),
            &serde_json::to_vec_pretty(&catalog)?,
        )
    }

    fn retire_rule_set_snapshot(&self, set: &RuleSet) {
        let runtime = self.store.runtime();
        // Verify the managed cache and its entry before unlinking.
        if set.snapshot_bytes(&runtime).is_ok() {
            let _ = std::fs::remove_file(runtime.join(set.snapshot_path()));
        }
    }

    pub fn record_rule_set_failure(
        &self,
        generation: u64,
        id: RuleSetId,
        error: &anyhow::Error,
    ) -> Result<()> {
        let message = match error.downcast_ref::<Recovery>() {
            Some(Recovery::FilesFailed | Recovery::FilesAndRuntimeFailed) => return Ok(()),
            Some(Recovery::RuntimeFailed) => REFRESH_FAILED_RECOVERY_UNCONFIRMED,
            _ => REFRESH_FAILED_SNAPSHOT_KEPT,
        };
        let mut catalog = self.mutable_catalog(generation)?;
        catalog.find(id)?;
        catalog
            .status
            .entry(id)
            .or_insert(RuleSetStatus {
                id,
                last_success_unix: None,
                last_error: None,
                pending_activation: false,
            })
            .last_error = Some(message.into());
        atomic_write(
            &self.store.root.join("rule-sets.json"),
            &serde_json::to_vec_pretty(&catalog)?,
        )
    }

    pub fn preview_rule_set(&self, generation: u64, id: RuleSetId) -> Result<Vec<u8>> {
        let catalog = self.rule_set_catalog()?;
        catalog.check_generation(generation)?;
        catalog.find(id)?.snapshot_bytes(&self.store.runtime())
    }

    fn rule_set_runtime(&self, catalog: &Catalog) -> Result<String> {
        let mut active_runtime = None;
        for profile in &self.profiles {
            let source = core::config::read_profile(&self.store.profile_path(&profile.id)?)?;
            let builtin = profile.is_default();
            let overrides = core::config::overrides::GlobalOverride::applied(
                &self.store,
                self.settings.global_override_enabled,
                builtin,
            )?;
            let raw = mobile_runtime_with_catalog(
                &self.store,
                &source,
                &self.settings,
                &profile.id,
                builtin,
                overrides.as_ref(),
                catalog,
            )?;
            let raw = self.application_runtime(&source, &raw, &self.settings, &profile.id)?;
            if self.settings.active_profile.as_deref() == Some(&profile.id) {
                active_runtime = Some(raw);
            }
        }
        active_runtime.context("Missing active profile")
    }

    fn commit_rule_set_catalog(
        &mut self,
        generation: u64,
        catalog: &Catalog,
        raw: &str,
        repair_active: bool,
    ) -> Result<()> {
        let previous = self.mutable_catalog(generation)?;
        let runtime = self.store.runtime();
        let profile = self
            .settings
            .active_profile
            .as_deref()
            .context("Missing active profile")?;
        let before = previous.view(profile).bindings;
        let after = catalog.view(profile).bindings;
        let active_affected = repair_active
            || before != after
            || after.iter().any(|binding| {
                previous.find(binding.set_id).ok() != catalog.find(binding.set_id).ok()
            });
        if active_affected {
            verify_bound_snapshots(catalog, profile, &runtime)?;
        }
        let path = runtime.join("config.yaml");
        let saved = (self.running && active_affected)
            .then(|| read_runtime_config(&path))
            .transpose()?;
        let changed = active_affected && saved.as_deref() != Some(raw);
        let live = self.running && (changed || repair_active);
        let route = core::active_route::root(raw)?;
        let mut tx = core::profile_transaction::Transaction::new(&self.store.root)?;
        tx.stage(
            &self.store.root.join("rule-sets.json"),
            &serde_json::to_vec_pretty(catalog)?,
        )?;
        if changed {
            tx.stage(&path, raw.as_bytes())?;
        }
        tx.prepare()?;
        let reload = |yaml: &str| {
            self.native
                .request(json!({"op":"reload","config":yaml,"ipv6":effective_ipv6(&self.settings)}))
        };
        let restore = || {
            verify_bound_snapshots(&previous, profile, &runtime).is_ok()
                && saved.as_deref().is_some_and(|yaml| reload(yaml).is_ok())
        };
        if live && let Err(error) = reload(raw) {
            let disk = tx.rollback();
            return Err(Recovery::after_attempt(disk.is_ok(), restore())
                .with_failure(ApplyStage::Reload, &error));
        }
        if let Err(error) = tx.commit() {
            let disk = tx.rollback();
            return Err(Recovery::after_attempt(disk.is_ok(), !live || restore())
                .with_failure(ApplyStage::Commit, &error));
        }
        if changed {
            self.route = route;
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::NativeHost;
    use peko_client_core::config::rule_sets::{
        Behavior, Format, MANAGED_HEADER, RuleSetSource, parse_compiled_payload,
    };
    use serde_json::Value;
    use std::sync::{
        Arc, Mutex,
        atomic::{AtomicBool, Ordering},
    };

    #[derive(Default)]
    struct Host {
        reject_next_reload: AtomicBool,
        reloads: Mutex<Vec<String>>,
    }

    impl NativeHost for Host {
        fn request(&self, request: Value) -> Result<Value> {
            if request["op"] == "reload" {
                self.reloads
                    .lock()
                    .unwrap()
                    .push(request["config"].as_str().unwrap().into());
                ensure!(
                    !self.reject_next_reload.swap(false, Ordering::AcqRel),
                    "Test reload rejected"
                );
            }
            Ok(json!({"ok":true}))
        }
    }

    const PROFILE: &str = "
proxies: []
rule-providers:
  '<<': {type: inline, behavior: domain, payload: ['existing.example']}
dns:
  enable: true
  nameserver: [1.1.1.1]
  nameserver-policy:
    first.example: 1.1.1.1
    second.example: 9.9.9.9
rules: ['RULE-SET,<<,DIRECT', 'MATCH,DIRECT']
";

    #[tokio::test]
    async fn mobile_rule_sets_reject_missing_and_altered_bound_files_and_allow_repair() {
        let root = tempfile::tempdir().unwrap();
        let native = Arc::new(Host::default());
        let mut session = Session::open(root.path().into(), native.clone()).unwrap();
        let fallback = session.profile().id.clone();
        session
            .save_profile(
                None,
                "Bound",
                "",
                Some("proxies: []\nrules: ['MATCH,DIRECT']\n"),
            )
            .await
            .unwrap();
        let bound = session.profiles.last().unwrap().id.clone();
        let draft = RuleSetImport {
            id: None,
            label: "Cached".into(),
            source: RuleSetSource::LocalSnapshot,
            format: Format::Text,
            behavior: Behavior::Domain,
            preset: None,
        };
        let bytes = b"original.example\n";
        let set = session.import_rule_set(0, &draft, bytes).unwrap();
        session
            .bind_rule_sets(
                1,
                &bound,
                vec![Binding {
                    set_id: set,
                    target: "DIRECT".into(),
                }],
            )
            .unwrap();
        let catalog = session.rule_set_catalog().unwrap();
        let path = session
            .store
            .runtime()
            .join(catalog.find(set).unwrap().snapshot_path());

        session.initialize().unwrap();
        let saved_before = std::fs::read(session.store.runtime().join("config.yaml")).unwrap();
        std::fs::remove_file(&path).unwrap();
        assert!(session.activate(&bound).is_err());
        assert_eq!(session.profile().id, fallback);
        assert_eq!(
            std::fs::read(session.store.runtime().join("config.yaml")).unwrap(),
            saved_before
        );
        assert!(native.reloads.lock().unwrap().is_empty());

        let refresh = RuleSetImport {
            id: Some(set),
            ..draft
        };
        session.import_rule_set(2, &refresh, bytes).unwrap();
        session.activate(&bound).unwrap();
        assert!(Session::cold_android_runtime(root.path(), false).is_ok());
        std::fs::write(&path, b"different-but-valid.example\n").unwrap();
        assert!(Session::cold_android_runtime(root.path(), false).is_err());
        assert!(session.runtime(&session.settings).is_err());
        assert_eq!(
            session.rule_set_catalog().unwrap().references(set),
            [bound.as_str()]
        );
        assert!(session.preview_rule_set(3, set).is_err());

        let reloads = native.reloads.lock().unwrap().len();
        session.import_rule_set(3, &refresh, bytes).unwrap();
        assert_eq!(native.reloads.lock().unwrap().len(), reloads + 1);
        assert_eq!(std::fs::read(path).unwrap().as_slice(), bytes);
        assert!(Session::cold_android_runtime(root.path(), false).is_ok());
    }

    #[tokio::test]
    async fn mobile_rule_sets_round_trip_and_restore_on_reload_failure() {
        let root = tempfile::tempdir().unwrap();
        let native = Arc::new(Host::default());
        let mut session = Session::open(root.path().into(), native.clone()).unwrap();
        let active = session.profile().id.clone();
        session
            .save_profile(
                None,
                "Other",
                "",
                Some("proxies: []\nrules: ['MATCH,DIRECT']\n"),
            )
            .await
            .unwrap();
        let inactive = session.profiles.last().unwrap().id.clone();
        let draft = RuleSetImport {
            id: None,
            label: "Examples".into(),
            source: RuleSetSource::LocalSnapshot,
            format: Format::Yaml,
            behavior: Behavior::Domain,
            preset: None,
        };
        let bytes = b"payload: ['first.example']\n";
        let id = session.import_rule_set(0, &draft, bytes).unwrap();
        let bind = |target: &str| {
            vec![Binding {
                set_id: id,
                target: target.to_owned(),
            }]
        };
        assert!(
            session
                .bind_rule_sets(1, &inactive, bind("Missing"))
                .is_err()
        );
        assert_eq!(session.rule_set_catalog().unwrap().generation, 1);
        session
            .bind_rule_sets(1, &inactive, bind("DIRECT"))
            .unwrap();
        assert_eq!(
            session.rule_set_catalog().unwrap().references(id),
            [inactive.as_str()]
        );
        assert!(session.remove_rule_set(2, id).is_err());

        session.initialize().unwrap();
        session.bind_rule_sets(2, &active, bind("DIRECT")).unwrap();
        let path = session.store.runtime().join("config.yaml");
        let before = std::fs::read_to_string(&path).unwrap();
        assert!(before.starts_with(MANAGED_HEADER));
        assert!(before.contains("RULE-SET,peko-set-"));
        let successful = session.rule_set_catalog().unwrap().status[&id].last_success_unix;
        assert!(successful.is_some());
        assert_eq!(session.preview_rule_set(3, id).unwrap(), bytes);
        native.reject_next_reload.store(true, Ordering::Release);
        let refresh = RuleSetImport {
            id: Some(id),
            ..draft
        };
        let error = session
            .import_rule_set(3, &refresh, b"payload: ['second.example']\n")
            .unwrap_err();
        assert_eq!(error.downcast_ref::<Recovery>(), Some(&Recovery::Restored));
        assert_eq!(std::fs::read_to_string(&path).unwrap(), before);
        assert_eq!(native.reloads.lock().unwrap().last(), Some(&before));

        let mut reopened = Session::open(root.path().into(), native).unwrap();
        let saved = reopened.rule_set_catalog().unwrap();
        assert_eq!(saved.generation, 3);
        assert_eq!(saved.status[&id].last_success_unix, successful);
        assert!(saved.status[&id].last_error.is_some());
        assert_eq!(reopened.preview_rule_set(3, id).unwrap(), bytes);
        assert_eq!(reopened.runtime(&reopened.settings).unwrap(), before);
        assert!(reopened.import_rule_set(2, &refresh, bytes).is_err());
        reopened.delete(&inactive).unwrap();
        assert_eq!(
            reopened.rule_set_catalog().unwrap().references(id),
            [active.as_str()]
        );
        reopened.bind_rule_sets(4, &active, Vec::new()).unwrap();
        reopened.remove_rule_set(5, id).unwrap();
        assert!(reopened.rule_set_catalog().unwrap().sets.is_empty());
    }

    #[tokio::test]
    async fn mobile_rule_set_runtime_preserves_yaml_through_native_ingress() {
        let root = tempfile::tempdir().unwrap();
        let mut session = Session::open(root.path().into(), Arc::new(Host::default())).unwrap();
        session
            .save_profile(
                None,
                "Managed",
                "",
                Some("proxies: []\nrules: ['MATCH,DIRECT']\n"),
            )
            .await
            .unwrap();
        let profile = session.profiles.last().unwrap().id.clone();
        let mut settings = session.settings.clone();
        settings.dns_override = false;
        session.commit_settings(settings).unwrap();
        session.activate(&profile).unwrap();
        let draft = RuleSetImport {
            id: None,
            label: "Examples".into(),
            source: RuleSetSource::LocalSnapshot,
            format: Format::Text,
            behavior: Behavior::Domain,
            preset: None,
        };
        let id = session
            .import_rule_set(0, &draft, b"test.example\n")
            .unwrap();
        session
            .bind_rule_sets(
                1,
                &profile,
                vec![Binding {
                    set_id: id,
                    target: "DIRECT".into(),
                }],
            )
            .unwrap();
        session
            .save_profile(Some(&profile), "Managed", "", Some(PROFILE))
            .await
            .unwrap();
        let raw = session.runtime(&session.settings).unwrap();
        let runtime = parse_compiled_payload(&raw).unwrap();
        assert_eq!(runtime["rule-providers"]["<<"]["type"], "inline");
        let managed = format!("peko-set-{}", id.0);
        assert_eq!(runtime["rule-providers"][managed.as_str()]["type"], "file");
        assert_eq!(runtime["tun"]["enable"], false);
        assert_eq!(runtime["dns"]["listen"], "127.0.0.1:0");
        let policy = runtime["dns"]["nameserver-policy"].as_mapping().unwrap();
        assert_eq!(
            policy
                .keys()
                .filter_map(|key| key.as_str())
                .collect::<Vec<_>>(),
            ["first.example", "second.example"]
        );
    }

    #[tokio::test]
    async fn mobile_rule_set_batch_import_merges_scheme_and_records_status() {
        let root = tempfile::tempdir().unwrap();
        let mut session = Session::open(root.path().into(), Arc::new(Host::default())).unwrap();
        session
            .save_profile(
                None,
                "Managed",
                "",
                Some("proxies:\n  - { name: Node, type: direct }\nproxy-groups:\n  - { name: Proxy, type: select, proxies: [Node, DIRECT] }\nrules: ['MATCH,Proxy']\n"),
            )
            .await
            .unwrap();
        let profile = session.profiles.last().unwrap().id.clone();
        session.activate(&profile).unwrap();
        let custom_draft = RuleSetImport {
            id: None,
            label: "Custom".into(),
            source: RuleSetSource::LocalSnapshot,
            format: Format::Text,
            behavior: Behavior::Domain,
            preset: None,
        };
        let custom_id = session
            .import_rule_set(0, &custom_draft, b"custom.example\n")
            .unwrap();
        session
            .bind_rule_sets(
                1,
                &profile,
                vec![Binding {
                    set_id: custom_id,
                    target: "DIRECT".into(),
                }],
            )
            .unwrap();

        let ads_draft = RuleSetImport {
            id: None,
            label: "Ads".into(),
            source: RuleSetSource::LocalSnapshot,
            format: Format::Text,
            behavior: Behavior::Domain,
            preset: Some("dustinwin:ads:list".into()),
        };
        let cn_draft = RuleSetImport {
            id: None,
            label: "CN".into(),
            source: RuleSetSource::LocalSnapshot,
            format: Format::Text,
            behavior: Behavior::Domain,
            preset: Some("dustinwin:cn:list".into()),
        };
        let result = session
            .import_rule_set_batch(
                2,
                &[
                    (&ads_draft, b"ads.example\n" as &[u8]),
                    (&cn_draft, b"cn.example\n" as &[u8]),
                ],
                &[],
                &[],
                Some((
                    &profile,
                    &[
                        ("dustinwin:ads:list".into(), "REJECT".into()),
                        ("dustinwin:cn:list".into(), "DIRECT".into()),
                    ],
                )),
            )
            .unwrap();
        assert_eq!(result.imported.len(), 2);
        let catalog = session.rule_set_catalog().unwrap();
        let bindings = catalog.view(&profile).bindings;
        assert_eq!(bindings.len(), 3);
        assert_eq!(bindings[0].set_id, custom_id);
        assert_eq!(bindings[1].target, "REJECT");
        assert_eq!(bindings[2].target, "DIRECT");

        // Re-applying with unchanged sets should preserve bindings and update timestamp.
        let generation = catalog.generation;
        let ads_id = result.imported[0];
        let cn_id = result.imported[1];
        let reused = session
            .import_rule_set_batch(
                generation,
                &[],
                &[ads_id, cn_id],
                &[ads_id, cn_id],
                Some((
                    &profile,
                    &[
                        ("dustinwin:ads:list".into(), "Proxy".into()),
                        ("dustinwin:cn:list".into(), "DIRECT".into()),
                    ],
                )),
            )
            .unwrap();
        assert_eq!(reused.skipped_unchanged, 2);
        let catalog = session.rule_set_catalog().unwrap();
        assert_eq!(catalog.view(&profile).bindings[1].target, "Proxy");

        session
            .record_rule_set_batch_status(catalog.generation, &[ads_id], &[cn_id])
            .unwrap();
        let catalog = session.rule_set_catalog().unwrap();
        assert!(catalog.status[&ads_id].last_error.is_none());
        assert!(catalog.status[&cn_id].last_error.is_some());
    }
}
