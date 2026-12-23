use super::*;
use crate::config::{PROFILE_LIMIT, Profile, encode_profiles};
use crate::profile_transaction::Transaction;

/// Merge portable data with the receiving device's configuration. Preparing a
/// plan neither writes store files nor chooses a new active profile.
pub struct RestorePlan {
    pub profiles: Vec<Profile>,
    pub settings: Settings,
    pub sources: BTreeMap<String, String>,
    pub global_override: Option<String>,
    pub profiles_to_add: usize,
    pub profiles_to_update: usize,
    pub renamed: Vec<String>,
}

impl RestorePlan {
    pub fn new(
        snapshot: PortableSnapshot,
        scope: RestoreScope,
        settings: &Settings,
        profiles: &[Profile],
        now: u64,
    ) -> Result<Self> {
        settings.require_mutable()?;
        ensure!(
            snapshot.profiles.len()
                + 1
                + usize::from(snapshot.global_override.is_some())
                + snapshot
                    .profiles
                    .iter()
                    .filter(|p| p.rules.is_some())
                    .count()
                <= MAX_ENTRIES,
            ENTRY_LIMIT
        );
        let mut ids = BTreeSet::new();
        for profile in &snapshot.profiles {
            validate_identity(&profile.profile_id, &profile.name, &mut ids)?;
            ensure!(
                profile.source_yaml.len() <= PROFILE_LIMIT,
                "备份订阅超过 10 MiB 限制"
            );
            if let Some(rules) = &profile.rules {
                validate_rules(rules)?;
            }
            ensure!(
                profile.remote_url.as_ref().is_none_or(is_remote_url),
                "备份订阅仅支持 HTTP 或 HTTPS 更新地址"
            );
        }

        let mut plan = Self {
            profiles: profiles.to_vec(),
            settings: settings.clone(),
            sources: BTreeMap::new(),
            global_override: None,
            profiles_to_add: 0,
            profiles_to_update: 0,
            renamed: Vec::new(),
        };
        if scope == RestoreScope::PortableSettingsAndProfiles {
            if let Some(settings) = snapshot.settings {
                settings.validate()?;
                settings.apply_to(&mut plan.settings);
                plan.settings.normalize();
            }
            if let Some(text) = snapshot.global_override {
                overrides::GlobalOverride::parse(&text)
                    .map_err(|_| anyhow!("备份中的全局覆写无效或超过 128 KiB 限制"))?;
                plan.global_override = Some(text);
            }
        }
        let mut positions = BTreeMap::new();
        let mut names = BTreeSet::new();
        for (index, profile) in profiles.iter().enumerate() {
            if let Ok(id) = Uuid::parse_str(&profile.id)
                && ids.contains(&id)
            {
                ensure!(!profile.is_default(), "备份不能替换默认直连配置");
                let canonical = id.to_string();
                ensure!(profile.id == canonical, "本机订阅 ID 格式与备份不一致");
                ensure!(
                    positions.insert(canonical, index).is_none(),
                    "本机订阅 ID 重复"
                );
            } else {
                names.insert(profile.name.clone());
            }
        }
        let mut incoming = snapshot.profiles;
        incoming.sort_by_key(|item| match positions.get(&item.profile_id) {
            Some(&index) if profiles[index].name == item.name => 0,
            Some(_) => 1,
            None => 2,
        });
        // Claim exact names together so updates can swap names and a suffix
        // cannot take another subscription's requested name.
        let mut exact_names: Vec<_> = incoming
            .iter()
            .map(|item| names.insert(item.name.clone()).then(|| item.name.clone()))
            .collect();
        for (item, name) in incoming.iter().zip(&mut exact_names) {
            if name.is_none()
                && let Some(previous_name) = positions
                    .get(&item.profile_id)
                    .map(|&index| &profiles[index].name)
                && is_conflict_name(previous_name, &item.name)
                && names.insert(previous_name.clone())
            {
                *name = Some(previous_name.clone());
            }
        }
        let mut next_suffix: BTreeMap<String, usize> = BTreeMap::new();
        for (item, assigned_name) in incoming.into_iter().zip(exact_names) {
            let id = item.profile_id;
            let position = positions.get(&id).copied();
            let previous = position.map(|index| &plan.profiles[index]);
            let name = assigned_name.unwrap_or_else(|| {
                let next = next_suffix.entry(item.name.clone()).or_insert(2);
                let (suffix, unique) = (*next..)
                    .map(|suffix| (suffix, format!("{} ({suffix})", item.name)))
                    .find(|(_, name)| !names.contains(name))
                    .expect("finite set of subscription names");
                *next = suffix + 1;
                names.insert(unique.clone());
                unique
            });
            if name != item.name && previous.is_none_or(|profile| profile.name != name) {
                // Limit preview text independently of the saved label.
                let mut display: String = name
                    .chars()
                    .filter(|ch| !ch.is_control())
                    .take(240)
                    .collect();
                if display.len() < name.len() {
                    display.push('…');
                }
                plan.renamed.push(display);
            }
            let age_secret_key = previous
                .filter(|profile| {
                    item.remote_url.as_ref().is_some_and(|incoming| {
                        Url::parse(&profile.source).is_ok_and(|current| current == *incoming)
                    })
                })
                .and_then(|profile| profile.age_secret_key.clone());
            let source = item.remote_url.map_or_else(
                || {
                    previous
                        .filter(|profile| profile.is_local())
                        .map_or_else(String::new, |profile| profile.source.clone())
                },
                Into::into,
            );
            let profile = Profile {
                id: id.clone(),
                name,
                usage: previous
                    .filter(|profile| profile.source == source)
                    .and_then(|profile| profile.usage.clone()),
                source,
                updated: now,
                builtin: false,
                age_secret_key,
            };
            if let Some(index) = position {
                plan.profiles[index] = profile;
                plan.profiles_to_update += 1;
            } else {
                plan.profiles.push(profile);
                plan.profiles_to_add += 1;
            }
            plan.sources.insert(id.clone(), item.source_yaml);
            if let Some(rules) = item.rules {
                plan.settings.rule_profiles.insert(id, rules.into());
            } else if plan.settings.rule_overrides.enabled.contains(&true) {
                // An archive without rules must not inherit legacy global shortcuts.
                plan.settings
                    .rule_profiles
                    .insert(id, ProfileRules::default().into());
            } else {
                plan.settings.rule_profiles.remove(&id);
            }
        }
        plan.settings
            .validate()
            .map_err(|_| anyhow!("备份设置无效"))?;
        Ok(plan)
    }

    pub fn affects_profile(&self, current: &Settings, profile: &Profile) -> bool {
        self.sources.contains_key(&profile.id)
            || (!profile.is_default()
                && self.global_override.is_some()
                && current.global_override_enabled)
            || self.settings.ipv6 != current.ipv6
            || self.settings.udp != current.udp
            || self.settings.dns_override != current.dns_override
            || self.settings.dns_mode != current.dns_mode
            || self.settings.dns_anti_pollution != current.dns_anti_pollution
            || self.settings.fake_ip != current.fake_ip
            || self.settings.fake_ip_exclude_cn != current.fake_ip_exclude_cn
            || self.settings.fake_ip_exclude_private != current.fake_ip_exclude_private
            || self.settings.fake_ip_exclusions != current.fake_ip_exclusions
            || self.settings.fake_ip_disabled_defaults != current.fake_ip_disabled_defaults
            || self.settings.fake_ip_filter_preset != current.fake_ip_filter_preset
            || self.settings.auto_switch_policy != current.auto_switch_policy
            || self.settings.group_auto_switch_policies != current.group_auto_switch_policies
            || self.settings.log_level != current.log_level
            || self.settings.traffic_stats_enabled != current.traffic_stats_enabled
            || self.settings.traffic_stats_record_hosts != current.traffic_stats_record_hosts
            || self.settings.traffic_stats_record_apps != current.traffic_stats_record_apps
            || self.settings.browser_site_rules != current.browser_site_rules
            || self.settings.routing_pipeline_order != current.routing_pipeline_order
            || self.settings.desktop_application_proxy_mode
                != current.desktop_application_proxy_mode
    }

    pub fn has_changes(&self, current: &Settings) -> bool {
        !self.sources.is_empty() || self.settings != *current || self.global_override.is_some()
    }

    /// Hosts may stage their generated runtime configuration in the same transaction.
    pub fn stage(&self, store: &Store, current: &Settings) -> Result<Transaction> {
        let mut transaction = Transaction::new_restore(&store.root)?;
        for (id, source) in &self.sources {
            transaction.stage(&store.profile_path(id)?, source.as_bytes())?;
        }
        if !self.sources.is_empty() {
            transaction.stage(
                &store.root.join("profiles.json"),
                &encode_profiles(&self.profiles)?,
            )?;
        }
        if self.settings != *current {
            transaction.stage(
                &store.root.join("settings.json"),
                &serde_json::to_vec_pretty(&self.settings)?,
            )?;
        }
        if let Some(text) = &self.global_override {
            transaction.stage(&store.root.join(GLOBAL_OVERRIDE), text.as_bytes())?;
        }
        Ok(transaction)
    }
}

fn is_conflict_name(previous: &str, desired: &str) -> bool {
    previous
        .strip_prefix(desired)
        .and_then(|suffix| suffix.strip_prefix(" ("))
        .and_then(|suffix| suffix.strip_suffix(')'))
        .is_some_and(|suffix| {
            !suffix.starts_with('0')
                && suffix.bytes().all(|byte| byte.is_ascii_digit())
                && suffix.parse::<usize>().is_ok_and(|number| number >= 2)
        })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn backup_keeps_matching_local_age_keys_and_excludes_them_from_the_archive() {
        use crate::subscription::AgeSecretKey;
        use age::secrecy::ExposeSecret;

        let directory = tempfile::tempdir().unwrap();
        let store = Store::at(directory.path().to_owned()).unwrap();
        let settings = Settings::default();
        let private = age::x25519::Identity::generate().to_string();
        let key = AgeSecretKey::parse(private.expose_secret()).unwrap();
        let profiles = ["same", "different", "untouched"].map(|name| Profile {
            id: Uuid::new_v4().to_string(),
            name: name.into(),
            source: format!("HTTPS://example.invalid:443/{name}"),
            updated: 0,
            usage: None,
            builtin: false,
            age_secret_key: Some(key.clone()),
        });
        store.save_profiles(&profiles).unwrap();
        for profile in &profiles {
            fs::write(store.profile_path(&profile.id).unwrap(), "proxies: []\n").unwrap();
        }
        let mut snapshot = PortableSnapshot::from_store(&store, &settings).unwrap();
        let mut archive = std::io::Cursor::new(Vec::new());
        write_zip(&mut archive, &snapshot).unwrap();
        let mut zip = zip::ZipArchive::new(archive).unwrap();
        for index in 0..zip.len() {
            let mut contents = String::new();
            zip.by_index(index)
                .unwrap()
                .read_to_string(&mut contents)
                .unwrap();
            assert!(!contents.contains("age_secret_key"));
            assert!(!contents.contains(private.expose_secret()));
        }

        snapshot.profiles.retain(|p| p.profile_id != profiles[2].id);
        snapshot
            .profiles
            .iter_mut()
            .find(|p| p.profile_id == profiles[1].id)
            .unwrap()
            .remote_url = Some(Url::parse("https://example.invalid/changed").unwrap());
        let added_id = Uuid::new_v4().to_string();
        snapshot.profiles.push(PortableProfile {
            profile_id: added_id.clone(),
            name: "added".into(),
            remote_url: Some(Url::parse("https://example.invalid/added").unwrap()),
            source_yaml: "proxies: []\n".into(),
            rules: None,
        });
        let plan = RestorePlan::new(
            snapshot,
            RestoreScope::ProfilesOnly,
            &settings,
            &profiles,
            1,
        )
        .unwrap();
        let mut transaction = plan.stage(&store, &settings).unwrap();
        transaction.prepare().unwrap();
        transaction.commit().unwrap();

        let restored = store.profiles().unwrap();
        for (id, expected) in [
            (&profiles[0].id, Some(&key)),
            (&profiles[1].id, None),
            (&profiles[2].id, Some(&key)),
            (&added_id, None),
        ] {
            let profile = restored.iter().find(|profile| &profile.id == id).unwrap();
            assert_eq!(
                profile.age_secret_key.as_ref(),
                expected,
                "{}",
                profile.name
            );
        }
    }

    #[test]
    fn backup_restore_keeps_receiving_local_paths_and_uses_snapshot_for_other_sources() {
        let mut profiles: Vec<_> = ["saved/local.yaml", "https://sender.example.test/profile"]
            .into_iter()
            .map(|source| Profile {
                id: Uuid::new_v4().to_string(),
                name: source.into(),
                source: source.into(),
                updated: 0,
                usage: None,
                builtin: false,
                age_secret_key: None,
            })
            .collect();
        let mut snapshot = PortableSnapshot {
            profiles: profiles
                .iter()
                .map(|profile| PortableProfile {
                    profile_id: profile.id.clone(),
                    name: profile.name.clone(),
                    remote_url: None,
                    source_yaml: "proxies: []\n".into(),
                    rules: None,
                })
                .collect(),
            settings: None,
            global_override: None,
        };
        snapshot.profiles.push(PortableProfile {
            profile_id: Uuid::new_v4().to_string(),
            name: "new snapshot".into(),
            remote_url: None,
            source_yaml: "proxies: []\n".into(),
            rules: None,
        });
        let restore = RestorePlan::new(
            snapshot,
            RestoreScope::ProfilesOnly,
            &Settings::default(),
            &profiles,
            1,
        )
        .unwrap();
        profiles[1].source.clear();
        for (restored, previous) in restore.profiles.iter().zip(&profiles) {
            assert_eq!(restored.source, previous.source);
        }
        assert!(restore.profiles[2].source.is_empty());
    }

    #[test]
    fn backup_restore_swaps_existing_names_once_and_preserves_untouched_collisions() {
        let receiving: Vec<_> = ["first", "second", "reserved"]
            .into_iter()
            .map(|name| Profile {
                id: Uuid::new_v4().to_string(),
                name: name.into(),
                source: String::new(),
                updated: 0,
                usage: None,
                builtin: false,
                age_secret_key: None,
            })
            .collect();
        let incoming = |id, name: &str| PortableProfile {
            profile_id: id,
            name: name.into(),
            remote_url: None,
            source_yaml: "proxies: []\n".into(),
            rules: None,
        };
        let snapshot = PortableSnapshot {
            profiles: vec![
                incoming(Uuid::new_v4().to_string(), "first"),
                incoming(receiving[0].id.clone(), "second"),
                incoming(receiving[1].id.clone(), "first"),
                incoming(Uuid::new_v4().to_string(), "reserved"),
            ],
            settings: None,
            global_override: None,
        };
        let first = RestorePlan::new(
            snapshot.clone(),
            RestoreScope::ProfilesOnly,
            &Settings::default(),
            &receiving,
            1,
        )
        .unwrap();
        let names = |plan: &RestorePlan| {
            plan.profiles
                .iter()
                .map(|profile| profile.name.clone())
                .collect::<Vec<_>>()
        };
        assert_eq!(
            names(&first),
            ["second", "first", "reserved", "first (2)", "reserved (2)"]
        );
        assert_eq!(first.renamed, ["first (2)", "reserved (2)"]);
        let again = RestorePlan::new(
            snapshot,
            RestoreScope::ProfilesOnly,
            &first.settings,
            &first.profiles,
            2,
        )
        .unwrap();
        assert_eq!(names(&first), names(&again));
        assert!(again.renamed.is_empty());
    }

    #[test]
    fn backup_restore_plan_preserves_device_fields_and_blocks_legacy_shortcuts() {
        let id = Uuid::new_v4().to_string();
        let mut settings = Settings {
            active_profile: Some(id.clone()),
            controller_port: 32144,
            secret: "local-controller-fixture".into(),
            global_override_enabled: true,
            ..Settings::default()
        };
        settings.rule_overrides.enabled[0] = true;
        let mut previous_rules = ProfileRules::default();
        previous_rules.enabled[1] = true;
        settings
            .rule_profiles
            .insert(id.clone(), previous_rules.into());
        let profile = Profile {
            id: id.clone(),
            name: "restore fixture".into(),
            source: String::new(),
            updated: 1,
            usage: None,
            builtin: false,
            age_secret_key: None,
        };
        let mut portable = PortableSettings::from(&settings);
        portable.text_scale = 130;
        let snapshot = PortableSnapshot {
            profiles: vec![PortableProfile {
                profile_id: id.clone(),
                name: profile.name.clone(),
                remote_url: None,
                source_yaml: "proxies: []\n".into(),
                rules: None,
            }],
            settings: Some(portable),
            global_override: Some("prepend-rules: ['DOMAIN,backup.test,DIRECT']\n".into()),
        };
        let subscriptions = RestorePlan::new(
            snapshot.clone(),
            RestoreScope::ProfilesOnly,
            &settings,
            std::slice::from_ref(&profile),
            2,
        )
        .unwrap();
        assert_eq!(subscriptions.settings.text_scale, settings.text_scale);
        assert!(subscriptions.global_override.is_none());
        assert_eq!(
            subscriptions.settings.rule_profiles[&id].enabled,
            [false; 5]
        );
        let all = RestorePlan::new(
            snapshot.clone(),
            RestoreScope::PortableSettingsAndProfiles,
            &settings,
            std::slice::from_ref(&profile),
            2,
        )
        .unwrap();
        assert_eq!(all.settings.text_scale, 130);
        assert_eq!(all.settings.active_profile, settings.active_profile);
        assert_eq!(all.settings.secret, settings.secret);
        assert_eq!(all.settings.controller_port, 32144);
        assert!(all.settings.global_override_enabled);
        assert_eq!(all.global_override, snapshot.global_override);
        let builtin = Profile {
            builtin: true,
            age_secret_key: None,
            ..profile
        };
        assert!(
            RestorePlan::new(
                snapshot,
                RestoreScope::ProfilesOnly,
                &settings,
                &[builtin],
                2
            )
            .is_err()
        );
    }
}
