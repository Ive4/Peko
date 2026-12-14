pub fn resolve() -> String {
    println!("cargo:rerun-if-env-changed=PEKO_BUILD_VERSION");
    println!("cargo:rerun-if-changed=fork-revision.txt");
    if let Ok(version) = std::env::var("PEKO_BUILD_VERSION") {
        return version;
    }

    let base = std::env::var("CARGO_PKG_VERSION").expect("cargo sets CARGO_PKG_VERSION");
    if base.contains('-') {
        assert!(
            !base.contains('+'),
            "Cargo workspace version must not include build metadata"
        );
        return base;
    }
    assert!(
        !base.contains('+'),
        "Cargo workspace version must not include build metadata"
    );
    let revision_path = std::path::Path::new("fork-revision.txt");
    if !revision_path.is_file() {
        return base;
    }
    let revision =
        std::fs::read_to_string(revision_path).expect("fork-revision.txt must be readable UTF-8");
    let revision = revision.trim();
    assert!(
        revision == "0"
            || (!revision.is_empty()
                && !revision.starts_with('0')
                && revision.bytes().all(|byte| byte.is_ascii_digit())),
        "fork-revision.txt must contain a non-negative decimal revision without leading zeros"
    );
    format!("{base}-f{revision}")
}

#[allow(dead_code)]
pub fn resolve_meow() -> String {
    println!("cargo:rerun-if-env-changed=PEKO_MEOW_VERSION");
    println!("cargo:rerun-if-changed=../../.github/build-versions.json");
    if let Ok(version) = std::env::var("PEKO_MEOW_VERSION") {
        let version = version.trim();
        assert!(!version.is_empty(), "PEKO_MEOW_VERSION must not be empty");
        return version.to_owned();
    }

    let versions: serde_json::Value =
        serde_json::from_str(include_str!("../../.github/build-versions.json"))
            .expect("build-versions.json must be valid JSON");
    let version = versions["upstream"]["meow"]["version"]
        .as_str()
        .expect("build-versions.json must declare upstream.meow.version")
        .trim();
    assert!(
        !version.is_empty(),
        "upstream.meow.version must not be empty"
    );
    version.to_owned()
}
