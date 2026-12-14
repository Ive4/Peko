//! Desktop bundle discovery and core executable validation.
use anyhow::{Context, Result, bail};
pub use peko_client_core::geodata::{
    GEO_FILES, GeoFile, GeoManifest, GeoSource, MANIFEST, atomic_copy, begin_install, commit,
    commit_with_warnings, hash_file, record_install, recover, recover_with_warnings, verify_geo,
};
use std::path::{Path, PathBuf};

pub(crate) const CORE_EXECUTABLE: &str = if cfg!(windows) { "meow.exe" } else { "meow" };

pub async fn download_geo(
    destination: &Path,
    port: Option<crate::network::DownloadPorts>,
) -> Result<GeoManifest> {
    download_geo_for(GeoSource::MetaCubeX, destination, port).await
}

pub async fn download_geo_for(
    source: GeoSource,
    destination: &Path,
    port: Option<crate::network::DownloadPorts>,
) -> Result<GeoManifest> {
    peko_client_core::geodata::download_geo_for(
        source,
        destination,
        &crate::network::available_routes(port, "https"),
    )
    .await
}

pub fn discover() -> Result<PathBuf> {
    let exe = std::env::current_exe()?;
    #[cfg(target_os = "macos")]
    let exe = exe.canonicalize()?;
    let sibling = exe.parent().context("无法定位应用目录")?.join("resources");
    if sibling.is_dir() {
        return Ok(sibling);
    }
    #[cfg(target_os = "macos")]
    if let Some(contents) = exe.parent().and_then(Path::parent) {
        let resources = contents.join("Resources/resources");
        if contents.file_name().is_some_and(|name| name == "Contents") && resources.is_dir() {
            return Ok(resources);
        }
    }
    #[cfg(debug_assertions)]
    {
        let development =
            Path::new(env!("CARGO_MANIFEST_DIR"))
                .join("../..")
                .join(if cfg!(windows) {
                    if cfg!(target_arch = "aarch64") {
                        "bundle/windows-arm64/resources".to_owned()
                    } else {
                        "bundle/resources".to_owned()
                    }
                } else {
                    format!(
                        "bundle/{}-{}/resources",
                        if cfg!(target_os = "macos") {
                            "macos"
                        } else {
                            "linux"
                        },
                        if cfg!(target_arch = "aarch64") {
                            "arm64"
                        } else {
                            "x64"
                        }
                    )
                });
        if development.is_dir() {
            return Ok(development);
        }
    }
    bail!(
        "安装资源不完整：程序 {} 未找到资源目录 {}；请从完整安装目录运行，或用 --resources PATH 指定资源目录",
        exe.display(),
        sibling.display()
    )
}

pub fn core_path(resources: &Path) -> Result<PathBuf> {
    if resources.join(".meow-update").exists() {
        bail!("Meow 内核更新尚未完成，请检查安装资源");
    }
    let path = resources.join(CORE_EXECUTABLE);
    let path = std::fs::canonicalize(path).context("安装包内核缺失，请重新安装")?;
    if !path.is_file() {
        bail!("安装包内核不是有效文件");
    }
    Ok(path)
}

pub fn seed(resources: &Path, runtime: &Path, allow_upgrade: bool) -> Result<GeoManifest> {
    core_path(resources)?;
    peko_client_core::geodata::seed(resources, runtime, allow_upgrade)
}

pub fn seed_with_warnings(
    resources: &Path,
    runtime: &Path,
    allow_upgrade: bool,
) -> Result<(GeoManifest, Vec<String>)> {
    core_path(resources)?;
    peko_client_core::geodata::seed_with_warnings(resources, runtime, allow_upgrade)
}
