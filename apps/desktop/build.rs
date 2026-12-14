use std::{env, fs, path::PathBuf, process::Command};

#[path = "../../crates/client-core/build_version.rs"]
mod build_version;
#[path = "../../translations/compile_catalog.rs"]
mod compile_catalog;

fn main() {
    let out = PathBuf::from(env::var_os("OUT_DIR").expect("OUT_DIR"));
    compile_catalog::compile(
        std::path::Path::new("../../translations"),
        "desktop/rust",
        &out.join("messages.rs"),
    );
    println!("cargo:rerun-if-changed=../../resources/icons/app.ico");
    println!("cargo:rerun-if-env-changed=WINDRES");
    let version = build_version::resolve();
    let parsed = semver::Version::parse(&version).expect("Build version must be valid SemVer");
    assert!(
        [parsed.major, parsed.minor, parsed.patch]
            .into_iter()
            .all(|part| part <= u16::MAX.into()),
        "Windows version components must fit in 16 bits"
    );
    println!("cargo:rustc-env=PEKO_APP_VERSION={version}");
    if env::var("CARGO_CFG_TARGET_OS").as_deref() != Ok("windows") {
        return;
    }
    assert_eq!(
        env::var("CARGO_CFG_TARGET_ENV").as_deref(),
        Ok("gnu"),
        "Build the Windows desktop with a GNU Rust toolchain"
    );
    assert_eq!(
        env::var("CARGO_CFG_TARGET_ABI").as_deref(),
        Ok("llvm"),
        "Build the Windows desktop with the LLVM-MinGW (gnullvm) Rust toolchain"
    );
    let root = PathBuf::from(env::var_os("CARGO_MANIFEST_DIR").unwrap());
    let numeric = format!("{},{},{},0", parsed.major, parsed.minor, parsed.patch);
    let icon = root
        .join("../../resources/icons/app.ico")
        .display()
        .to_string()
        .replace('\\', "/");
    let source = out.join("app.rc");
    fs::write(
        &source,
        format!(
            r#"
1 ICON "{icon}"
1 VERSIONINFO
FILEVERSION {numeric}
PRODUCTVERSION {numeric}
FILEOS 0x40004
FILETYPE 1
BEGIN
 BLOCK "StringFileInfo"
 BEGIN
  BLOCK "040904B0"
  BEGIN
   VALUE "CompanyName", "Peko contributors\0"
   VALUE "FileDescription", "Peko\0"
   VALUE "FileVersion", "{version}\0"
   VALUE "ProductName", "Peko\0"
   VALUE "ProductVersion", "{version}\0"
   VALUE "OriginalFilename", "peko.exe\0"
  END
 END
 BLOCK "VarFileInfo"
 BEGIN
  VALUE "Translation", 0x0409, 1200
 END
END
"#
        ),
    )
    .unwrap();
    let resource = out.join("app.o");
    let compiler = env::var_os("WINDRES").unwrap_or_else(|| "windres".into());
    let status = Command::new(compiler)
        .args(["--output-format=coff", "--input"])
        .arg(&source)
        .arg("--output")
        .arg(&resource)
        .status()
        .expect("MinGW resource compiler unavailable. Add windres to PATH");
    assert!(status.success(), "Windows icon resource compilation failed");
    println!("cargo:rustc-link-arg-bin=peko={}", resource.display());
}
