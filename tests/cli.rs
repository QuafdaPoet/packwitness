use std::{
    fs::{self, File},
    io::{self, Write},
    path::{Path, PathBuf},
    process::{Command, Output},
    sync::atomic::{AtomicUsize, Ordering},
};

static RUN: AtomicUsize = AtomicUsize::new(0);

struct TempDir(PathBuf);
impl TempDir {
    fn new() -> Self {
        loop {
            let n = RUN.fetch_add(1, Ordering::Relaxed);
            let path =
                std::env::temp_dir().join(format!("packwitness-test-{}-{n}", std::process::id()));
            match fs::create_dir(&path) {
                Ok(()) => return Self(path),
                Err(e) if e.kind() == io::ErrorKind::AlreadyExists => continue,
                Err(e) => panic!("cannot create test dir: {e}"),
            }
        }
    }
}
impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

const EXE: &str = env!("CARGO_BIN_EXE_packwitness");
const HEADER: &str = "asset\tmember\tformat\tarchitecture\n";
fn format() -> &'static str {
    if cfg!(windows) {
        "pe"
    } else if cfg!(target_os = "macos") {
        "mach-o"
    } else {
        "elf"
    }
}

fn check(path: &Path, rows: &str) -> Output {
    let manifest = path.join("manifest.tsv");
    fs::write(&manifest, format!("{HEADER}{rows}")).unwrap();
    Command::new(EXE)
        .arg("check")
        .arg(manifest)
        .arg(path)
        .output()
        .unwrap()
}

fn zip(path: &Path, name: &str) {
    let mut zip = zip::ZipWriter::new(File::create(path).unwrap());
    zip.start_file(
        name,
        zip::write::SimpleFileOptions::default()
            .compression_method(zip::CompressionMethod::Deflated),
    )
    .unwrap();
    io::copy(&mut File::open(EXE).unwrap(), &mut zip).unwrap();
    zip.finish().unwrap();
}

fn targz(path: &Path, name: &str) {
    let encoder =
        flate2::write::GzEncoder::new(File::create(path).unwrap(), flate2::Compression::fast());
    let mut tar = tar::Builder::new(encoder);
    let mut file = File::open(EXE).unwrap();
    let mut header = tar::Header::new_ustar();
    header.set_size(file.metadata().unwrap().len());
    header.set_mode(0o755);
    header.set_cksum();
    tar.append_data(&mut header, name, &mut file).unwrap();
    tar.into_inner().unwrap().finish().unwrap();
}

#[test]
fn checks_its_own_binary_in_all_supported_packagings() {
    let dir = TempDir::new();
    fs::copy(EXE, dir.0.join("raw.bin")).unwrap();
    zip(&dir.0.join("release.zip"), "bin/app");
    targz(&dir.0.join("release.tar.gz"), "bin/app");
    let fmt = format();
    let arch = std::env::consts::ARCH;
    let output = check(
        &dir.0,
        &format!(
            "raw.bin\t-\t{fmt}\t{arch}\nrelease.zip\tbin/app\t{fmt}\t{arch}\nrelease.tar.gz\tbin/app\t{fmt}\t{arch}\n"
        ),
    );
    assert!(output.status.success(), "{output:?}");
    assert!(
        String::from_utf8(output.stdout)
            .unwrap()
            .contains("3/3 rules matched")
    );
}

#[test]
fn catches_wrong_architecture_inside_correctly_named_zip() {
    let dir = TempDir::new();
    let other = if std::env::consts::ARCH == "x86_64" {
        "aarch64"
    } else {
        "x86_64"
    };
    let archive = format!("release-{other}.zip");
    zip(&dir.0.join(&archive), "app");
    let output = check(&dir.0, &format!("{archive}\tapp\t{}\t{other}\n", format()));
    assert_eq!(output.status.code(), Some(1));
    let error = String::from_utf8(output.stderr).unwrap();
    assert!(
        error.contains("detected") && error.contains(std::env::consts::ARCH),
        "{error}"
    );
}

#[test]
fn missing_asset_and_member_do_not_pass() {
    let dir = TempDir::new();
    zip(&dir.0.join("release.zip"), "app");
    let output = check(
        &dir.0,
        "missing.exe\t-\tpe\tx86_64\nrelease.zip\tother\tpe\tx86_64\n",
    );
    assert_eq!(output.status.code(), Some(1));
    let error = String::from_utf8(output.stderr).unwrap();
    assert!(error.contains("missing.exe") && error.contains("other"));
}

#[test]
fn invalid_contract_is_not_an_asset_failure() {
    let dir = TempDir::new();
    let output = check(&dir.0, "asset.zip\t../outside\telf\tx86_64\n");
    assert_eq!(output.status.code(), Some(2));
    assert!(
        String::from_utf8(output.stderr)
            .unwrap()
            .contains("Invalid manifest")
    );
}

#[test]
fn rejects_truncated_file() {
    let dir = TempDir::new();
    File::create(dir.0.join("truncated.exe"))
        .unwrap()
        .write_all(b"MZ")
        .unwrap();
    assert_eq!(
        check(&dir.0, "truncated.exe\t-\tpe\tx86_64\n")
            .status
            .code(),
        Some(1)
    );
}
