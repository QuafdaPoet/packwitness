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

fn json_check(path: &Path, rows: &str) -> Output {
    let manifest = path.join("manifest.tsv");
    fs::write(&manifest, format!("{HEADER}{rows}")).unwrap();
    Command::new(EXE)
        .args(["check", "--json"])
        .arg(manifest)
        .arg(path)
        .output()
        .unwrap()
}

fn assert_json(output: &Output, code: u8, outcome: &str) -> serde_json::Value {
    assert_eq!(output.status.code(), Some(i32::from(code)), "{output:?}");
    assert!(output.stderr.is_empty(), "{output:?}");
    // from_slice rejects any second document or non-whitespace after the first.
    let report: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(report["schema_version"], 1);
    assert_eq!(report["outcome"], outcome);
    assert_eq!(
        output.stdout.iter().filter(|&&byte| byte == b'\n').count(),
        1
    );
    report
}

#[test]
fn json_success_contains_the_typed_header_and_summary() {
    let dir = TempDir::new();
    fs::copy(EXE, dir.0.join("raw.bin")).unwrap();
    let fmt = format();
    let arch = std::env::consts::ARCH;
    let output = json_check(&dir.0, &format!("raw.bin\t-\t{fmt}\t{arch}\n"));
    assert_eq!(
        assert_json(&output, 0, "pass"),
        serde_json::json!({
            "schema_version": 1,
            "outcome": "pass",
            "summary": { "total": 1, "passed": 1, "failed": 0 },
            "results": [{
                "asset": "raw.bin", "member": null, "status": "pass",
                "expected": { "format": fmt, "architecture": arch },
                "actual": { "format": fmt, "architectures": [arch] }, "error": null,
            }],
            "error": null,
        })
    );
}

#[test]
fn json_failures_keep_row_order_and_distinguish_missing_from_mismatch() {
    let dir = TempDir::new();
    zip(&dir.0.join("release.zip"), "bin/app");
    let fmt = format();
    let arch = std::env::consts::ARCH;
    let other = if arch == "x86_64" {
        "aarch64"
    } else {
        "x86_64"
    };
    let rows = format!(
        "release.zip\tbin/app\t{fmt}\t{other}\nmissing.exe\t-\tpe\tx86_64\nrelease.zip\tother\t{fmt}\t{arch}\n"
    );
    let report = assert_json(&json_check(&dir.0, &rows), 1, "fail");
    assert_eq!(
        report["summary"],
        serde_json::json!({"total":3,"passed":0,"failed":3})
    );
    assert_eq!(report["results"][0]["member"], "bin/app");
    assert_eq!(report["results"][0]["expected"]["architecture"], other);
    assert_eq!(report["results"][0]["actual"]["architectures"][0], arch);
    assert_eq!(report["results"][0]["error"]["code"], "header_mismatch");
    assert_eq!(report["results"][1]["asset"], "missing.exe");
    assert!(report["results"][1]["actual"].is_null());
    assert_eq!(report["results"][1]["error"]["code"], "asset_not_found");
    assert_eq!(report["results"][2]["error"]["code"], "inspection_failed");
    assert!(report["error"].is_null());
}

#[test]
fn json_usage_and_manifest_errors_have_no_rule_results() {
    let output = Command::new(EXE)
        .args(["check", "--json"])
        .output()
        .unwrap();
    let report = assert_json(&output, 2, "error");
    assert_eq!(report["error"]["code"], "invalid_invocation");
    assert_eq!(report["summary"]["total"], 0);
    assert_eq!(report["results"], serde_json::json!([]));

    let dir = TempDir::new();
    let output = json_check(&dir.0, "asset.zip\t../outside\telf\tx86_64\n");
    let report = assert_json(&output, 2, "error");
    assert_eq!(report["error"]["code"], "invalid_manifest");

    let manifest = dir.0.join("manifest.tsv");
    fs::write(&manifest, format!("{HEADER}asset\t-\telf\tx86_64\n")).unwrap();
    let output = Command::new(EXE)
        .arg("check")
        .arg(manifest)
        .arg(dir.0.join("missing"))
        .arg("--json")
        .output()
        .unwrap();
    let report = assert_json(&output, 2, "error");
    assert_eq!(report["error"]["code"], "invalid_asset_directory");
}

#[test]
fn requires_exact_universal_set_for_raw_zip_and_tar() {
    let dir = TempDir::new();
    let mut payload = vec![0u8; 296];
    payload[..8].copy_from_slice(b"\xca\xfe\xba\xbe\0\0\0\x02");
    for (i, cpu, offset) in [(0, 0x0100_0007_u32, 128_usize), (1, 0x0100_000c, 256)] {
        let record = 8 + i * 20;
        payload[record..record + 4].copy_from_slice(&cpu.to_be_bytes());
        payload[record + 8..record + 12].copy_from_slice(&(offset as u32).to_be_bytes());
        payload[record + 15] = 40;
        payload[record + 19] = 7;
        payload[offset..offset + 4].copy_from_slice(&[0xcf, 0xfa, 0xed, 0xfe]);
        payload[offset + 4..offset + 8].copy_from_slice(&cpu.to_le_bytes());
        for (at, value) in [(12, 2), (16, 1), (20, 8), (32, 1), (36, 8)] {
            payload[offset + at] = value;
        }
    }

    fs::write(dir.0.join("both"), &payload).unwrap();
    let mut zip = zip::ZipWriter::new(File::create(dir.0.join("both.zip")).unwrap());
    zip.start_file(
        "tool",
        zip::write::SimpleFileOptions::default()
            .compression_method(zip::CompressionMethod::Deflated),
    )
    .unwrap();
    zip.write_all(&payload).unwrap();
    zip.finish().unwrap();
    let encoder = flate2::write::GzEncoder::new(
        File::create(dir.0.join("both.tar.gz")).unwrap(),
        flate2::Compression::fast(),
    );
    let mut tar = tar::Builder::new(encoder);
    let mut header = tar::Header::new_ustar();
    header.set_size(payload.len() as u64);
    header.set_mode(0o755);
    header.set_cksum();
    tar.append_data(&mut header, "tool", payload.as_slice())
        .unwrap();
    tar.into_inner().unwrap().finish().unwrap();

    let output = check(
        &dir.0,
        "both\t-\tmach-o\tx86_64+aarch64\nboth.zip\ttool\tmach-o\tx86_64+aarch64\nboth.tar.gz\ttool\tmach-o\tx86_64+aarch64\n",
    );
    assert!(output.status.success(), "{output:?}");
    assert_eq!(
        check(&dir.0, "both\t-\tmach-o\taarch64\n").status.code(),
        Some(1)
    );
    fs::write(dir.0.join("thin"), &payload[128..168]).unwrap();
    assert_eq!(
        check(&dir.0, "thin\t-\tmach-o\tx86_64+aarch64\n")
            .status
            .code(),
        Some(1)
    );
    assert_eq!(
        check(&dir.0, "both\t-\telf\tx86_64+aarch64\n")
            .status
            .code(),
        Some(2)
    );
}

#[test]
fn strict_inventory_is_opt_in_and_companions_are_required() {
    let dir = TempDir::new();
    let stage = dir.0.join("dist");
    fs::create_dir(&stage).unwrap();
    fs::copy(EXE, stage.join("app")).unwrap();
    fs::write(stage.join("SHA256SUMS.txt"), "not parsed").unwrap();
    let manifest = dir.0.join("manifest.tsv");
    fs::write(
        &manifest,
        format!("{HEADER}app\t-\t{}\t{}\n", format(), std::env::consts::ARCH),
    )
    .unwrap();
    let run = |opts: &[&str]| {
        let output = Command::new(EXE)
            .args(["check", "--json"])
            .args(opts)
            .arg(&manifest)
            .arg(&stage)
            .output()
            .unwrap();
        let report: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
        (output.status.code(), report)
    };

    let (code, legacy) = run(&[]);
    assert_eq!(code, Some(0));
    assert!(legacy.get("inventory").is_none());

    let opts = ["--strict-inventory", "--companion=SHA256SUMS.txt"];
    let (code, exact) = run(&opts);
    assert_eq!(code, Some(0), "{exact}");
    assert_eq!(exact["inventory"]["expected"], 2);
    assert_eq!(exact["inventory"]["status"], "pass");

    fs::write(stage.join("extra.zip"), "not an archive").unwrap();
    let (code, extra) = run(&opts);
    assert_eq!(code, Some(1));
    assert_eq!(extra["summary"]["passed"], 1);
    assert_eq!(extra["inventory"]["errors"][0]["code"], "unlisted_entry");
    assert_eq!(extra["inventory"]["errors"][0]["name"], "extra.zip");

    fs::remove_file(stage.join("extra.zip")).unwrap();
    fs::remove_file(stage.join("SHA256SUMS.txt")).unwrap();
    let (code, missing) = run(&opts);
    assert_eq!(code, Some(1));
    assert_eq!(missing["inventory"]["errors"][0]["code"], "missing_entry");

    fs::create_dir(stage.join("SHA256SUMS.txt")).unwrap();
    let (code, nonregular) = run(&opts);
    assert_eq!(code, Some(1));
    assert_eq!(
        nonregular["inventory"]["errors"][0]["code"],
        "nonregular_entry"
    );

    let (code, bad) = run(&["--strict-inventory", "--companion=../bad"]);
    assert_eq!(code, Some(2));
    assert_eq!(bad["error"]["code"], "invalid_invocation");
}

#[test]
fn strict_inventory_deduplicates_member_rows_but_rejects_case_aliases() {
    let dir = TempDir::new();
    let stage = dir.0.join("dist");
    fs::create_dir(&stage).unwrap();
    let zip_path = stage.join("release.zip");
    let mut bundle = zip::ZipWriter::new(File::create(zip_path).unwrap());
    let options = zip::write::SimpleFileOptions::default();
    for member in ["app", "helper"] {
        bundle.start_file(member, options).unwrap();
        io::copy(&mut File::open(EXE).unwrap(), &mut bundle).unwrap();
    }
    bundle.finish().unwrap();
    let manifest = dir.0.join("manifest.tsv");
    let (fmt, arch) = (format(), std::env::consts::ARCH);
    let run = |second_asset| {
        fs::write(
            &manifest,
            format!(
                "{HEADER}release.zip\tapp\t{fmt}\t{arch}\n{second_asset}\thelper\t{fmt}\t{arch}\n"
            ),
        )
        .unwrap();
        let output = Command::new(EXE)
            .args(["check", "--strict-inventory"])
            .arg(&manifest)
            .arg(&stage)
            .arg("--json")
            .output()
            .unwrap();
        let report: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
        (output.status.code(), report)
    };
    let (code, result) = run("release.zip");
    assert_eq!(code, Some(0), "{result}");
    assert_eq!(result["summary"]["passed"], 2);
    assert_eq!(result["inventory"]["expected"], 1);
    let (code, result) = run("RELEASE.ZIP");
    assert_eq!(code, Some(2), "{result}");
    assert_eq!(result["error"]["code"], "invalid_inventory");
}

#[test]
fn old_command_shapes_keep_flag_like_paths() {
    let dir = TempDir::new();
    fs::write(
        dir.0.join("manifest.tsv"),
        format!("{HEADER}app\t-\t{}\t{}\n", format(), std::env::consts::ARCH),
    )
    .unwrap();
    for name in ["--json", "--strict-inventory", "--companion=distribution"] {
        let stage = dir.0.join(name);
        fs::create_dir(&stage).unwrap();
        fs::copy(EXE, stage.join("app")).unwrap();
        let output = Command::new(EXE)
            .current_dir(&dir.0)
            .args(["check", "manifest.tsv", name])
            .output()
            .unwrap();
        assert!(output.status.success(), "{name}: {output:?}");
        assert!(String::from_utf8_lossy(&output.stdout).contains("1/1 rules matched"));
    }
    let output = Command::new(EXE)
        .current_dir(&dir.0)
        .args(["check", "--json", "manifest.tsv", "--json"])
        .output()
        .unwrap();
    assert!(output.status.success(), "{output:?}");
    let json: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(json["outcome"], "pass");
    assert!(json.get("inventory").is_none());
}
