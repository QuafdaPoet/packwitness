mod archive;
mod binary;
mod manifest;

use serde_json::{Value, json};
use std::{
    env,
    ffi::OsString,
    io::{self, Write},
    path::Path,
    process::ExitCode,
};

const HELP: &str = "packwitness check [--json] <manifest.tsv> <asset-directory>\n\nCheck binary headers in finished release assets without running or extracting them.\nExit status: 0 matched, 1 asset check failed, 2 usage or manifest error.";

struct Diagnostic {
    code: &'static str,
    message: String,
}

impl Diagnostic {
    fn new(code: &'static str, message: impl Into<String>) -> Self {
        Self {
            code,
            message: message.into(),
        }
    }

    fn json(&self) -> Value {
        json!({ "code": self.code, "message": self.message })
    }
}

fn report(
    out: &mut impl Write,
    outcome: &str,
    passed: usize,
    failed: usize,
    results: Vec<Value>,
    error: Option<&Diagnostic>,
) -> io::Result<()> {
    serde_json::to_writer(
        &mut *out,
        &json!({
            "schema_version": 1,
            "outcome": outcome,
            "summary": {
                "total": passed + failed,
                "passed": passed,
                "failed": failed,
            },
            "results": results,
            "error": error.map(Diagnostic::json),
        }),
    )
    .map_err(io::Error::other)?;
    writeln!(out)
}

fn invocation_error(
    out: &mut impl Write,
    err: &mut impl Write,
    json_mode: bool,
    error: Diagnostic,
) -> io::Result<u8> {
    if json_mode {
        report(out, "error", 0, 0, Vec::new(), Some(&error))?;
    } else {
        writeln!(err, "{}", error.message)?;
    }
    Ok(2)
}

fn inspect_asset(path: &Path, member: Option<&str>) -> Result<binary::BinaryInfo, Diagnostic> {
    match path.symlink_metadata() {
        Ok(metadata) if metadata.is_file() => archive::inspect_asset(path, member)
            .map_err(|error| Diagnostic::new("inspection_failed", error)),
        Ok(_) => Err(Diagnostic::new(
            "asset_not_regular_file",
            "asset is not a regular file",
        )),
        Err(error) => Err(Diagnostic::new(
            if error.kind() == io::ErrorKind::NotFound {
                "asset_not_found"
            } else {
                "asset_unreadable"
            },
            format!("could not open asset: {:?}", error.kind()),
        )),
    }
}

fn run(args: &[OsString], out: &mut impl Write, err: &mut impl Write) -> io::Result<u8> {
    if args.len() == 1 && (args[0] == "--help" || args[0] == "-h") {
        writeln!(out, "{HELP}")?;
        return Ok(0);
    }
    if args.len() == 1 && args[0] == "--version" {
        writeln!(out, "packwitness {}", env!("CARGO_PKG_VERSION"))?;
        return Ok(0);
    }
    let (json_mode, operands) = match args {
        [command, flag, operands @ ..] if command == "check" && flag == "--json" => {
            (true, operands)
        }
        [command, _, _, flag] if command == "check" && flag == "--json" => (true, &args[1..3]),
        [command, operands @ ..] if command == "check" => (false, operands),
        _ => (false, &[][..]),
    };
    let [manifest, root] = operands else {
        return invocation_error(
            out,
            err,
            json_mode,
            Diagnostic::new("invalid_invocation", HELP),
        );
    };
    let plan = match manifest::load(Path::new(manifest)) {
        Ok(plan) => plan,
        Err(error) => {
            return invocation_error(
                out,
                err,
                json_mode,
                Diagnostic::new("invalid_manifest", format!("Invalid manifest: {error}")),
            );
        }
    };
    let root = Path::new(root);
    if !root.is_dir() {
        return invocation_error(
            out,
            err,
            json_mode,
            Diagnostic::new(
                "invalid_asset_directory",
                if json_mode {
                    "Asset directory not found or inaccessible".into()
                } else {
                    format!("Asset directory not found: {root:?}")
                },
            ),
        );
    }
    let mut failures = 0;
    let mut results = Vec::new();
    for rule in &plan {
        let path = root.join(&rule.asset);
        let label = (&rule.asset, rule.member.as_deref());
        let expected = (rule.format.as_str(), rule.architecture.as_str());
        let outcome = inspect_asset(&path, rule.member.as_deref());
        let matched = outcome.as_ref().is_ok_and(|actual| {
            actual.format == expected.0
                && actual
                    .architectures
                    .iter()
                    .copied()
                    .eq(expected.1.split('+'))
        });
        failures += usize::from(!matched);
        if json_mode {
            let (actual, error) = match outcome {
                Ok(actual) => (
                    json!({
                        "format": actual.format,
                        "architectures": actual.architectures,
                    }),
                    (!matched).then(|| {
                        Diagnostic::new(
                            "header_mismatch",
                            "Detected binary header does not match the manifest",
                        )
                        .json()
                    }),
                ),
                Err(error) => (Value::Null, Some(error.json())),
            };
            results.push(json!({
                "asset": rule.asset,
                "member": rule.member,
                "status": if matched { "pass" } else { "fail" },
                "expected": { "format": expected.0, "architecture": expected.1 },
                "actual": actual,
                "error": error,
            }));
        } else {
            match outcome {
                Ok(_) if matched => writeln!(out, "PASS {label:?}: {} {}", expected.0, expected.1)?,
                Ok(actual) => writeln!(
                    err,
                    "FAIL {label:?}: expected {} {}, detected {} {:?}",
                    expected.0, expected.1, actual.format, actual.architectures
                )?,
                Err(error) => {
                    // Debug formatting also escapes control characters in diagnostics.
                    writeln!(err, "FAIL {label:?}: {:?}", error.message)?;
                }
            }
        }
    }
    if json_mode {
        report(
            out,
            if failures == 0 { "pass" } else { "fail" },
            plan.len() - failures,
            failures,
            results,
            None,
        )?;
    } else {
        writeln!(
            out,
            "{}/{} rules matched",
            plan.len() - failures,
            plan.len()
        )?;
    }
    Ok(u8::from(failures != 0))
}

fn main() -> ExitCode {
    let args: Vec<_> = env::args_os().skip(1).collect();
    match run(&args, &mut io::stdout().lock(), &mut io::stderr().lock()) {
        Ok(code) => ExitCode::from(code),
        Err(_) => ExitCode::from(2),
    }
}
