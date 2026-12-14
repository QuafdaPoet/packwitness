mod archive;
mod binary;
mod inventory;
mod manifest;

use serde_json::{Value, json};
use std::{
    env,
    ffi::{OsStr, OsString},
    io::{self, Write},
    path::Path,
    process::ExitCode,
};

const HELP: &str = "packwitness check [--json] [--strict-inventory] [--companion=NAME]... <manifest.tsv> <asset-directory>\n\nCheck binary headers in finished release assets without running or extracting them.\nExit status: 0 matched, 1 asset check failed, 2 usage or manifest error.";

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
    inventory: Option<&inventory::InventoryReport>,
) -> io::Result<()> {
    let mut value = json!({
        "schema_version": 1,
        "outcome": outcome,
        "summary": {
            "total": passed + failed,
            "passed": passed,
            "failed": failed,
        },
        "results": results,
        "error": error.map(Diagnostic::json),
    });
    if let Some(inventory) = inventory {
        value["inventory"] = inventory.json();
    }
    serde_json::to_writer(&mut *out, &value).map_err(io::Error::other)?;
    writeln!(out)
}

fn invocation_error(
    out: &mut impl Write,
    err: &mut impl Write,
    json_mode: bool,
    error: Diagnostic,
) -> io::Result<u8> {
    if json_mode {
        report(out, "error", 0, 0, Vec::new(), Some(&error), None)?;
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

struct Options<'a> {
    strict: bool,
    json: bool,
    companions: Vec<String>,
    manifest: &'a OsStr,
    root: &'a OsStr,
}

fn prefixed_options(args: &[OsString], tail_json: bool) -> Option<Options<'_>> {
    let [flags @ .., manifest, root] = args else {
        return None;
    };
    let mut options = Options {
        strict: false,
        json: tail_json,
        companions: Vec::new(),
        manifest,
        root,
    };
    for flag in flags {
        match flag.to_str()? {
            "--json" if !options.json => options.json = true,
            "--strict-inventory" if !options.strict => options.strict = true,
            flag if flag.starts_with("--companion=") => {
                let name = flag.strip_prefix("--companion=")?;
                if !manifest::safe_component(name) || options.companions.len() >= 128 {
                    return None;
                }
                options.companions.push(name.to_owned());
            }
            _ => return None,
        }
    }
    (options.strict || options.companions.is_empty()).then_some(options)
}

fn options(args: &[OsString]) -> Option<Options<'_>> {
    // Preserve the original leading --json priority and positional path slots.
    match args {
        [first, _] if first == "--json" => None,
        [first, _, _] if first == "--json" => prefixed_options(args, false),
        [_, _, last] if last == "--json" => prefixed_options(&args[..2], true),
        _ => prefixed_options(args, false).or_else(|| {
            (args.len() >= 4 && args.last().is_some_and(|arg| arg == "--json"))
                .then(|| prefixed_options(&args[..args.len() - 1], true))
                .flatten()
        }),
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
    let args = args.strip_prefix(&[OsString::from("check")]);
    let json_mode = args.is_some_and(|args| {
        args.first().is_some_and(|arg| arg == "--json")
            || (args.len() >= 3 && args.last().is_some_and(|arg| arg == "--json"))
            || args
                .iter()
                .take(args.len().saturating_sub(2))
                .any(|arg| arg == "--json")
    });
    let Some(Options {
        strict,
        json: report_json,
        companions,
        manifest,
        root,
    }) = args.and_then(options)
    else {
        return invocation_error(
            out,
            err,
            json_mode,
            Diagnostic::new("invalid_invocation", HELP),
        );
    };
    let json_mode = report_json;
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
    let inventory = if strict {
        match inventory::Inventory::new(&plan, &companions) {
            Ok(inventory) => Some(inventory.check(root)),
            Err(error) => {
                return invocation_error(
                    out,
                    err,
                    json_mode,
                    Diagnostic::new("invalid_inventory", error),
                );
            }
        }
    } else {
        None
    };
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
    let passed = failures == 0 && inventory.as_ref().is_none_or(|i| i.passed());
    if json_mode {
        report(
            out,
            if passed { "pass" } else { "fail" },
            plan.len() - failures,
            failures,
            results,
            None,
            inventory.as_ref(),
        )?;
    } else {
        writeln!(
            out,
            "{}/{} rules matched",
            plan.len() - failures,
            plan.len()
        )?;
    }
    if !json_mode && let Some(inventory) = inventory {
        if inventory.passed() {
            writeln!(out, "PASS exact staging inventory")?;
        } else {
            for (name, error) in inventory.errors {
                match name {
                    Some(name) => writeln!(err, "FAIL inventory {name:?}: {}", error.message)?,
                    None => writeln!(err, "FAIL inventory: {}", error.message)?,
                }
            }
        }
    }
    Ok(u8::from(!passed))
}

fn main() -> ExitCode {
    let args: Vec<_> = env::args_os().skip(1).collect();
    match run(&args, &mut io::stdout().lock(), &mut io::stderr().lock()) {
        Ok(code) => ExitCode::from(code),
        Err(_) => ExitCode::from(2),
    }
}
