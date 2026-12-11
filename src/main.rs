mod archive;
mod binary;
mod manifest;

use std::{
    env,
    ffi::OsString,
    io::{self, Write},
    path::Path,
    process::ExitCode,
};

const HELP: &str = "packwitness check <manifest.tsv> <asset-directory>\n\nCheck binary headers in finished release assets without running or extracting them.\nExit status: 0 matched, 1 asset check failed, 2 usage or manifest error.";

fn run(args: &[OsString], out: &mut impl Write, err: &mut impl Write) -> io::Result<u8> {
    if args.len() == 1 && (args[0] == "--help" || args[0] == "-h") {
        writeln!(out, "{HELP}")?;
        return Ok(0);
    }
    if args.len() == 1 && args[0] == "--version" {
        writeln!(out, "packwitness {}", env!("CARGO_PKG_VERSION"))?;
        return Ok(0);
    }
    let [command, manifest, root] = args else {
        writeln!(err, "{HELP}")?;
        return Ok(2);
    };
    if command != "check" {
        writeln!(err, "{HELP}")?;
        return Ok(2);
    }
    let plan = match manifest::load(Path::new(manifest)) {
        Ok(plan) => plan,
        Err(error) => {
            writeln!(err, "Invalid manifest: {error}")?;
            return Ok(2);
        }
    };
    let root = Path::new(root);
    if !root.is_dir() {
        writeln!(err, "Asset directory not found: {root:?}")?;
        return Ok(2);
    }
    let mut failures = 0;
    for rule in &plan {
        let path = root.join(&rule.asset);
        let label = (&rule.asset, rule.member.as_deref());
        let expected = (rule.format.as_str(), rule.architecture.as_str());
        let outcome = match path.symlink_metadata() {
            Ok(metadata) if metadata.is_file() => {
                archive::inspect_asset(&path, rule.member.as_deref())
            }
            Ok(_) => Err("asset is not a regular file".into()),
            Err(error) => Err(format!("could not open asset: {:?}", error.kind())),
        };
        match outcome {
            Ok(actual)
                if actual.format == expected.0
                    && actual.architectures.as_slice() == [expected.1] =>
            {
                writeln!(out, "PASS {label:?}: {} {}", expected.0, expected.1)?;
            }
            Ok(actual) => {
                failures += 1;
                writeln!(
                    err,
                    "FAIL {label:?}: expected {} {}, detected {} {:?}",
                    expected.0, expected.1, actual.format, actual.architectures
                )?;
            }
            Err(error) => {
                failures += 1;
                // Debug formatting also escapes control characters in diagnostics.
                writeln!(err, "FAIL {label:?}: {error:?}")?;
            }
        }
    }
    writeln!(
        out,
        "{}/{} rules matched",
        plan.len() - failures,
        plan.len()
    )?;
    Ok(u8::from(failures != 0))
}

fn main() -> ExitCode {
    let args: Vec<_> = env::args_os().skip(1).collect();
    match run(&args, &mut io::stdout().lock(), &mut io::stderr().lock()) {
        Ok(code) => ExitCode::from(code),
        Err(_) => ExitCode::from(2),
    }
}
