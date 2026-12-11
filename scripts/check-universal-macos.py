"""CI smoke test using actual Clang and Apple lipo output; never runs fixtures."""
import json
import pathlib
import subprocess
import sys
import tempfile
import zipfile

checker = pathlib.Path(sys.argv[1]).resolve(strict=True)
with tempfile.TemporaryDirectory() as tmp:
    directory = pathlib.Path(tmp)
    source = directory / "main.c"
    source.write_text("int main(void) { return 0; }\n", encoding="utf-8")
    thin = []
    for architecture in ("x86_64", "arm64"):
        executable = directory / architecture
        subprocess.run(["clang", "-arch", architecture, str(source), "-o", str(executable)], check=True)
        thin.append(executable)
    universal = directory / "universal"
    subprocess.run(["lipo", "-create", *thin, "-output", universal], check=True)
    subprocess.run(["lipo", universal, "-verify_arch", "x86_64", "arm64"], check=True)
    manifest = directory / "contract.tsv"
    manifest.write_text(
        "asset\tmember\tformat\tarchitecture\n"
        "universal.zip\ttool\tmach-o\tx86_64+aarch64\n",
        encoding="utf-8",
    )
    for payload, expected in [(universal, 0), (thin[0], 1)]:
        with zipfile.ZipFile(directory / "universal.zip", "w", zipfile.ZIP_DEFLATED) as archive:
            archive.write(payload, "tool")
        run = subprocess.run([checker, "check", "--json", manifest, directory], capture_output=True)
        if run.returncode != expected:
            raise SystemExit(f"Unexpected exit {run.returncode}: {run.stdout!r}, {run.stderr!r}")
        result = json.loads(run.stdout)["results"][0]
        actual = ["x86_64", "aarch64"] if expected == 0 else ["x86_64"]
        if result["actual"]["architectures"] != actual or (
            expected == 1 and result["error"]["code"] != "header_mismatch"
        ):
            raise SystemExit(f"Unexpected report: {result!r}")
print("Apple lipo ZIP matched both slices; thin substitute rejected")
