"""Measure local wall time for one repeated ZIP input; no package dependencies."""
import argparse
import hashlib
from pathlib import Path
import platform
import statistics
import subprocess
import tempfile
import time
import zipfile

parser = argparse.ArgumentParser(description=__doc__)
parser.add_argument("checker", type=Path, help="path to a release build of packwitness")
parser.add_argument("--runs", type=int, default=30)
args = parser.parse_args()
binary = args.checker.resolve(strict=True)
if not 2 <= args.runs <= 1000:
    parser.error("--runs must be between 2 and 1000")
arch = {"amd64": "x86_64", "arm64": "aarch64"}.get(platform.machine().lower(), platform.machine().lower())
fmt = {"Linux": "elf", "Darwin": "mach-o", "Windows": "pe"}[platform.system()]
with tempfile.TemporaryDirectory() as directory:
    root = Path(directory)
    asset = root / "asset.zip"
    with zipfile.ZipFile(asset, "w", compression=zipfile.ZIP_DEFLATED) as bundle:
        bundle.write(binary, "app")
    manifest = root / "manifest.tsv"
    manifest.write_text(f"asset\tmember\tformat\tarchitecture\nasset.zip\tapp\t{fmt}\t{arch}\n", encoding="utf-8")
    command = [binary, "check", manifest, root]
    subprocess.run(command, capture_output=True, check=True)
    samples = []
    for _ in range(args.runs):
        start = time.perf_counter_ns()
        subprocess.run(command, capture_output=True, check=True)
        samples.append((time.perf_counter_ns() - start) / 1e6)
    print(f"{platform.platform()} ({arch}), {args.runs} warmed invocations")
    print(f"binary {binary.stat().st_size} bytes; archive {asset.stat().st_size} bytes")
    print(f"binary sha256 {hashlib.sha256(binary.read_bytes()).hexdigest()}")
    print(f"median {statistics.median(samples):.3f} ms; p95 {statistics.quantiles(samples, n=20, method='inclusive')[18]:.3f} ms")
