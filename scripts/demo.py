"""Run positive and negative controls against a local PackWitness binary."""
import argparse
import json
from pathlib import Path
import platform
import shlex
import subprocess
import tempfile
import zipfile

parser = argparse.ArgumentParser(description=__doc__)
parser.add_argument("checker", type=Path)
parser.add_argument("--cast", type=Path)
args = parser.parse_args()
binary = args.checker.resolve(strict=True)
system = platform.system()
fmt = {"Linux": "elf", "Darwin": "mach-o", "Windows": "pe"}[system]
machine = platform.machine().lower()
arch = {"amd64": "x86_64", "arm64": "aarch64"}.get(machine, machine)
if arch not in {"x86_64", "aarch64"}:
    parser.error("demo requires x86_64 or aarch64")
opposite = "aarch64" if arch == "x86_64" else "x86_64"
header = "asset\tmember\tformat\tarchitecture\n"
events = []
with tempfile.TemporaryDirectory() as folder:
    root = Path(folder)
    member = "tool.exe" if system == "Windows" else "tool"
    for i, (label, expected, code) in enumerate(
        [("correct", arch, 0), ("mislabeled", opposite, 1)]
    ):
        name = f"tool-{expected}.zip"
        with zipfile.ZipFile(root / name, "w", zipfile.ZIP_DEFLATED) as archive:
            archive.write(binary, member)
        contract = root / f"{label}.tsv"
        contract.write_text(header + f"{name}\t{member}\t{fmt}\t{expected}\n", encoding="utf-8")
        command = [str(binary), "check", contract.name, "."]
        result = subprocess.run(command, cwd=root, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True)
        if result.returncode != code:
            raise SystemExit(f"unexpected result: {result.returncode}\n{result.stdout}")
        display = shlex.join(["packwitness", *command[1:]])
        print(f"$ {display}\n{result.stdout}", end="")
        events += [[3*i, "o", f"$ {display}\r\n"], [3*i+0.65, "o", result.stdout.replace("\n", "\r\n")]]
if args.cast:
    with args.cast.open("w", encoding="utf-8") as recorder:
        for line in [{"version": 2, "width": 100, "height": 12, "title": "PackWitness: same binary, different label"}, *events, [6.0, "o", "\r\n"]]:
            print(json.dumps(line), file=recorder)
