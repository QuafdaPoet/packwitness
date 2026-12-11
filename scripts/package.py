"""Create and locally verify one candidate package from the native build."""
from pathlib import Path
import os
import subprocess
import tempfile
import zipfile

member = os.environ["MEMBER"]
platform_id = os.environ["PLATFORM_ID"]
image_format = os.environ["FORMAT"]
architecture = os.environ["ARCH"]
native = Path("target/release", member).resolve(strict=True)
dist = Path("dist")
dist.mkdir(exist_ok=True)
archive = dist / f"packwitness-{platform_id}.zip"

with zipfile.ZipFile(archive, "w", compression=zipfile.ZIP_DEFLATED) as bundle:
    bundle.write(native, member)
    bundle.write("LICENSE")
    bundle.write("THIRD_PARTY_NOTICES.txt")

with tempfile.TemporaryDirectory() as temp:
    manifest = Path(temp) / "manifest.tsv"
    manifest.write_text(
        "asset\tmember\tformat\tarchitecture\n"
        f"{archive.name}\t{member}\t{image_format}\t{architecture}\n",
        encoding="utf-8",
    )
    subprocess.run([native, "check", manifest, dist], check=True)
