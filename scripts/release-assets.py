"""Build/check the exact release asset set; no credentials and no execution."""
import hashlib
import json
import sys
from pathlib import Path

ASSETS = (
    "packwitness-linux-x64.zip",
    "packwitness-macos-arm64.zip",
    "packwitness-windows-x64.zip",
)
SUMS = "SHA256SUMS.txt"


def require_files(directory, names):
    if sorted(p.name for p in directory.iterdir()) != sorted(names):
        raise SystemExit("Unexpected release asset set")
    for name in names:
        p = directory / name
        if p.is_symlink() or not p.is_file() or p.stat().st_size == 0:
            raise SystemExit(f"Not a nonempty regular asset: {name}")


def digest(path):
    with path.open("rb") as stream:
        return hashlib.file_digest(stream, "sha256").hexdigest()


def checksums(directory):
    return "".join(f"{digest(directory / name)}  {name}\n" for name in ASSETS).encode()


def verify_remote(directory, release, commit, tag):
    if not (
        release["draft"] is True
        and release["tag_name"] == tag
        and release["target_commitish"] == commit
    ):
        raise SystemExit("Unexpected draft release identity")
    assets = release["assets"]
    names = (*ASSETS, SUMS)
    if sorted(a["name"] for a in assets) != sorted(names):
        raise SystemExit("Draft has an unexpected asset set")
    for asset in assets:
        local = directory / asset["name"]
        if (
            asset["state"] != "uploaded"
            or asset["size"] != local.stat().st_size
            or asset.get("digest") != f"sha256:{digest(local)}"
        ):
            raise SystemExit(f"Draft asset did not match: {local.name}")


if __name__ == "__main__":
    mode, directory, *extra = sys.argv[1:]
    directory = Path(directory)
    if mode == "write":
        require_files(directory, ASSETS)
        (directory / SUMS).write_bytes(checksums(directory))
    elif mode in ("verify", "remote"):
        require_files(directory, (*ASSETS, SUMS))
        if (directory / SUMS).read_bytes() != checksums(directory):
            raise SystemExit("Release checksums did not match")
        if mode == "remote":
            payload, commit, tag = extra
            verify_remote(directory, json.loads(Path(payload).read_bytes()), commit, tag)
    else:
        raise SystemExit("Expected mode: write, verify, remote")
