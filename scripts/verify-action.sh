#!/usr/bin/env bash
set -euo pipefail

die() {
    printf 'PackWitness action: %s\n' "$1" >&2
    exit 2
}

# Resolve the caller's paths before changing the build directory. Bash in a
# Windows GitHub-hosted runner uses MSYS paths for native drive paths.
platform_path() {
    if [[ "${RUNNER_OS:-}" == Windows ]]; then
        cygpath -u -- "$1"
    else
        printf '%s\n' "$1"
    fi
}

caller_path() {
    local path
    path="$(platform_path "$1")"
    case "$path" in
        /*) printf '%s\n' "$path" ;;
        *) printf '%s/%s\n' "$workspace" "$path" ;;
    esac
}

[[ -n "${PACKWITNESS_MANIFEST:-}" ]] || die 'manifest input is required'
[[ -n "${PACKWITNESS_ASSET_DIRECTORY:-}" ]] || die 'asset-directory input is required'
options=()
case "${PACKWITNESS_STRICT_INVENTORY-false}" in
    true) options+=(--strict-inventory) ;;
    false)
        [[ -z "${PACKWITNESS_COMPANIONS:-}" ]] || die 'companions requires strict-inventory: true'
        ;;
    *) die 'strict-inventory must be true or false' ;;
esac
while IFS= read -r name; do
    name="${name%$'\r'}"
    [[ -z "$name" ]] || options+=("--companion=$name")
done <<< "${PACKWITNESS_COMPANIONS:-}"
workspace="$(cd -P -- "$(platform_path "${GITHUB_WORKSPACE:?GITHUB_WORKSPACE is required}")" && pwd -P)"
temp="$(cd -P -- "$(platform_path "${RUNNER_TEMP:?RUNNER_TEMP is required}")" && pwd -P)"
action_dir="$(cd -P -- "$(platform_path "${GITHUB_ACTION_PATH:?GITHUB_ACTION_PATH is required}")" && pwd -P)"
manifest="$(caller_path "$PACKWITNESS_MANIFEST")"
assets="$(caller_path "$PACKWITNESS_ASSET_DIRECTORY")"
[[ -f "$manifest" ]] || die 'manifest does not name a file'
[[ -d "$assets" ]] || die 'asset-directory does not name a directory'

# Cargo searches the invocation directory and ancestors, not the manifest's
# directory. Never start it in the caller checkout, including a symlink to it.
ancestor="$temp"
while :; do
    # File identity handles drive casing and other filesystem aliases.
    [[ ! "$ancestor" -ef "$workspace" ]] || die 'runner.temp must be outside the caller workspace'
    for config in "${ancestor%/}/.cargo/config" "${ancestor%/}/.cargo/config.toml"; do
        [[ ! -e "$config" && ! -L "$config" ]] || die 'unexpected Cargo config in the build directory or an ancestor'
    done
    [[ "$ancestor" == / ]] && break
    ancestor="${ancestor%/*}"
    ancestor="${ancestor:-/}"
done
build_dir="$(mktemp -d "$temp/packwitness.XXXXXXXX")"
trap 'rm -rf -- "$build_dir"' EXIT
cd -P -- "$build_dir"

# Use a clean Cargo home as well. The pinned action source, locked registry
# dependencies, installed toolchain and runner remain trusted build inputs.
export CARGO_HOME="$(platform_path "$build_dir/cargo-home")"
cargo +stable build --locked --release --manifest-path "$action_dir/Cargo.toml" --target-dir "$build_dir/target"
binary="$build_dir/target/release/packwitness"
if [[ "${RUNNER_OS:-}" == Windows ]]; then
    binary="$binary.exe"
fi
"$binary" check "${options[@]}" "$manifest" "$assets"
