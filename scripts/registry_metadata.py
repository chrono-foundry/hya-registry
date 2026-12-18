"""Shared metadata for the release importer and catalog validator."""
import json
import re

NATIVE_TARGETS = {"aarch64-apple-darwin", "aarch64-unknown-linux-gnu", "x86_64-unknown-linux-gnu"}
SDK_REPO = "https://github.com/chrono-foundry/hya"
SDK_FALLBACK_TARGET = "x86_64-unknown-linux-gnu"
PROFILES = ("default", "minimal", "providers", "tui")
# v2-only profile members; /v1/ stays byte-identical, so they are absent there.
V2_PROFILE_ADDITIONS = {name: ["hya/openai-oauth"] for name in ("default", "minimal", "providers")}
# v1 profile members that v2 profiles leave out. They stay in the v2 catalog,
# so `hya bundle install <id>` still installs them.
V2_PROFILE_REMOVALS = {name: ["hya/hashline"] for name in ("default", "minimal")}
_NUM = r"(0|[1-9][0-9]*)"
_LABEL = r"[0-9A-Za-z-]+"
_SEMVER = re.compile(
    rf"{_NUM}\.{_NUM}\.{_NUM}(?:-({_LABEL}(?:\.{_LABEL})*))?(?:\+({_LABEL}(?:\.{_LABEL})*))?"
)


def version_key(value):
    match = _SEMVER.fullmatch(value)
    if match is None:
        raise ValueError(f"invalid SemVer {value!r}")
    major, minor, patch, pre, build = match.groups()
    core = tuple(int(part) for part in (major, minor, patch))
    identifiers = []
    for label in pre.split(".") if pre else ():
        if label.isascii() and label.isdigit():
            if len(label) > 1 and label.startswith("0"):
                raise ValueError(f"invalid SemVer {value!r}")
            identifiers.append((0, int(label)))
        else:
            identifiers.append((1, label))
    return core, pre is None, tuple(identifiers), build or ""


def check_sdk_version(version):
    # The independent SDK publisher never creates prerelease or build tags.
    if not isinstance(version, str) or not re.fullmatch(rf"{_NUM}\.{_NUM}\.{_NUM}", version):
        raise ValueError(f"expected canonical SDK X.Y.Z, got {version!r}")


def sdk_url_template(version):
    """Canonical independent-SDK archive URL template for a released version."""
    return (
        f"{SDK_REPO}/releases/download/sdk-v{version}/"
        f"hya-abi-v3-sdk-{version}-{{target}}.tar.gz"
    )


def sdk_url(version, target):
    return sdk_url_template(version).replace("{target}", target)


def read(path):
    return json.loads(path.read_text())


def write(path, value):
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(value, indent=2) + "\n")
