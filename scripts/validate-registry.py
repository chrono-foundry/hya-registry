"""Validate both registry protocols and their catalog cross-references."""
import argparse
import base64
from datetime import datetime
from hashlib import sha256
import json
from pathlib import Path
import re
from urllib.parse import urlsplit

from registry_metadata import (
    NATIVE_TARGETS, PROFILES, SDK_FALLBACK_TARGET, V2_PROFILE_ADDITIONS, V2_PROFILE_REMOVALS,
    check_sdk_features, check_sdk_version, parse_host_version_req, read, sdk_url,
    sdk_url_template, validate_catalog_mount_graph, validate_mounts,
    validate_unified_bus_host_gating, version_key,
)

RUNTIME_KINDS = {"native", "static", "js", "process", "tui", "bun"}
SEGMENT = r"[a-z0-9-]+"
ID = rf"{SEGMENT}/{SEGMENT}"


def fields(data, required, *, optional=None, strict=False):
    optional = optional or {}
    if required.keys() - data.keys() or strict and data.keys() - required.keys() - optional.keys():
        raise ValueError(f"unexpected object fields: {data.keys() ^ required.keys()}")
    for key, expected in (required | optional).items():
        if key not in data or key in optional and data[key] is None:
            continue
        value = data[key]
        if type(value) is not expected:
            raise ValueError(f"{key}: expected {expected.__name__}")
        if key.endswith(("_url", "_url_template")) or key == "compatible_abi_sdk":
            url = urlsplit(value)
            if url.fragment or url.username or url.password or (
                (strict or url.scheme or url.netloc) and (url.scheme != "https" or not url.hostname)
            ):
                raise ValueError(f"{key}: expected a registry-relative or HTTPS URL")
        if key in {"abi_digest", "sha256", "abi_sdk_sha256", "cargo_lock_sha256"}:
            if not re.fullmatch("[0-9a-f]{64}", value):
                raise ValueError(f"{key}: expected a lowercase 64-digit digest")


def timestamp(value):
    if not re.fullmatch(r"\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d(?:\.\d+)?(?:Z|[+-]\d\d:\d\d)", value):
        raise ValueError(f"invalid RFC 3339 timestamp {value!r}")
    datetime.fromisoformat(value.replace("Z", "+00:00"))


def string_list(values):
    if any(type(value) is not str for value in values):
        raise ValueError("expected a list of strings")


def interfaces(metadata):
    if metadata.get("encoding") not in (None, "protobuf", "protojson"):
        raise ValueError("invalid ABI v3 encoding")
    seen = set()
    for key in ("required_interfaces", "optional_interfaces"):
        requirements = metadata.get(key, [])
        if type(requirements) is not list:
            raise ValueError(f"{key}: expected a list of interface requirements")
        for requirement in requirements:
            fields(requirement, dict(interface_id=int, min_revision=int))
            interface = requirement["interface_id"]
            revision = requirement["min_revision"]
            if not 0 < interface < 2**32 or not 0 < revision < 2**32 or interface in seen:
                raise ValueError("invalid or duplicate ABI v3 interface requirement")
            seen.add(interface)


def validate_advisories(root):
    path = root / "advisories.json"
    feed = read(path)
    fields(feed, dict(schema_version=int, generated_at=str, advisories=list), strict=True)
    if feed["schema_version"] != 1:
        raise ValueError("expected advisory schema version 1")
    timestamp(feed["generated_at"])
    for advisory in feed["advisories"]:
        fields(advisory, dict(bundle_id=str, version=str, sha256=str, severity=str, reason=str),
               strict=True)
        if not re.fullmatch(ID, advisory["bundle_id"]):
            raise ValueError("invalid advisory bundle ID")
        version_key(advisory["version"])
    proof = read(root / "advisories.json.sigstore.json")
    statement = json.loads(base64.b64decode(proof["dsseEnvelope"]["payload"], validate=True))
    if not proof["mediaType"] or not proof["verificationMaterial"] or not any(
        subject["digest"]["sha256"] == sha256(path.read_bytes()).hexdigest()
        for subject in statement["subject"]
    ):
        raise ValueError("advisory Sigstore proof does not identify the exact feed bytes")


def validate_catalog(protocol, *, allow_local=False):
    root = Path(f"v{protocol}")
    strict = protocol == 1
    discovery_path = Path(".well-known") / ("hya-registry.json" if strict else "hya-registry-v2.json")

    def document(path, required, optional=None, version_field="schema_version"):
        value = read(path)
        fields(value, required | {version_field: int}, optional=optional, strict=strict)
        if value[version_field] != protocol:
            raise ValueError(f"{path}: expected {version_field} {protocol}")
        return value

    discovery = document(discovery_path, dict(name=str, index_url=str, bundle_url_template=str,
                                              profile_url_template=str, advisories_url=str),
                         dict(display_name=str, abi_url_template=str, search_api_url=str),
                         "protocol_version")
    if not strict:
        legacy = discovery.get("deprecated", {})
        if any(legacy.get(key) != value for key, value in {
            "protocol_version": 1, "schema_version": 1,
            "discovery": "/.well-known/hya-registry.json", "routes": "/v1/**",
        }.items()):
            raise ValueError("v2 discovery must identify the deprecated v1 surfaces")
    for key, route in {
        "index_url": "index.json", "bundle_url_template": "bundles/{publisher}/{name}.json",
        "profile_url_template": "profiles/{name}.json", "advisories_url": "advisories.json",
        **({"abi_url_template": "abi/{abi_digest}.json"} if strict else {}),
    }.items():
        if urlsplit(discovery[key]).path.lstrip("/") not in {
            f"{root}/{route}", f"chrono-foundry/hya-registry/main/{root}/{route}",
        }:
            raise ValueError(f"{discovery_path}: unexpected route for {key}")

    validate_advisories(root)
    index = document(root / "index.json", dict(generated_at=str, profiles=list, bundles=list))
    timestamp(index["generated_at"])
    string_list(index["profiles"])
    if sorted(index["profiles"]) != sorted(PROFILES):
        raise ValueError(f"{root}: expected profiles {', '.join(PROFILES)}")
    releases = {}
    snapshots = {}
    dependencies = []
    for path in sorted((root / "abi").glob("*.json")):
        snapshot = document(path, dict(abi_version=int, abi_digest=str, abi_id=str, target=str,
                                       rustc=str, hya_versions=list),
                            dict(abi_sdk_url=str, abi_sdk_sha256=str, cargo_lock_sha256=str))
        string_list(snapshot["hya_versions"])
        for version in snapshot["hya_versions"]:
            version_key(version)
        if (snapshot["abi_version"] != 2 or path.stem != snapshot["abi_digest"]
                or snapshot["abi_id"] != f"v2-{path.stem[:16]}"
                or snapshot["target"] not in NATIVE_TARGETS):
            raise ValueError(f"{path}: mismatched ABI snapshot identity")
        snapshots[path.stem] = snapshot

    for entry in index["bundles"]:
        fields(entry, dict(id=str, publisher=str, name=str, summary=str, runtime_kind=str,
                           has_tui=bool, trust_tier=str, capabilities=list, latest_version=str,
                           tags=list, supported_targets=list, supports_source_build=bool),
               strict=strict)
        bundle_id = entry["id"]
        if (not re.fullmatch(ID, bundle_id) or bundle_id != f'{entry["publisher"]}/{entry["name"]}'
                or bundle_id in releases):
            raise ValueError(f"{bundle_id}: invalid or duplicate bundle ID")
        for key in ("capabilities", "tags", "supported_targets"):
            string_list(entry[key])
        path = root / "bundles" / f"{bundle_id}.json"
        bundle = document(path, dict(id=str, publisher=str, trust_tier=str, versions=list),
                          dict(homepage=str, overview_url=str))
        if any(bundle[key] != entry[key] for key in ("id", "publisher", "trust_tier")):
            raise ValueError(f"{bundle_id}: manifest differs from index")
        if bundle["trust_tier"] == "local" and not allow_local:
            raise ValueError(
                f"{bundle_id}: local preview catalog cannot be published without --allow-local"
            )
        versions = {}
        for release in bundle["versions"]:
            release_optional = dict(source=dict, hya_version_req=str)
            if protocol == 2:
                release_optional["mounts"] = dict
            fields(release, dict(version=str, published_at=str, requires=list, runtime_kind=str,
                                 artifacts=list), optional=release_optional,
                   strict=strict)
            version = release["version"]
            version_key(version)
            if version in versions:
                raise ValueError(f"{bundle_id}: duplicate release {version}")
            versions[version] = release
            timestamp(release["published_at"])
            if release.get("hya_version_req") is not None:
                parse_host_version_req(release["hya_version_req"])
            if protocol == 2 and release.get("mounts") is not None:
                validate_mounts(release["mounts"], bundle_id=bundle_id)
            kind = release["runtime_kind"]
            if kind not in RUNTIME_KINDS or not release["artifacts"]:
                raise ValueError(f"{bundle_id}: invalid runtime kind or empty release")
            string_list(release["requires"])
            dependencies.extend((f"{bundle_id}@{version}", spec) for spec in release["requires"])
            source = release.get("source")
            major = 2 if strict else 3
            if source is not None:
                optional = dict(subdir=str, compatible_abi_sdk=str)
                if protocol == 2:
                    optional.update(sdk_version=str, sdk_features=list, abi_sdk_url_template=str)
                fields(source, dict(git_url=str, commit=str, crate_dir=str, abi_version=int),
                       optional=optional, strict=strict)
                if kind != "native" or source["abi_version"] != major or not re.fullmatch(
                    "[0-9a-f]{40}", source["commit"]
                ):
                    raise ValueError(f"{bundle_id}: invalid source recipe")
                if major == 3:
                    interfaces(source)
                    if not source.get("compatible_abi_sdk"):
                        raise ValueError(f"{bundle_id}: ABI v3 source recipe requires an SDK URL")
                    sdk_version = source.get("sdk_version")
                    template = source.get("abi_sdk_url_template")
                    sdk_features = source.get("sdk_features")
                    if sdk_version is not None:
                        check_sdk_version(sdk_version)
                        if template != sdk_url_template(sdk_version):
                            raise ValueError(f"{bundle_id}: invalid ABI SDK URL template")
                        if source["compatible_abi_sdk"] != sdk_url(sdk_version,
                                                                 SDK_FALLBACK_TARGET):
                            raise ValueError(f"{bundle_id}: invalid compatible ABI SDK fallback URL")
                    elif template is not None:
                        raise ValueError(f"{bundle_id}: ABI SDK URL template requires sdk_version")
                    if sdk_features is not None:
                        check_sdk_features(sdk_features, sdk_version=sdk_version)
            artifact_keys = set()
            for artifact in release["artifacts"]:
                required = dict(target=str, filename=str, download_url=str, sha256=str, size_bytes=int)
                if bundle["trust_tier"] == "official":
                    required["sigstore_bundle_url"] = str
                abi_field = "abi_version" if strict else "abi_major"
                if kind == "native":
                    required[abi_field] = int
                    if strict:
                        required["abi_digest"] = str
                fields(artifact, required, optional=dict(sigstore_bundle_url=str) if
                       "sigstore_bundle_url" not in required else None, strict=strict)
                if not allow_local:
                    url = urlsplit(artifact["download_url"])
                    if url.scheme != "https" or not url.hostname:
                        raise ValueError(f"{bundle_id}: download_url requires HTTPS unless --allow-local")
                target = artifact["target"]
                if not 0 < artifact["size_bytes"] < 2**64:
                    raise ValueError(f"{bundle_id}: invalid artifact size")
                if kind == "native":
                    if target not in NATIVE_TARGETS or artifact[abi_field] != major:
                        raise ValueError(f"{bundle_id}: invalid target or native ABI")
                    if strict:
                        snapshot = snapshots.get(artifact["abi_digest"])
                        if snapshot is None or snapshot["target"] != target:
                            raise ValueError(f"{bundle_id}: mismatched ABI snapshot")
                    else:
                        if "abi_digest" in artifact or "abi_version" in artifact:
                            raise ValueError(f"{bundle_id}: ABI v3 artifacts require abi_major alone")
                        interfaces(artifact)
                        if source is not None and any(source.get(key) != artifact.get(key) for key
                                                      in ("encoding", "required_interfaces", "optional_interfaces")):
                            raise ValueError(f"{bundle_id}: source ABI declarations differ from artifact")
                elif target != "any" or {"abi_version", "abi_major", "abi_digest", "encoding",
                                         "required_interfaces", "optional_interfaces"} & artifact.keys():
                    raise ValueError(f"{bundle_id}: expected a portable artifact")
                key = (target, artifact.get("abi_digest"))
                if key in artifact_keys:
                    raise ValueError(f"{bundle_id}: duplicate artifact {key}")
                artifact_keys.add(key)
            if protocol == 2:
                validate_unified_bus_host_gating(bundle_id, release)

        latest = entry["latest_version"]
        if not versions or latest != max(versions, key=version_key):
            raise ValueError(f"{bundle_id}: latest release differs from index")
        release = versions[latest]
        if (entry["runtime_kind"] != release["runtime_kind"]
                or sorted(entry["supported_targets"]) != sorted({a["target"] for a in release["artifacts"]})
                or entry["supports_source_build"] != (release.get("source") is not None)):
            raise ValueError(f"{bundle_id}: latest release metadata differs from index")
        releases[bundle_id] = versions
    if {f"{id_}.json" for id_ in releases} != {
        str(path.relative_to(root / "bundles")) for path in (root / "bundles").rglob("*.json")
    }:
        raise ValueError(f"{root}: bundle manifests differ from the index")

    def validate_ref(owner, spec):
        bundle_id, pinned, version = spec.partition("@")
        if bundle_id not in releases or pinned and version not in releases[bundle_id]:
            raise ValueError(f"{owner}: invalid bundle reference {spec}")

    for owner, spec in dependencies:
        validate_ref(owner, spec)
    if protocol == 2:
        latest_releases = {
            entry["id"]: releases[entry["id"]][entry["latest_version"]]
            for entry in index["bundles"]
        }
        validate_catalog_mount_graph(latest_releases)
    counts = {}
    for name in index["profiles"]:
        profile = document(root / "profiles" / f"{name}.json",
                           dict(name=str, version=str, description=str, bundles=list))
        version_key(profile["version"])
        string_list(profile["bundles"])
        specs = profile["bundles"]
        if profile["name"] != name or len({spec.partition("@")[0] for spec in specs}) != len(specs):
            raise ValueError(f"{name}: invalid profile name or duplicate bundle references")
        if not strict:
            legacy = read(Path(f"v1/profiles/{name}.json"))
            if {spec.partition("@")[0] for spec in specs} != {
                spec.partition("@")[0] for spec in legacy["bundles"] + V2_PROFILE_ADDITIONS.get(name, [])
            } - set(V2_PROFILE_REMOVALS.get(name, [])) or any("@" in spec for spec in specs):
                raise ValueError(
                    f"{name}: v2 profiles must list the v1 members and the v2 additions, "
                    "less the v2 removals, without versions"
                )
        for spec in specs:
            validate_ref(name, spec)
        counts[name] = len(specs)
    v1_bundles = set() if strict else {b["id"] for b in read(Path("v1/index.json"))["bundles"]}
    if not v1_bundles <= releases.keys():
        raise ValueError("v2 catalog is missing v1 bundles")
    profiles = ", ".join(f"{name}={counts[name]}" for name in PROFILES)
    print(f"/{root}/ OK: {len(releases)} bundles, {len(counts)} profiles ({profiles}), "
          f"{len(snapshots)} ABI snapshots, advisory feed and proof")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--allow-local",
        action="store_true",
        help="Accept trust_tier='local' preview catalogs and relative download URLs in /v2/",
    )
    args = parser.parse_args()
    validate_catalog(1)
    validate_catalog(2, allow_local=args.allow_local)
