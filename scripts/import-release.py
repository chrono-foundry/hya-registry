"""Import official releases or prepare a local v2 catalog from packaged assets."""
import argparse
from collections import defaultdict
from datetime import datetime, timezone
from hashlib import file_digest
from pathlib import Path
import re

from registry_metadata import (
    NATIVE_TARGETS, PROFILES, SDK_FALLBACK_TARGET, V2_PROFILE_ADDITIONS, V2_PROFILE_REMOVALS,
    check_sdk_features, check_sdk_version, parse_host_version_req, read, sdk_url,
    sdk_url_template, validate_catalog_mount_graph, validate_mounts,
    validate_unified_bus_host_gating, version_key, write,
)

HYA_REPO = "https://github.com/chrono-foundry/hya"
REPO = HYA_REPO
V3_FIELDS = ("encoding", "required_interfaces", "optional_interfaces")


def import_snapshots(root, assets, checksums, targets, download, hya_versions):
    snapshots = {}
    for target in sorted(targets):
        filename = f"abi-manifest-{target}.json"
        if filename not in checksums:
            raise ValueError(f"{filename}: missing ABI manifest checksum")
        abi = read(assets / filename)
        if abi["abi_version"] != 2 or abi["target"] != target:
            raise ValueError(f"{filename}: expected ABI v2 for {target}")
        sdk = f'hya-abi-sdk-{abi["abi_id"]}.tar.gz'
        if sdk not in checksums:
            raise ValueError(f"{sdk}: missing SDK checksum")
        path = root / "abi" / f'{abi["abi_digest"]}.json'
        if not path.exists():
            versions = set(hya_versions)
            if "hya_version" in abi:
                versions.add(abi["hya_version"])
            sdk_url = f"{download}/{sdk}"
            if "abi_semver" in abi:
                sdk_url = (
                    f'{HYA_REPO}/releases/download/abi-v{abi["abi_semver"]}/'
                    f'hya-abi-sdk-{abi["abi_id"]}-{target}.tar.gz'
                )
            snapshots[path] = dict(schema_version=1, abi_version=2,
                                   abi_digest=abi["abi_digest"], abi_id=abi["abi_id"],
                                   target=target, rustc=abi["rustc"],
                                   hya_versions=sorted(versions), abi_sdk_url=sdk_url)
        else:
            existing = read(path)
            merged = set(existing.get("hya_versions", []))
            merged.update(hya_versions)
            if "hya_version" in abi:
                merged.add(abi["hya_version"])
            merged_sorted = sorted(merged)
            if merged_sorted != existing.get("hya_versions", []):
                existing = dict(existing, hya_versions=merged_sorted)
            snapshots[path] = existing
    return list(snapshots.items())


def main(assets, tag=None, commit=None, hya_versions=(), *, protocol=1, local=False,
         hya_version_req=None, repo=None):
    if not local and (not tag or not re.fullmatch(r"[0-9a-f]{40}", commit or "")):
        raise ValueError("expected the release tag and full bundle source commit")
    if hya_version_req is not None:
        if protocol != 2:
            raise ValueError("expected a Registry v2 minimum host version such as >=0.67.3")
        parse_host_version_req(hya_version_req)
    if local and protocol != 2:
        raise ValueError("--local is available only for Registry v2")
    checksums = {}
    for line in (assets / "SHA256SUMS").read_text().splitlines():
        expected, name = line.split(maxsplit=1)
        name = name.removeprefix("*")
        if Path(name).name != name or name in checksums:
            raise ValueError(f"{name}: invalid or duplicate checksum file")
        with (assets / name).open("rb") as stream:
            if file_digest(stream, "sha256").hexdigest() != expected:
                raise ValueError(f"{name}: release checksum mismatch")
        checksums[name] = expected

    root = Path(f"v{protocol}")
    now = datetime.now(timezone.utc).isoformat(timespec="seconds")
    repo_url = (repo or REPO).rstrip("/")
    download = "v2/artifacts" if local else f"{repo_url}/releases/download/{tag}"
    tier = "local" if local else "official"
    records = defaultdict(list)
    targets = set()
    for path in sorted(assets.glob("inventory-*.json")):
        if path.name not in checksums:
            raise ValueError(f"{path.name}: missing inventory checksum")
        target = path.stem.removeprefix("inventory-")
        targets.add(target)
        for item in read(path):
            records[item["id"]].append((target, item))
    # hya releases carry archives only for the bundles that changed, but list all of them.
    unchanged = [bundle_id for bundle_id, entries in records.items()
                 if not any(item["filename"] in checksums for _, item in entries)]
    if len(unchanged) == len(records):
        raise ValueError("the release holds no archive of a listed bundle")
    for bundle_id in unchanged:
        del records[bundle_id]
    native_targets = targets - {"any"}
    if ("any" not in targets or not native_targets or not native_targets <= NATIVE_TARGETS
            or (not local and native_targets != NATIVE_TARGETS)):
        raise ValueError("expected a portable inventory and the release target inventories")

    legacy_sdks = []
    if protocol == 2 and not local:
        legacy_sdks = [name for name in checksums if re.fullmatch(
            r"hya-abi-v3-sdk-.+-x86_64-unknown-linux-gnu\.tar\.gz", name
        )]

    snapshots = import_snapshots(root, assets, checksums, native_targets, download,
                                 hya_versions) if protocol == 1 else []
    digests = {snapshot["target"]: snapshot["abi_digest"] for _, snapshot in snapshots}
    index_path = root / "index.json"
    index = {entry["id"]: entry for entry in read(index_path)["bundles"]} if index_path.exists() else {}
    writes = {}
    for bundle_id, entries in sorted(records.items()):
        publisher, name = bundle_id.split("/")
        if not re.fullmatch(r"[a-z0-9-]+/[a-z0-9-]+", bundle_id):
            raise ValueError(f"{bundle_id}: invalid bundle ID")
        row = entries[0][1]
        version = row["version"]
        version_key(version)
        sdk_version = row.get("sdk_version")
        if sdk_version is not None:
            check_sdk_version(sdk_version)
        sdk_features = row.get("sdk_features")
        if sdk_features is not None:
            if protocol != 2:
                raise ValueError(f"{bundle_id}: sdk_features is only supported in Registry v2")
            check_sdk_features(sdk_features, sdk_version=sdk_version)
        mounts = row.get("mounts")
        if mounts is not None:
            if protocol != 2:
                raise ValueError(f"{bundle_id}: mounts is only supported in Registry v2")
            validate_mounts(mounts, bundle_id=bundle_id)
        kind = row["runtime_kind"]
        native = kind == "native"
        major = row.get("abi_version", 2 if native and protocol == 1 else None)
        if major != ({1: 2, 2: 3}[protocol] if native else None):
            raise ValueError(f"{bundle_id}: wrong ABI for Registry v{protocol}")
        if sorted(target for target, _ in entries) != (sorted(native_targets) if native else ["any"]):
            raise ValueError(f"{bundle_id}: incomplete or duplicate target inventory")

        compatibility = {key: row[key] for key in V3_FIELDS if key in row} if major == 3 else {}
        artifacts = []
        for target, item in entries:
            if {k: v for k, v in item.items() if k != "filename"} != {
                k: v for k, v in row.items() if k != "filename"
            }:
                raise ValueError(f"{bundle_id}: target inventories disagree")
            filename = item["filename"]
            signature = f"{filename}.sigstore.json"
            if filename not in checksums:
                raise ValueError(f"{filename}: missing release archive")
            artifact = dict(target=target, filename=filename, download_url=f"{download}/{filename}",
                            sha256=checksums[filename], size_bytes=(assets / filename).stat().st_size)
            if not local:
                if signature not in checksums:
                    raise ValueError(f"{filename}: missing detached proof")
                artifact["sigstore_bundle_url"] = f"{download}/{signature}"
            if major == 2:
                artifact.update(abi_version=2, abi_digest=digests[target])
            elif major == 3:
                artifact.update(abi_major=3, **compatibility)
            artifacts.append(artifact)

        release = dict(version=version, published_at=now, requires=row["requires"],
                       runtime_kind=kind, artifacts=artifacts)
        if mounts is not None:
            release["mounts"] = mounts
        if hya_version_req is not None:
            # Older hosts skip this release and keep resolving the newest one they accept.
            release["hya_version_req"] = hya_version_req
        if native and not local:
            # Inventories name paths relative to the bundle workspace, which is bundle/ in hya.
            subdir = f'bundle/{row["subdir"]}' if repo_url == HYA_REPO else row["subdir"]
            source = dict(git_url=f"{repo_url}.git", commit=commit, subdir=subdir,
                          crate_dir=row["crate_dir"], abi_version=major, **compatibility)
            if major == 3:
                if sdk_version is not None:
                    source.update(
                        sdk_version=sdk_version,
                        abi_sdk_url_template=sdk_url_template(sdk_version),
                        compatible_abi_sdk=sdk_url(sdk_version, SDK_FALLBACK_TARGET),
                    )
                    if sdk_features is not None:
                        source["sdk_features"] = sdk_features
                else:
                    if len(legacy_sdks) != 1:
                        raise ValueError(
                            "expected one x86_64-unknown-linux-gnu ABI v3 SDK archive"
                        )
                    legacy_sdk, = legacy_sdks
                    source["compatible_abi_sdk"] = f"{download}/{legacy_sdk}"
            release["source"] = source
        if protocol == 2:
            check_release = release
            if local and (sdk_version is not None or sdk_features is not None):
                check_source = {}
                if sdk_version is not None:
                    check_source["sdk_version"] = sdk_version
                if sdk_features is not None:
                    check_source["sdk_features"] = sdk_features
                check_release = dict(release, source=check_source)
            validate_unified_bus_host_gating(bundle_id, check_release)

        path = root / "bundles" / f"{bundle_id}.json"
        manifest = read(path) if path.exists() else dict(
            schema_version=protocol, id=bundle_id, publisher=publisher, trust_tier=tier, versions=[]
        )
        if local and manifest["trust_tier"] == "official":
            raise ValueError(f"{bundle_id}: cannot replace published releases with a local build")
        if manifest["trust_tier"] == "local":
            # A preview describes one build. Replace it on rebuild or signed publication.
            manifest.update(trust_tier=tier, versions=[release])
        else:
            previous = next((r for r in manifest["versions"] if r["version"] == version), None)
            if previous is None:
                manifest["versions"].append(release)
            else:
                # A version names immutable bytes; different bytes need a new version.
                published = {(a["target"], a.get("abi_digest")): a["sha256"]
                             for a in previous["artifacts"]}
                for a in artifacts:
                    sha = published.get((a["target"], a.get("abi_digest")))
                    if sha is None:
                        previous["artifacts"].append(a)
                    elif sha != a["sha256"]:
                        raise ValueError(
                            f'{bundle_id}@{version}: {a["target"]} artifact differs from the '
                            "published one; bump the bundle version"
                        )
        manifest["versions"].sort(key=lambda r: version_key(r["version"]), reverse=True)
        writes[path] = manifest
        latest = manifest["versions"][0]
        if latest["version"] == version or bundle_id not in index:
            index[bundle_id] = dict(
                id=bundle_id, publisher=publisher, name=name, summary=row["summary"],
                runtime_kind=latest["runtime_kind"], has_tui=row["has_tui"], trust_tier=tier,
                capabilities=row["capabilities"], latest_version=latest["version"], tags=[],
                supported_targets=sorted({a["target"] for a in latest["artifacts"]}),
                supports_source_build="source" in latest,
            )

    if protocol == 2:
        latest_releases = {}
        bundles_dir = root / "bundles"
        if bundles_dir.exists():
            for existing_path in sorted(bundles_dir.rglob("*.json")):
                existing = read(existing_path)
                if existing.get("versions"):
                    latest_releases[existing["id"]] = existing["versions"][0]
        for document in writes.values():
            if "versions" in document and document["versions"]:
                latest_releases[document["id"]] = document["versions"][0]
        validate_catalog_mount_graph(latest_releases)
        for name in PROFILES:
            profile = read(Path(f"v1/profiles/{name}.json"))
            # Members carry no version: each host installs the newest release it accepts.
            profile.update(schema_version=2, version="2.0.0", bundles=[
                spec.split("@", 1)[0]
                for spec in profile["bundles"] + V2_PROFILE_ADDITIONS.get(name, [])
                if spec.split("@", 1)[0] not in V2_PROFILE_REMOVALS.get(name, [])
            ])
            writes[root / "profiles" / f"{name}.json"] = profile
    for path, snapshot in snapshots:
        if not path.exists() or read(path) != snapshot:
            write(path, snapshot)
    for path, document in writes.items():
        if not path.exists() or read(path) != document:
            write(path, document)
    write(index_path, dict(schema_version=protocol, generated_at=now, profiles=list(PROFILES),
                           bundles=[index[key] for key in sorted(index)]))


def build_parser():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("directory", type=Path)
    parser.add_argument("tag", nargs="?", help="Bundle release tag")
    parser.add_argument("commit", nargs="?", help="Full bundle source commit")
    parser.add_argument("--protocol", choices=(1, 2), type=int, default=1)
    parser.add_argument("--local", action="store_true",
                        help="Prepare unsigned Registry v2 metadata for the locally built targets")
    parser.add_argument("--hya-version", action="append", default=[],
                        help="Compatible Hya host version to record on new v1 ABI snapshots")
    parser.add_argument("--hya-version-req", metavar=">=X.Y.Z",
                        help="Minimum Hya host for the releases this Registry v2 import adds")
    parser.add_argument("--repo", default=HYA_REPO,
                        help="Source repository URL for release download and git source URLs")
    return parser


if __name__ == "__main__":
    args = build_parser().parse_args()
    main(args.directory, args.tag, args.commit, args.hya_version,
         protocol=args.protocol, local=args.local, hya_version_req=args.hya_version_req,
         repo=args.repo)
