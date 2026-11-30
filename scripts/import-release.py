"""Import a downloaded official bundle release into the v1 static catalog."""
import argparse
from collections import defaultdict
from datetime import datetime, timezone
from hashlib import file_digest
import json
from pathlib import Path
import re

REPO = "https://github.com/chrono-foundry/hya-bundles"
HYA_REPO = "https://github.com/chrono-foundry/hya"


def read(path):
    return json.loads(path.read_text())


def write(path, value):
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(value, indent=2) + "\n")


def main(assets, tag, commit, hya_versions=()):
    if not re.fullmatch(r"[0-9a-f]{40}", commit):
        raise ValueError("expected the full bundle release commit")
    checksums = {
        name.removeprefix("*"): digest
        for digest, name in (line.split(maxsplit=1) for line in
                             (assets / "SHA256SUMS").read_text().splitlines())
    }
    for name, expected in checksums.items():
        with (assets / name).open("rb") as stream:
            if file_digest(stream, "sha256").hexdigest() != expected:
                raise ValueError(f"{name}: release checksum mismatch")

    now = datetime.now(timezone.utc).isoformat(timespec="seconds")
    download = f"{REPO}/releases/download/{tag}"
    snapshots = {}
    for path in sorted(assets.glob("abi-manifest-*.json")):
        abi = read(path)
        sdk = f'hya-abi-sdk-{abi["abi_id"]}.tar.gz'
        if sdk not in checksums:
            raise ValueError(f"{sdk}: missing SDK checksum")
        snapshots[abi["target"]] = abi
        snapshot_path = Path("v1/abi") / f'{abi["abi_digest"]}.json'
        known_hya_versions = set(hya_versions)
        if snapshot_path.exists():
            known_hya_versions.update(read(snapshot_path).get("hya_versions", []))
        if "hya_version" in abi:
            known_hya_versions.add(abi["hya_version"])
        if "abi_semver" in abi:
            abi_sdk_url = (
                f'{HYA_REPO}/releases/download/abi-v{abi["abi_semver"]}/'
                f'hya-abi-sdk-{abi["abi_id"]}-{abi["target"]}.tar.gz'
            )
        else:
            abi_sdk_url = f"{download}/{sdk}"
        write(snapshot_path,
              dict(schema_version=1, abi_version=abi["abi_version"],
                   abi_digest=abi["abi_digest"], abi_id=abi["abi_id"],
                   target=abi["target"], rustc=abi["rustc"],
                   hya_versions=sorted(known_hya_versions),
                   abi_sdk_url=abi_sdk_url))

    records = defaultdict(list)
    for path in sorted(assets.glob("inventory-*.json")):
        target = path.stem.removeprefix("inventory-")
        for item in read(path):
            records[item["id"]].append((target, item))
    if len(records) < 30 or len(snapshots) != 3:
        raise ValueError("expected at least 30 bundles and ABI snapshots for three targets")

    index = []
    for bundle_id, entries in sorted(records.items()):
        publisher, name = bundle_id.split("/")
        row = entries[0][1]
        version = row["version"]
        kind = row["runtime_kind"]
        native = kind == "native"
        targets = sorted(target for target, _ in entries)
        if targets != (sorted(snapshots) if native else ["any"]):
            raise ValueError(f"{bundle_id}: incomplete target inventory")
        artifacts = []
        for target, item in entries:
            if {k: v for k, v in item.items() if k != "filename"} != {
                k: v for k, v in row.items() if k != "filename"
            }:
                raise ValueError(f"{bundle_id}: target inventories disagree")
            filename = item["filename"]
            signature = f"{filename}.sigstore.json"
            if signature not in checksums:
                raise ValueError(f"{filename}: missing detached proof")
            artifact = dict(target=target, filename=filename, download_url=f"{download}/{filename}",
                            sha256=checksums[filename], size_bytes=(assets / filename).stat().st_size,
                            sigstore_bundle_url=f"{download}/{signature}")
            if native:
                artifact.update(abi_version=snapshots[target]["abi_version"],
                                abi_digest=snapshots[target]["abi_digest"])
            artifacts.append(artifact)
        release = dict(version=version, published_at=now, requires=row["requires"],
                       runtime_kind=kind, artifacts=artifacts)
        if native:
            release["source"] = dict(git_url=f"{REPO}.git", commit=commit, subdir=row["subdir"],
                                     crate_dir=row["crate_dir"], abi_version=artifacts[0]["abi_version"])
        write(Path("v1/bundles") / f"{bundle_id}.json",
              dict(schema_version=1, id=bundle_id, publisher=publisher, trust_tier="official",
                   versions=[release]))
        index.append(dict(id=bundle_id, publisher=publisher, name=name, summary=row["summary"],
                          runtime_kind=kind, has_tui=row["has_tui"], trust_tier="official",
                          capabilities=row["capabilities"], latest_version=version, tags=[],
                          supported_targets=targets, supports_source_build=native))
    write(Path("v1/index.json"),
          dict(schema_version=1, generated_at=now, profiles=["default", "minimal", "providers", "tui"],
               bundles=index))


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description="Import an official hya-bundles release.")
    parser.add_argument("directory", type=Path)
    parser.add_argument("tag")
    parser.add_argument("commit")
    parser.add_argument("--hya-version", action="append", default=[],
                        help="Compatible hya host version(s) to record on decoupled ABI snapshots")
    args = parser.parse_args()
    main(args.directory, args.tag, args.commit, args.hya_version)
