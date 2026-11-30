"""Check the published registry's v1 document shapes and cross references."""
import json
from pathlib import Path
import re
from urllib.parse import urlsplit


def document(path, **fields):
    data = json.loads(Path(path).read_text())
    validate(data, fields)
    if data.get("schema_version", data.get("protocol_version")) != 1:
        raise ValueError(f"{path}: expected schema version 1")
    return data


def validate(data, fields):
    if data.keys() != fields.keys():
        raise ValueError(f"unexpected document fields: {data.keys() ^ fields.keys()}")
    for key, expected in fields.items():
        if type(data[key]) is not expected:
            raise ValueError(f"{key}: expected {expected.__name__}")
        if key.endswith(("_url", "_url_template")):
            url = urlsplit(data[key])
            if url.scheme != "https" or not url.hostname or url.username or url.password:
                raise ValueError(f"{key}: expected an HTTPS URL")
        if key in {"abi_digest", "sha256"} and not re.fullmatch("[0-9a-f]{64}", data[key]):
            raise ValueError(f"{key}: expected a lowercase 64-digit digest")


document(".well-known/hya-registry.json", protocol_version=int, name=str, display_name=str,
         index_url=str, bundle_url_template=str, profile_url_template=str, abi_url_template=str,
         advisories_url=str)
index = document("v1/index.json", schema_version=int, generated_at=str, profiles=list, bundles=list)
advisories = document("v1/advisories.json", schema_version=int, generated_at=str, advisories=list)
for advisory in advisories["advisories"]:
    validate(advisory, dict(bundle_id=str, version=str, sha256=str, severity=str, reason=str))
proof = json.loads(Path("v1/advisories.json.sigstore.json").read_text())
if not {"mediaType", "verificationMaterial", "dsseEnvelope"} <= proof.keys():
    raise ValueError("expected a Sigstore DSSE bundle")

ids = {entry["id"] for entry in index["bundles"]}
if len(ids) != len(index["bundles"]):
    raise ValueError("duplicate bundle IDs")
for entry in index["bundles"]:
    validate(entry, dict(id=str, publisher=str, name=str, summary=str, runtime_kind=str,
                         has_tui=bool, trust_tier=str, capabilities=list, latest_version=str,
                         tags=list, supported_targets=list, supports_source_build=bool))
    bundle_id = entry["id"]
    if (not re.fullmatch(r"[a-z0-9-]+/[a-z0-9-]+", bundle_id)
            or bundle_id != f'{entry["publisher"]}/{entry["name"]}'):
        raise ValueError(f"{bundle_id}: inconsistent identity")
    bundle = document(f"v1/bundles/{bundle_id}.json", schema_version=int, id=str, publisher=str,
                      trust_tier=str, versions=list)
    if any(bundle[key] != entry[key] for key in ("id", "publisher", "trust_tier")):
        raise ValueError(f"{bundle_id}: manifest differs from index")
    versions = {version["version"] for version in bundle["versions"]}
    if entry["latest_version"] not in versions:
        raise ValueError(f"{bundle_id}: latest release missing")
    for release in bundle["versions"]:
        native = release["runtime_kind"] == "native"
        fields = dict(version=str, published_at=str, requires=list, runtime_kind=str, artifacts=list)
        if native:
            fields["source"] = dict
        validate(release, fields)
        if native:
            source = release["source"]
            validate(source, dict(git_url=str, commit=str, subdir=str, crate_dir=str, abi_version=int))
            if not re.fullmatch("[0-9a-f]{40}", source["commit"]):
                raise ValueError(f"{bundle_id}: source must pin a commit")
        for spec in release["requires"]:
            if spec.split("@", 1)[0] not in ids:
                raise ValueError(f"{bundle_id}: missing dependency {spec}")
        for artifact in release["artifacts"]:
            fields = dict(target=str, filename=str, download_url=str, sha256=str,
                          size_bytes=int, sigstore_bundle_url=str)
            if native:
                fields.update(abi_version=int, abi_digest=str)
            validate(artifact, fields)
            if artifact["size_bytes"] < 1:
                raise ValueError(f"{bundle_id}: empty artifact")
            if native:
                snapshot = document(f'v1/abi/{artifact["abi_digest"]}.json', schema_version=int,
                                    abi_version=int, abi_digest=str, abi_id=str, target=str,
                                    rustc=str, hya_versions=list, abi_sdk_url=str)
                if any(snapshot[key] != artifact[key] for key in ("target", "abi_digest", "abi_version")):
                    raise ValueError(f"{bundle_id}: mismatched ABI")
            elif artifact["target"] != "any":
                raise ValueError(f"{bundle_id}: expected a portable artifact")

for name in index["profiles"]:
    if not re.fullmatch("[a-z0-9-]+", name):
        raise ValueError(f"invalid profile name {name}")
    profile = document(f"v1/profiles/{name}.json", schema_version=int, name=str,
                       version=str, description=str, bundles=list)
    if profile["name"] != name or any(spec.split("@", 1)[0] not in ids for spec in profile["bundles"]):
        raise ValueError(f"{name}: invalid profile or missing bundle reference")
