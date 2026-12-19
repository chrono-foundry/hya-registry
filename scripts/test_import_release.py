"""Exercise release ingestion against a copy of the published v1 catalog."""
from contextlib import chdir
from hashlib import sha256
from importlib.util import module_from_spec, spec_from_file_location
import json
from pathlib import Path
import shutil
from tempfile import TemporaryDirectory
import unittest

from registry_metadata import NATIVE_TARGETS, V2_PROFILE_ADDITIONS, V2_PROFILE_REMOVALS, read, write

SCRIPTS = Path(__file__).resolve().parent
SPEC = spec_from_file_location("import_release", SCRIPTS / "import-release.py")
IMPORTER = module_from_spec(SPEC)
SPEC.loader.exec_module(IMPORTER)

VAL_SPEC = spec_from_file_location("validate_registry", SCRIPTS / "validate-registry.py")
VALIDATOR = module_from_spec(VAL_SPEC)
VAL_SPEC.loader.exec_module(VALIDATOR)


def contents(root):
    return {path.relative_to(root): path.read_bytes() for path in root.rglob("*") if path.is_file()}


class ImportReleaseTest(unittest.TestCase):
    def setUp(self):
        scratch = self.enterContext(TemporaryDirectory())
        self.enterContext(chdir(scratch))
        shutil.copytree(SCRIPTS.parent / "v1", "v1")
        shutil.copytree(SCRIPTS.parent / ".well-known", ".well-known")
        self.index = read(Path("v1/index.json"))
        self.legacy = contents(Path("v1"))
        self.discovery = contents(Path(".well-known"))

    def make_assets(self, major, version, *, local=False, build="", sdk_version=None):
        assets = Path("assets-" + ("local" if local else str(major)) + "-" + version + build)
        assets.mkdir()
        targets = {"x86_64-unknown-linux-gnu"} if local else NATIVE_TARGETS
        for target in sorted(targets | {"any"}):
            inventory = []
            v2_only = [dict(id=id_, name=id_.split("/")[1], runtime_kind="native", summary="",
                            capabilities=["providers"], has_tui=False)
                       for id_ in sorted({b for extra in V2_PROFILE_ADDITIONS.values() for b in extra})]
            for entry in self.index["bundles"] + (v2_only if major == 3 else []):
                kind = entry["runtime_kind"]
                if (kind == "native") == (target == "any"):
                    continue
                filename = f'{entry["id"].replace("/", "--")}-{target}.hyabundle'
                (assets / filename).write_bytes(f"fixture: {version}{build} {filename}".encode())
                if not local:
                    (assets / f"{filename}.sigstore.json").write_text("detached proof fixture")
                row = dict(id=entry["id"], summary=entry["summary"], version=version,
                           runtime_kind=kind, filename=filename,
                           capabilities=entry["capabilities"], has_tui=entry["has_tui"],
                           requires=[], crate_dir="native", subdir=f'bundles/{entry["name"]}')
                if kind == "native":
                    row["abi_version"] = major
                    if major == 3:
                        row.update(encoding="protobuf", required_interfaces=[
                            dict(interface_id=1, min_revision=1)
                        ], optional_interfaces=[])
                        if sdk_version is not None:
                            row["sdk_version"] = sdk_version
                inventory.append(row)
            write(assets / f"inventory-{target}.json", inventory)
            if major == 2 and target != "any":
                legacy = read(Path("v1/bundles/hya/multi-agent.json"))
                artifact = next(a for a in legacy["versions"][0]["artifacts"] if a["target"] == target)
                abi = read(Path("v1/abi") / (artifact["abi_digest"] + ".json"))
                write(assets / f"abi-manifest-{target}.json", abi)
                (assets / f'hya-abi-sdk-{abi["abi_id"]}.tar.gz').write_bytes(b"SDK fixture")
        if major == 3 and not local and sdk_version is None:
            for target in targets:
                (assets / f"hya-abi-v3-sdk-0.1.0-{target}.tar.gz").write_bytes(b"SDK v3 fixture")
        files = contents(assets)
        (assets / "SHA256SUMS").write_text("".join(
            f"{sha256(data).hexdigest()}  {path}\n" for path, data in files.items()
        ))
        return assets

    def test_v1_rebuilt_published_version_is_rejected_and_new_release_preserves_history(self):
        rebuilt = self.make_assets(2, "0.1.0")
        with self.assertRaisesRegex(ValueError, "differs from the published one"):
            IMPORTER.main(rebuilt, "v0.1.0", "a" * 40)
        self.assertEqual(contents(Path("v1")), self.legacy)

        newer = self.make_assets(2, "0.1.1")
        IMPORTER.main(newer, "v0.1.1", "b" * 40)
        for path, data in self.legacy.items():
            if path.parts[0] == "bundles":
                version = read(Path("v1") / path)["versions"]
                self.assertEqual([entry["version"] for entry in version], ["0.1.1", "0.1.0"])
                self.assertEqual(version[1:], json.loads(data)["versions"])
            elif path != Path("index.json"):
                self.assertEqual((Path("v1") / path).read_bytes(), data, path)
        self.assertFalse(Path("v2").exists())

    def test_v2_local_import_keeps_v1_byte_identical(self):
        assets = self.make_assets(3, "0.2.0", local=True)
        IMPORTER.main(assets, protocol=2, local=True)
        self.assertEqual(contents(Path("v1")), self.legacy)
        self.assertEqual(contents(Path(".well-known")), self.discovery)
        bundle = read(Path("v2/bundles/hya/multi-agent.json"))
        self.assertEqual(bundle["trust_tier"], "local")
        [archive] = bundle["versions"][0]["artifacts"]
        self.assertEqual(archive["target"], "x86_64-unknown-linux-gnu")
        self.assertEqual(archive["abi_major"], 3)
        self.assertNotIn("abi_digest", archive)
        self.assertNotIn("sigstore_bundle_url", archive)
        self.assertIn("hya/multi-agent", read(Path("v2/profiles/default.json"))["bundles"])
        self.assertIn("hya/openai-oauth", read(Path("v2/profiles/providers.json"))["bundles"])
        ids = lambda path: {spec.split("@", 1)[0] for spec in read(path)["bundles"]}
        for name, removed in V2_PROFILE_REMOVALS.items():
            # Left out of the v2 profile, still in the v1 profile and the v2 catalog.
            self.assertFalse(set(removed) & ids(Path(f"v2/profiles/{name}.json")), name)
            self.assertLessEqual(set(removed), ids(Path(f"v1/profiles/{name}.json")), name)
            for id_ in removed:
                self.assertTrue(Path(f"v2/bundles/{id_}.json").exists(), id_)

    def test_v2_signed_import_replaces_local_preview_and_keeps_v1_byte_identical(self):
        IMPORTER.main(self.make_assets(3, "0.2.0", local=True), protocol=2, local=True)
        IMPORTER.main(self.make_assets(3, "0.2.0"), "v0.2.0", "c" * 40, protocol=2)
        self.assertEqual(contents(Path("v1")), self.legacy)
        self.assertEqual(contents(Path(".well-known")), self.discovery)
        bundle = read(Path("v2/bundles/hya/multi-agent.json"))
        self.assertEqual(bundle["trust_tier"], "official")
        [release] = bundle["versions"]
        self.assertEqual({a["target"] for a in release["artifacts"]}, NATIVE_TARGETS)
        self.assertTrue(all(a["sigstore_bundle_url"].endswith(".sigstore.json")
                            for a in release["artifacts"]))
        self.assertEqual(release["source"]["required_interfaces"],
                         release["artifacts"][0]["required_interfaces"])
        shutil.copy2("v1/advisories.json", "v2/advisories.json")
        shutil.copy2("v1/advisories.json.sigstore.json", "v2/advisories.json.sigstore.json")
        VALIDATOR.validate_catalog(1)
        VALIDATOR.validate_catalog(2)

    def test_v2_reimport_keeps_manifests_and_rejects_rebuilt_bytes(self):
        assets = self.make_assets(3, "0.2.0")
        IMPORTER.main(assets, "v0.2.0", "c" * 40, protocol=2)
        bundles = contents(Path("v2/bundles"))
        IMPORTER.main(assets, "v0.2.0", "c" * 40, protocol=2)
        self.assertEqual(contents(Path("v2/bundles")), bundles)
        published = contents(Path("v2"))
        rebuilt = self.make_assets(3, "0.2.0", build="+rebuilt")
        with self.assertRaisesRegex(ValueError, r"@0\.2\.0: .+ differs from the published one"):
            IMPORTER.main(rebuilt, "v0.2.1", "d" * 40, protocol=2)
        self.assertEqual(contents(Path("v2")), published)

    def test_v2_rejects_unpublishable_sdk_versions_before_writing(self):
        for index, sdk in enumerate(("1.0.0-rc.1", "1.0.0+build", "01.0.0", 1)):
            with self.subTest(sdk=sdk):
                assets = self.make_assets(3, f"0.2.{index}", sdk_version=sdk)
                with self.assertRaisesRegex(ValueError, "canonical SDK"):
                    IMPORTER.main(assets, f"v0.2.{index}", "c" * 40, protocol=2)
                self.assertFalse(Path("v2").exists())

    def test_v2_signed_import_with_sdk_version_uses_independent_release_urls(self):
        assets = self.make_assets(3, "0.2.0", sdk_version="1.0.0")
        IMPORTER.main(assets, "v0.2.0", "c" * 40, protocol=2)
        bundle = read(Path("v2/bundles/hya/multi-agent.json"))
        source = bundle["versions"][0]["source"]
        base = "https://github.com/chrono-foundry/hya/releases/download/sdk-v1.0.0"
        self.assertEqual(source["sdk_version"], "1.0.0")
        self.assertEqual(
            source["abi_sdk_url_template"],
            f"{base}/hya-abi-v3-sdk-1.0.0-{{target}}.tar.gz",
        )
        self.assertEqual(
            source["compatible_abi_sdk"],
            f"{base}/hya-abi-v3-sdk-1.0.0-x86_64-unknown-linux-gnu.tar.gz",
        )
        shutil.copy2("v1/advisories.json", "v2/advisories.json")
        shutil.copy2("v1/advisories.json.sigstore.json", "v2/advisories.json.sigstore.json")
        VALIDATOR.validate_catalog(2)
        path = Path("v2/bundles/hya/multi-agent.json")
        document = read(path)
        path.write_text(path.read_text().replace("1.0.0", "1.0.0-rc.1"))
        with self.assertRaisesRegex(ValueError, "canonical SDK"):
            VALIDATOR.validate_catalog(2)
        document["versions"][0]["source"]["compatible_abi_sdk"] = (
            f"{base}/hya-abi-v3-sdk-1.0.0-aarch64-apple-darwin.tar.gz"
        )
        write(path, document)
        with self.assertRaisesRegex(ValueError, "invalid compatible ABI SDK fallback URL"):
            VALIDATOR.validate_catalog(2)

    def test_v2_host_requirement_applies_only_to_added_releases(self):
        IMPORTER.main(self.make_assets(3, "0.2.0"), "v0.2.0", "c" * 40, protocol=2)
        IMPORTER.main(self.make_assets(3, "0.2.1"), "v0.2.1", "d" * 40, protocol=2,
                      hya_version_req=">=0.67.3")
        newest, oldest = read(Path("v2/bundles/hya/multi-agent.json"))["versions"]
        self.assertEqual(newest["hya_version_req"], ">=0.67.3")
        self.assertNotIn("hya_version_req", oldest)
        with self.assertRaisesRegex(ValueError, "minimum host version"):
            IMPORTER.main(self.make_assets(3, "0.2.2"), "v0.2.2", "e" * 40, protocol=2,
                          hya_version_req="^0.67")

    def test_validator_blocks_local_preview_by_default_and_allows_explicit_opt_in(self):
        IMPORTER.main(self.make_assets(3, "0.2.0", local=True), protocol=2, local=True)
        shutil.copy2("v1/advisories.json", "v2/advisories.json")
        shutil.copy2("v1/advisories.json.sigstore.json", "v2/advisories.json.sigstore.json")
        with self.assertRaisesRegex(ValueError, "local preview catalog cannot be published"):
            VALIDATOR.validate_catalog(2)
        VALIDATOR.validate_catalog(2, allow_local=True)

    def test_v1_import_merges_explicit_hya_version_into_existing_snapshot(self):
        assets = self.make_assets(2, "0.1.1")
        IMPORTER.main(assets, "v0.1.1", "a" * 40, hya_versions=("0.55.9",))
        legacy = read(Path("v1/bundles/hya/multi-agent.json"))
        for artifact in legacy["versions"][0]["artifacts"]:
            snapshot = read(Path("v1/abi") / (artifact["abi_digest"] + ".json"))
            self.assertIn("0.55.9", snapshot["hya_versions"])


if __name__ == "__main__":
    unittest.main()
