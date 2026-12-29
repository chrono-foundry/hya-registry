"""Exercise release ingestion against a copy of the published v1 catalog."""
from contextlib import chdir
from hashlib import sha256
from importlib.util import module_from_spec, spec_from_file_location
import json
from pathlib import Path
import shutil
from tempfile import TemporaryDirectory
import unittest

from registry_metadata import (
    BASE_SDK_FEATURES, NATIVE_TARGETS, UNIFIED_BUS_SDK_FEATURES, V2_PROFILE_ADDITIONS,
    V2_PROFILE_REMOVALS, read, validate_mounts, write,
)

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

    def make_assets(self, major, version, *, local=False, build="", sdk_version=None,
                    sdk_features=None, mounts_by_id=None, required_interfaces_by_id=None,
                    optional_interfaces_by_id=None):
        assets = Path("assets-" + ("local" if local else str(major)) + "-" + version + build)
        assets.mkdir()
        targets = {"x86_64-unknown-linux-gnu"} if local else NATIVE_TARGETS
        mounts_by_id = mounts_by_id or {}
        required_interfaces_by_id = required_interfaces_by_id or {}
        optional_interfaces_by_id = optional_interfaces_by_id or {}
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
                if entry["id"] in mounts_by_id:
                    row["mounts"] = mounts_by_id[entry["id"]]
                if kind == "native":
                    row["abi_version"] = major
                    if major == 3:
                        req_ifaces = required_interfaces_by_id.get(
                            entry["id"], [dict(interface_id=1, min_revision=1)]
                        )
                        opt_ifaces = optional_interfaces_by_id.get(entry["id"], [])
                        row.update(encoding="protobuf", required_interfaces=req_ifaces,
                                   optional_interfaces=opt_ifaces)
                        if sdk_version is not None:
                            row["sdk_version"] = sdk_version
                        if sdk_features is not None:
                            row["sdk_features"] = list(sdk_features)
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

    def test_v2_import_takes_only_the_bundles_a_partial_release_carries(self):
        IMPORTER.main(self.make_assets(3, "0.2.0"), "v0.2.0", "c" * 40, protocol=2)
        before = contents(Path("v2/bundles"))
        assets = self.make_assets(3, "0.2.1")
        changed = "hya--multi-agent-"
        lines = (assets / "SHA256SUMS").read_text().splitlines(keepends=True)
        partial = [line for line in lines if ".hyabundle" not in line or changed in line]
        (assets / "SHA256SUMS").write_text("".join(partial))
        IMPORTER.main(assets, "v0.2.1", "d" * 40, protocol=2)
        after = contents(Path("v2/bundles"))
        path = Path("hya/multi-agent.json")
        self.assertEqual([p for p in after if after[p] != before.get(p)], [path])
        self.assertEqual([v["version"] for v in json.loads(after[path])["versions"]], ["0.2.1", "0.2.0"])

        missing = [line for line in partial if f"{changed}aarch64-apple-darwin.hyabundle\n" not in line]
        (assets / "SHA256SUMS").write_text("".join(missing))
        with self.assertRaisesRegex(ValueError, "missing release archive"):
            IMPORTER.main(assets, "v0.2.1", "d" * 40, protocol=2)
        (assets / "SHA256SUMS").write_text("".join(line for line in lines if ".hyabundle" not in line))
        with self.assertRaisesRegex(ValueError, "no archive of a listed bundle"):
            IMPORTER.main(assets, "v0.2.1", "d" * 40, protocol=2)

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

    def test_v2_valid_mounts_sdk_v4_0_features_and_host_gating(self):
        v40_features = sorted(BASE_SDK_FEATURES | UNIFIED_BUS_SDK_FEATURES)
        mounts_by_id = {
            "hya/multi-agent": {
                "exports": [
                    {
                        "point": "hya.api/multi-agent",
                        "topology": "exclusive",
                        "mode": "scoped",
                        "replaces": ["builtin"],
                        "streams": True,
                    },
                    {
                        "point": "hya.hook/chat.params",
                        "topology": "pipeline",
                        "mode": "scoped",
                        "after": ["hya/compaction"],
                    },
                    {
                        "point": "hya.hook/hya/multi-agent:spawn",
                        "topology": "pipeline",
                        "mode": "scoped",
                    },
                    {
                        "point": "hya.hook/session.start",
                        "topology": "fan_out",
                        "mode": "pure",
                    },
                    {
                        "point": "hya.events/team.status",
                        "topology": "fan_out",
                        "mode": "pure",
                    },
                    {
                        "point": "loop.eval/verify",
                        "topology": "exclusive",
                        "mode": "pure",
                        "contract": {
                            "namespace": "loop.eval",
                            "operation": "verify",
                            "major": 1,
                            "revision": 1,
                            "schema_sha256": "a" * 64,
                        },
                    },
                ],
            },
            "hya/core-skills": {
                "exports": [
                    {
                        "point": "hya.skill/code-review",
                        "topology": "exclusive",
                        "mode": "pure",
                    }
                ],
            },
        }
        req_ifaces = {
            "hya/multi-agent": [
                {"interface_id": 1, "min_revision": 1},
                {"interface_id": 16, "min_revision": 2},
                {"interface_id": 112, "min_revision": 2},
            ]
        }
        assets = self.make_assets(
            3, "0.3.0",
            sdk_version="4.0.0",
            sdk_features=v40_features,
            mounts_by_id=mounts_by_id,
            required_interfaces_by_id=req_ifaces,
        )
        IMPORTER.main(
            assets, "v0.7.0", "f" * 40, protocol=2, hya_version_req=">=0.68.0, <1.0.0"
        )
        bundle = read(Path("v2/bundles/hya/multi-agent.json"))
        release = bundle["versions"][0]
        self.assertEqual(release["hya_version_req"], ">=0.68.0, <1.0.0")
        self.assertEqual(release["mounts"], mounts_by_id["hya/multi-agent"])
        self.assertEqual(release["source"]["sdk_version"], "4.0.0")
        self.assertEqual(release["source"]["sdk_features"], v40_features)
        shutil.copy2("v1/advisories.json", "v2/advisories.json")
        shutil.copy2("v1/advisories.json.sigstore.json", "v2/advisories.json.sigstore.json")
        VALIDATOR.validate_catalog(1)
        VALIDATOR.validate_catalog(2)

    def test_v2_rejects_invalid_mounts_and_reserved_namespaces(self):
        invalid_cases = [
            (
                "reserved hya bare namespace",
                {"exports": [{"point": "hya/read", "topology": "exclusive", "mode": "pure"}]},
                "reserved mount namespace",
            ),
            (
                "unknown hya system kind",
                {"exports": [{"point": "hya.secret/foo", "topology": "exclusive", "mode": "pure"}]},
                "reserved or unknown system mount kind",
            ),
            (
                "reserved host namespace",
                {"exports": [{"point": "host/store", "topology": "exclusive", "mode": "pure"}]},
                "reserved mount namespace",
            ),
            (
                "reserved host prefixed namespace",
                {"exports": [{"point": "host.session/read", "topology": "exclusive", "mode": "pure"}]},
                "reserved mount namespace",
            ),
            (
                "reserved kernel tool todo",
                {"exports": [{"point": "hya.tool/todo", "topology": "exclusive", "mode": "scoped"}]},
                "reserved kernel tool mount",
            ),
            (
                "reserved kernel tool rewrite",
                {"exports": [{"point": "hya.tool/rewrite", "topology": "exclusive", "mode": "scoped"}]},
                "reserved kernel tool mount",
            ),
            (
                "reserved contract namespace",
                {
                    "exports": [
                        {
                            "point": "hya.api/demo",
                            "topology": "exclusive",
                            "mode": "pure",
                            "contract": {
                                "namespace": "host.bus",
                                "operation": "call",
                                "major": 1,
                                "revision": 1,
                            },
                        }
                    ]
                },
                "reserved mount namespace",
            ),
            (
                "invalid topology",
                {"exports": [{"point": "hya.tool/read", "topology": "broadcast", "mode": "pure"}]},
                "invalid topology",
            ),
            (
                "invalid mode",
                {"exports": [{"point": "hya.tool/read", "topology": "exclusive", "mode": "direct"}]},
                "invalid mode",
            ),
            (
                "replaces on pipeline",
                {
                    "exports": [
                        {
                            "point": "hya.hook/chat.params",
                            "topology": "pipeline",
                            "mode": "scoped",
                            "replaces": ["builtin"],
                        }
                    ]
                },
                "replaces is only valid for exclusive",
            ),
            (
                "before on exclusive",
                {
                    "exports": [
                        {
                            "point": "hya.api/multi-agent",
                            "topology": "exclusive",
                            "mode": "scoped",
                            "before": ["hya/compaction"],
                        }
                    ]
                },
                "before/after are only valid for pipeline",
            ),
            (
                "invalid peer ID",
                {
                    "exports": [
                        {
                            "point": "hya.api/multi-agent",
                            "topology": "exclusive",
                            "mode": "scoped",
                            "replaces": ["not-a-bundle"],
                        }
                    ]
                },
                "invalid peer ID",
            ),
            (
                "mounts.consumes is disallowed",
                {
                    "exports": [],
                    "consumes": [{"point": "hya.tool/read"}],
                },
                r"mounts: unexpected fields \['consumes'\]",
            ),
            (
                "contract point mismatch",
                {
                    "exports": [
                        {
                            "point": "acme.eval/run",
                            "topology": "exclusive",
                            "mode": "pure",
                            "contract": {
                                "namespace": "acme.eval",
                                "operation": "other",
                                "major": 1,
                                "revision": 1,
                            },
                        }
                    ]
                },
                "does not match mount point",
            ),
        ]
        for idx, (label, bad_mounts, pattern) in enumerate(invalid_cases):
            with self.subTest(case=label):
                assets = self.make_assets(
                    3, f"0.4.{idx}",
                    mounts_by_id={"hya/multi-agent": bad_mounts},
                )
                with self.assertRaisesRegex(ValueError, pattern):
                    IMPORTER.main(
                        assets, f"v0.8.{idx}", "a" * 40, protocol=2, hya_version_req=">=0.68.0"
                    )
                self.assertFalse(Path("v2").exists())

    def test_v2_rejects_mount_cycles_single_and_cross_bundle(self):
        # Single-bundle self-cycle in replaces
        assets = self.make_assets(
            3, "0.5.0",
            mounts_by_id={
                "hya/multi-agent": {
                    "exports": [
                        {
                            "point": "hya.api/multi-agent",
                            "topology": "exclusive",
                            "mode": "scoped",
                            "replaces": ["hya/multi-agent"],
                        }
                    ]
                }
            },
        )
        with self.assertRaisesRegex(ValueError, "self-reference cycle"):
            IMPORTER.main(assets, "v0.9.0", "a" * 40, protocol=2, hya_version_req=">=0.68.0")
        self.assertFalse(Path("v2").exists())

        # Single-bundle direct before/after overlap cycle
        assets = self.make_assets(
            3, "0.5.1",
            mounts_by_id={
                "hya/multi-agent": {
                    "exports": [
                        {
                            "point": "hya.hook/chat.params",
                            "topology": "pipeline",
                            "mode": "scoped",
                            "before": ["hya/compaction"],
                            "after": ["hya/compaction"],
                        }
                    ]
                }
            },
        )
        with self.assertRaisesRegex(ValueError, "pipeline ordering cycle"):
            IMPORTER.main(assets, "v0.9.1", "a" * 40, protocol=2, hya_version_req=">=0.68.0")
        self.assertFalse(Path("v2").exists())

        # Cross-bundle replaces cycle (hya/multi-agent <-> hya/compaction)
        assets = self.make_assets(
            3, "0.5.2",
            mounts_by_id={
                "hya/multi-agent": {
                    "exports": [
                        {
                            "point": "hya.tool/custom",
                            "topology": "exclusive",
                            "mode": "scoped",
                            "replaces": ["hya/compaction"],
                        }
                    ]
                },
                "hya/compaction": {
                    "exports": [
                        {
                            "point": "hya.tool/custom",
                            "topology": "exclusive",
                            "mode": "scoped",
                            "replaces": ["hya/multi-agent"],
                        }
                    ]
                },
            },
        )
        with self.assertRaisesRegex(ValueError, "replaces: cycle detected"):
            IMPORTER.main(assets, "v0.9.2", "a" * 40, protocol=2, hya_version_req=">=0.68.0")
        self.assertFalse(Path("v2").exists())

        # Cross-bundle pipeline ordering cycle (A before B, B before A)
        assets = self.make_assets(
            3, "0.5.3",
            mounts_by_id={
                "hya/multi-agent": {
                    "exports": [
                        {
                            "point": "hya.hook/chat.params",
                            "topology": "pipeline",
                            "mode": "scoped",
                            "before": ["hya/compaction"],
                        }
                    ]
                },
                "hya/compaction": {
                    "exports": [
                        {
                            "point": "hya.hook/chat.params",
                            "topology": "pipeline",
                            "mode": "scoped",
                            "before": ["hya/multi-agent"],
                        }
                    ]
                },
            },
        )
        with self.assertRaisesRegex(ValueError, "pipeline ordering: cycle detected"):
            IMPORTER.main(assets, "v0.9.3", "a" * 40, protocol=2, hya_version_req=">=0.68.0")
        self.assertFalse(Path("v2").exists())

        # Validator also catches a manually injected cross-bundle cycle
        valid_assets = self.make_assets(
            3, "0.5.4",
            mounts_by_id={
                "hya/multi-agent": {
                    "exports": [
                        {
                            "point": "hya.hook/chat.params",
                            "topology": "pipeline",
                            "mode": "scoped",
                            "after": ["hya/compaction"],
                        }
                    ]
                }
            },
        )
        IMPORTER.main(valid_assets, "v0.9.4", "a" * 40, protocol=2, hya_version_req=">=0.68.0")
        shutil.copy2("v1/advisories.json", "v2/advisories.json")
        shutil.copy2("v1/advisories.json.sigstore.json", "v2/advisories.json.sigstore.json")
        VALIDATOR.validate_catalog(2)
        compaction_path = Path("v2/bundles/hya/compaction.json")
        compaction_doc = read(compaction_path)
        compaction_doc["versions"][0]["mounts"] = {
            "exports": [
                {
                    "point": "hya.hook/chat.params",
                    "topology": "pipeline",
                    "mode": "scoped",
                    "after": ["hya/multi-agent"],
                }
            ]
        }
        write(compaction_path, compaction_doc)
        with self.assertRaisesRegex(ValueError, "pipeline ordering: cycle detected"):
            VALIDATOR.validate_catalog(2)

    def test_v2_sdk_features_and_host_version_gating(self):
        # Unified bus features rejected on sdk 1.0.0
        assets = self.make_assets(
            3, "0.6.0", sdk_version="1.0.0", sdk_features=["binary_driver", "unified_mounts"]
        )
        with self.assertRaisesRegex(ValueError, "require sdk_version >= 4.0.0"):
            IMPORTER.main(assets, "v0.10.0", "a" * 40, protocol=2, hya_version_req=">=0.68.0")
        self.assertFalse(Path("v2").exists())

        # sdk 4.0.0 with incomplete sdk_features rejected
        assets = self.make_assets(
            3, "0.6.1", sdk_version="4.0.0", sdk_features=["binary_driver", "unified_mounts"]
        )
        with self.assertRaisesRegex(ValueError, "must declare unified bus features"):
            IMPORTER.main(assets, "v0.10.1", "a" * 40, protocol=2, hya_version_req=">=0.68.0")
        self.assertFalse(Path("v2").exists())

        # Unknown sdk_feature rejected
        assets = self.make_assets(
            3, "0.6.2",
            sdk_version="4.0.0",
            sdk_features=sorted(BASE_SDK_FEATURES | UNIFIED_BUS_SDK_FEATURES | {"bogus_feature"}),
        )
        with self.assertRaisesRegex(ValueError, "unsupported SDK feature"):
            IMPORTER.main(assets, "v0.10.2", "a" * 40, protocol=2, hya_version_req=">=0.68.0")
        self.assertFalse(Path("v2").exists())

        # mounts without hya_version_req rejected
        assets = self.make_assets(
            3, "0.6.3",
            mounts_by_id={
                "hya/multi-agent": {
                    "exports": [
                        {"point": "hya.api/multi-agent", "topology": "exclusive", "mode": "scoped"}
                    ]
                }
            },
        )
        with self.assertRaisesRegex(ValueError, "require hya_version_req >=0.68.0"):
            IMPORTER.main(assets, "v0.10.3", "a" * 40, protocol=2)
        with self.assertRaisesRegex(ValueError, "is too low"):
            IMPORTER.main(assets, "v0.10.3", "a" * 40, protocol=2, hya_version_req=">=0.67.3")
        self.assertFalse(Path("v2").exists())

        # 16@2 or 112@2 required interfaces require >=0.68.0
        for idx, iface_id in enumerate((16, 112)):
            assets = self.make_assets(
                3, f"0.6.{4 + idx}",
                required_interfaces_by_id={
                    "hya/multi-agent": [{"interface_id": iface_id, "min_revision": 2}]
                },
            )
            with self.assertRaisesRegex(ValueError, "require hya_version_req >=0.68.0"):
                IMPORTER.main(assets, f"v0.10.{4 + idx}", "a" * 40, protocol=2)
            with self.assertRaisesRegex(ValueError, "is too low"):
                IMPORTER.main(
                    assets, f"v0.10.{4 + idx}", "a" * 40, protocol=2, hya_version_req=">=0.67.4"
                )
        self.assertFalse(Path("v2").exists())

        # 16@1 required and 16@2 optional remain accepted on pre-0.68 hosts
        assets = self.make_assets(
            3, "0.6.7",
            sdk_version="1.0.0",
            required_interfaces_by_id={
                "hya/multi-agent": [{"interface_id": 16, "min_revision": 1}]
            },
            optional_interfaces_by_id={
                "hya/compaction": [{"interface_id": 16, "min_revision": 2}]
            },
        )
        IMPORTER.main(assets, "v0.10.7", "a" * 40, protocol=2, hya_version_req=">=0.67.3")
        shutil.copy2("v1/advisories.json", "v2/advisories.json")
        shutil.copy2("v1/advisories.json.sigstore.json", "v2/advisories.json.sigstore.json")
        VALIDATOR.validate_catalog(2)

        # Invalid upper host bound rejected
        assets = self.make_assets(3, "0.6.6", sdk_version="4.0.0")
        with self.assertRaisesRegex(ValueError, "upper bound must exceed"):
            IMPORTER.main(
                assets, "v0.10.6", "a" * 40, protocol=2, hya_version_req=">=0.68.0, <0.68.0"
            )
        self.assertEqual(read(Path("v2/bundles/hya/multi-agent.json"))["versions"][0]["version"], "0.6.7")

    def test_historical_published_catalog_remains_valid_alongside_unified_bus_releases(self):
        # Validate the actual repository v1 and v2 catalogs (historical v0.5.x and v0.6.0 entries)
        with chdir(SCRIPTS.parent):
            VALIDATOR.validate_catalog(1)
            VALIDATOR.validate_catalog(2)

        # Legacy 0.2.0 without mounts + newer 0.3.0 with mounts & >=0.68.0 coexist cleanly
        IMPORTER.main(
            self.make_assets(3, "0.2.0", sdk_version="1.0.0"),
            "v0.6.0", "c" * 40, protocol=2, hya_version_req=">=0.67.3",
        )
        IMPORTER.main(
            self.make_assets(
                3, "0.3.0",
                sdk_version="4.0.0",
                sdk_features=sorted(BASE_SDK_FEATURES | UNIFIED_BUS_SDK_FEATURES),
                mounts_by_id={
                    "hya/multi-agent": {
                        "exports": [
                            {
                                "point": "hya.api/multi-agent",
                                "topology": "exclusive",
                                "mode": "scoped",
                            }
                        ]
                    }
                },
            ),
            "v0.7.0", "d" * 40, protocol=2, hya_version_req=">=0.68.0",
        )
        shutil.copy2("v1/advisories.json", "v2/advisories.json")
        shutil.copy2("v1/advisories.json.sigstore.json", "v2/advisories.json.sigstore.json")
        VALIDATOR.validate_catalog(1)
        VALIDATOR.validate_catalog(2)
        newest, oldest = read(Path("v2/bundles/hya/multi-agent.json"))["versions"]
        self.assertEqual(newest["hya_version_req"], ">=0.68.0")
        self.assertIn("mounts", newest)
        self.assertEqual(oldest["hya_version_req"], ">=0.67.3")
        self.assertNotIn("mounts", oldest)

    def test_validate_mounts_rejects_explicit_null_for_non_nullable_fields(self):
        # Omitted optional fields remain valid (matching Rust #[serde(default)]).
        validate_mounts({})
        validate_mounts(
            {"exports": [{"point": "hya.api/x", "topology": "exclusive", "mode": "scoped"}]}
        )
        # Option<CapabilitySpecDecl> allows explicit null.
        validate_mounts(
            {
                "exports": [
                    {
                        "point": "hya.api/x",
                        "topology": "exclusive",
                        "mode": "scoped",
                        "contract": None,
                    }
                ]
            }
        )

        # Explicit JSON null must be rejected for Vec / bool fields that only use #[serde(default)].
        null_cases = [
            ("exports is null", {"exports": None}, r"mounts\.exports: expected a list"),
            (
                "replaces is null",
                {
                    "exports": [
                        {
                            "point": "hya.api/x",
                            "topology": "exclusive",
                            "mode": "scoped",
                            "replaces": None,
                        }
                    ]
                },
                r"mounts\.exports\[hya\.api/x\]\.replaces: expected a list",
            ),
            (
                "before is null",
                {
                    "exports": [
                        {
                            "point": "hya.hook/chat.params",
                            "topology": "pipeline",
                            "mode": "scoped",
                            "before": None,
                        }
                    ]
                },
                r"mounts\.exports\[hya\.hook/chat\.params\]\.before: expected a list",
            ),
            (
                "after is null",
                {
                    "exports": [
                        {
                            "point": "hya.hook/chat.params",
                            "topology": "pipeline",
                            "mode": "scoped",
                            "after": None,
                        }
                    ]
                },
                r"mounts\.exports\[hya\.hook/chat\.params\]\.after: expected a list",
            ),
            (
                "streams is null",
                {
                    "exports": [
                        {
                            "point": "hya.api/x",
                            "topology": "exclusive",
                            "mode": "scoped",
                            "streams": None,
                        }
                    ]
                },
                r"mounts\.exports\[hya\.api/x\]: streams must be a boolean",
            ),
        ]
        for label, bad_mounts, pattern in null_cases:
            with self.subTest(case=label):
                with self.assertRaisesRegex(ValueError, pattern):
                    validate_mounts(bad_mounts, bundle_id="hya/multi-agent")

    def test_v2_release_repo_defaults_to_hya_and_accepts_explicit_override(self):
        self.assertEqual(IMPORTER.REPO, IMPORTER.HYA_REPO)
        self.assertEqual(IMPORTER.REPO, "https://github.com/chrono-foundry/hya")
        parsed_default = IMPORTER.build_parser().parse_args(["assets", "bundle-v0.7.0", "c" * 40])
        self.assertEqual(parsed_default.repo, IMPORTER.HYA_REPO)
        legacy_repo = "https://github.com/chrono-foundry/hya-bundles"
        parsed_legacy = IMPORTER.build_parser().parse_args(
            ["assets", "v0.6.0", "c" * 40, "--repo", legacy_repo]
        )
        self.assertEqual(parsed_legacy.repo, legacy_repo)

        IMPORTER.main(
            self.make_assets(3, "0.2.0", sdk_version="1.0.0"),
            "bundle-v0.7.0", "c" * 40, protocol=2,
        )
        release = read(Path("v2/bundles/hya/multi-agent.json"))["versions"][0]
        self.assertEqual(release["source"]["git_url"], f"{IMPORTER.HYA_REPO}.git")
        self.assertEqual(release["source"]["subdir"], "bundle/bundles/multi-agent")
        self.assertTrue(all(
            a["download_url"].startswith(f"{IMPORTER.HYA_REPO}/releases/download/bundle-v0.7.0/")
            and a["sigstore_bundle_url"].startswith(
                f"{IMPORTER.HYA_REPO}/releases/download/bundle-v0.7.0/"
            )
            for a in release["artifacts"]
        ))

        IMPORTER.main(
            self.make_assets(3, "0.2.1", sdk_version="1.0.0"),
            "v0.6.0", "d" * 40, protocol=2, repo=f"{legacy_repo}/",
        )
        legacy_release = read(Path("v2/bundles/hya/multi-agent.json"))["versions"][0]
        self.assertEqual(legacy_release["source"]["git_url"], f"{legacy_repo}.git")
        self.assertEqual(legacy_release["source"]["subdir"], "bundles/multi-agent")
        self.assertTrue(all(
            a["download_url"].startswith(f"{legacy_repo}/releases/download/v0.6.0/")
            and a["sigstore_bundle_url"].startswith(f"{legacy_repo}/releases/download/v0.6.0/")
            for a in legacy_release["artifacts"]
        ))


if __name__ == "__main__":
    unittest.main()
