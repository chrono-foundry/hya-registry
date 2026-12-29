# Hya official registry

This repository serves the Hya bundle catalog from
`https://raw.githubusercontent.com/chrono-foundry/hya-registry/main`.
Registry v2 describes Native ABI v3 and portable bundles. Its `default`
profile lists 21 first-party packages. Official bundle sources now live in
[`chrono-foundry/hya`](https://github.com/chrono-foundry/hya/tree/main/bundle)
under `bundle/`; `chrono-foundry/hya-bundles` is archived and retained for
historical v2 release assets.

## Use and refresh the catalog

```sh
hya bundle search --remote ""
hya bundle install --profile default -y
```

Download the assets from the signed bundle release and run these commands
with its tag and full source commit.

```sh
python3 scripts/import-release.py <asset-dir> <tag> <commit> --protocol 2
python3 scripts/validate-registry.py
python3 -m unittest discover -s scripts
```

The importer verifies release checksums and requires detached Sigstore
proofs for all release archives. Signed imports require the portable
inventory and native inventories for x86-64 Linux, ARM64 Linux, and ARM64
macOS. A published bundle version names fixed bytes: re-importing identical
artifacts leaves the bundle manifests unchanged, and the importer rejects a
release whose artifact for an already published version and target differs,
so bump the bundle's version whenever its archive changes.
A release of the hya repository carries archives only for the bundles that
changed, and its inventories list all of them: the importer adds the carried
bundles and leaves the others as they are. Pass
`--hya-version-req '>=X.Y.Z'` when the release was verified only on newer
hosts: the releases this import adds then carry that requirement, and an older
host keeps installing the newest release it accepts. The v3 source
recipe can hold one SDK URL. It points to the x86-64 Linux archive. For source builds on another target, set
`HYA_ABI_SDK_ARCHIVE` to the matching SDK from the same release.

A local review build can generate catalog metadata with
`python3 scripts/import-release.py <asset-dir> --protocol 2 --local` and
validate it offline with `python3 scripts/validate-registry.py --allow-local`.
Serve the archived packages from that directory under `/v2/artifacts/`.
The review catalog records the actual built targets and checksums. The
implicit official registry requires signed archives, so an official install
test also needs detached fixture proofs and an isolated trust root. Default
`python3 scripts/validate-registry.py` rejects `trust_tier: "local"` catalogs
and relative download URLs in CI; import the signed multi-target release to
replace the local review catalog before public deployment.

## Registry v2 and v1 deprecation

`/.well-known/hya-registry-v2.json` points to `/v2/index.json`, bundle
manifests under `/v2/bundles/<publisher>/<name>.json`, and named profiles
under `/v2/profiles/`. Discovery uses protocol version 2. The index, manifests,
and profiles use schema version 2 and accept additive fields. Native
artifacts declare `abi_major: 3`, the Rust target triple, encoding, and
interface requirements. Portable artifacts use target `any`. The advisory
feed at `/v2/advisories.json` uses advisory schema version 1 and has an
adjacent `.sigstore.json` proof.

V2 profiles list, without versions, the members of their v1 profile plus the
v2-only members in `V2_PROFILE_ADDITIONS`, minus the members in
`V2_PROFILE_REMOVALS` (`scripts/registry_metadata.py`). `hya/openai-oauth` joins `default`,
`minimal` and `providers` there. `hya/hashline` leaves `default` and `minimal`,
so a profile install keeps the standard `read`, `write`, `edit` and `grep`
tools. `hya/hashline` is temporarily deprecated and disabled in the new host.
Historical entries remain available for older clients. The v1 profiles are unchanged.

Registry Schema v1, `/.well-known/hya-registry.json`, and all `/v1/**`
routes are **deprecated**. Hya 0.53.0 through 0.55.x can continue using the
original v1 catalog, ABI v2 archives, and ABI snapshots. V2 discovery records
the deprecation so that strict v1 clients still receive the original
discovery fields. Use `--protocol 1` for legacy release imports. They merge
new versions and ABI artifacts into the history.

The advisory release workflow refreshes and signs the exact bytes of
`v1/advisories.json` every week and commits them with their detached proof at
both advisory routes. Clients reject a feed older than 30 days, so a failed run
needs attention before that. To publish a new entry, merge it to
`v1/advisories.json` and run the workflow on main.
