# Hya official registry

Hya reads this repository's Open Static Registry Protocol v1 files from
`https://raw.githubusercontent.com/chrono-foundry/hya-registry/main`.
Run `hya bundle search --remote ""` to browse the catalog. The discovery
document at `/.well-known/hya-registry.json` gives the URL templates for the
index, bundle manifests, profiles, ABI snapshots, and signed advisories.

Push an `advisories-v*` tag to sign the exact bytes of `v1/advisories.json`.
Copy the advisory and its detached proof from that release to `v1/` together.
