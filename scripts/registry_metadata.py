"""Shared metadata and validation helpers for the release importer and catalog validator."""
from collections import defaultdict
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

SDK_LAYOUT = 4
BASE_SDK_FEATURES = frozenset({"binary_driver", "json_driver", "bus_attachments"})
UNIFIED_BUS_SDK_FEATURES = frozenset({
    "unified_mounts",
    "invoke_next",
    "bus_streams",
    "scoped_bus",
})
KNOWN_SDK_FEATURES = BASE_SDK_FEATURES | UNIFIED_BUS_SDK_FEATURES
UNIFIED_BUS_MIN_SDK_VERSION = "2.1.0"
UNIFIED_BUS_MIN_HOST_VERSION = "0.68.0"
UNIFIED_BUS_INTERFACE_MIN_REVISIONS = {16: 2, 112: 2}

SYSTEM_MOUNT_KINDS = frozenset({
    "tool",
    "hook",
    "api",
    "provider",
    "oauth",
    "uri",
    "driver",
    "reducer",
    "rewriter",
    "post_write",
    "skill",
    "agent",
    "command",
})
MOUNT_TOPOLOGIES = frozenset({"exclusive", "pipeline", "fan_out"})
MOUNT_MODES = frozenset({"pure", "scoped"})
RESERVED_MOUNT_NAMESPACES = frozenset({"hya", "host"})
RESERVED_OVERRIDE_TOOLS = frozenset({"todo", "rewrite"})

_NUM = r"(0|[1-9][0-9]*)"
_CANONICAL_VERSION = rf"{_NUM}\.{_NUM}\.{_NUM}"
_LABEL = r"[0-9A-Za-z-]+"
_SEMVER = re.compile(
    rf"{_CANONICAL_VERSION}(?:-({_LABEL}(?:\.{_LABEL})*))?(?:\+({_LABEL}(?:\.{_LABEL})*))?"
)
_HOST_VERSION_REQ = re.compile(
    rf"^>=(?P<min>{_CANONICAL_VERSION})(?:,\s*(?P<op><=?)(?P<max>{_CANONICAL_VERSION}))?$"
)
_BUNDLE_ID = re.compile(r"^[a-z0-9-]+/[a-z0-9-]+$")
_SYSTEM_TARGET_SEG = re.compile(r"^[A-Za-z0-9._:-]+$")
_CUSTOM_TOKEN = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]*$")
_SHA256 = re.compile(r"^[0-9a-f]{64}$")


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
    if not isinstance(version, str) or not re.fullmatch(_CANONICAL_VERSION, version):
        raise ValueError(f"expected canonical SDK X.Y.Z, got {version!r}")


def parse_host_version_req(req):
    """Validate a Registry v2 host version requirement and return its lower-bound version_key."""
    if type(req) is not str:
        raise ValueError("expected a Registry v2 minimum host version such as >=0.67.3")
    match = _HOST_VERSION_REQ.fullmatch(req)
    if match is None:
        raise ValueError(
            "expected a Registry v2 minimum host version such as >=0.67.3 or >=0.68.0, <1.0.0"
        )
    min_ver = match.group("min")
    upper_op = match.group("op")
    max_ver = match.group("max")
    min_key = version_key(min_ver)
    if max_ver is not None:
        max_key = version_key(max_ver)
        if upper_op == "<" and max_key <= min_key:
            raise ValueError(
                f"invalid host version bounds {req!r}: upper bound must exceed minimum host version"
            )
        if upper_op == "<=" and max_key < min_key:
            raise ValueError(
                f"invalid host version bounds {req!r}: upper bound must not be below minimum host version"
            )
    return min_key


def check_sdk_features(features, *, sdk_version=None):
    """Validate Layout 4 SDK feature declarations against sdk_version."""
    if type(features) is not list:
        raise ValueError("sdk_features: expected a list of strings")
    if sdk_version is None:
        raise ValueError("sdk_features requires sdk_version")
    check_sdk_version(sdk_version)
    seen = set()
    for feature in features:
        if type(feature) is not str or feature not in KNOWN_SDK_FEATURES:
            raise ValueError(f"sdk_features: unsupported SDK feature {feature!r}")
        if feature in seen:
            raise ValueError(f"sdk_features: duplicate SDK feature {feature!r}")
        seen.add(feature)
    is_v2_1_plus = version_key(sdk_version) >= version_key(UNIFIED_BUS_MIN_SDK_VERSION)
    if (seen & UNIFIED_BUS_SDK_FEATURES) and not is_v2_1_plus:
        raise ValueError(
            f"sdk_features: unified bus features require sdk_version >= {UNIFIED_BUS_MIN_SDK_VERSION}"
        )
    if is_v2_1_plus and not (UNIFIED_BUS_SDK_FEATURES <= seen):
        missing = sorted(UNIFIED_BUS_SDK_FEATURES - seen)
        raise ValueError(
            f"sdk_features: sdk_version {sdk_version} must declare unified bus features {missing}"
        )


def _is_valid_custom_token(seg):
    return (
        type(seg) is str
        and bool(seg)
        and seg not in {".", ".."}
        and ".." not in seg
        and _CUSTOM_TOKEN.fullmatch(seg) is not None
    )


def _is_valid_system_target(target):
    if not target or target.startswith("/") or target.endswith("/"):
        return False
    return all(
        bool(seg)
        and seg not in {".", ".."}
        and ".." not in seg
        and _SYSTEM_TARGET_SEG.fullmatch(seg) is not None
        for seg in target.split("/")
    )


def validate_custom_namespace(namespace):
    if type(namespace) is not str or not namespace:
        raise ValueError(f"invalid mount namespace {namespace!r}")
    segments = namespace.split("/")
    if not all(_is_valid_custom_token(seg) for seg in segments):
        raise ValueError(f"invalid mount namespace {namespace!r}")
    first = segments[0]
    if (
        first in RESERVED_MOUNT_NAMESPACES
        or first.startswith("hya.")
        or first.startswith("host.")
    ):
        raise ValueError(f"reserved mount namespace {namespace!r}")


def validate_mount_point(point, *, allow_reserved_override_tools=True):
    """Validate a mount point matching `hya.<kind>/<target>` or `<ns>/<op>`."""
    if type(point) is not str or not point or len(point.encode("utf-8")) > 256:
        raise ValueError(f"invalid mount point {point!r}: expected 1..=256 byte str")
    if any(ord(ch) < 0x20 or ch.isspace() for ch in point):
        raise ValueError(f"invalid mount point {point!r}: must not contain whitespace or control chars")
    if point.startswith("hya."):
        prefix, sep, target = point.partition("/")
        if sep != "/" or not target:
            raise ValueError(f"invalid mount point {point!r}: expected 'hya.<kind>/<target>'")
        kind = prefix.removeprefix("hya.")
        if kind not in SYSTEM_MOUNT_KINDS:
            raise ValueError(f"reserved or unknown system mount kind {prefix!r} in {point!r}")
        if not _is_valid_system_target(target):
            raise ValueError(f"invalid system mount target {target!r} in {point!r}")
        if not allow_reserved_override_tools and kind == "tool" and target in RESERVED_OVERRIDE_TOOLS:
            raise ValueError(f"reserved kernel tool mount {point!r} cannot be exported or replaced")
        return "system", prefix, target
    if point == "hya" or point.startswith("hya/"):
        raise ValueError(
            f"reserved mount namespace in {point!r}: system mounts must use 'hya.<kind>/<target>'"
        )
    if point == "host" or point.startswith("host/") or point.startswith("host."):
        raise ValueError(f"reserved mount namespace in {point!r}: 'host' domain is host-only")
    namespace, sep, operation = point.rpartition("/")
    if sep != "/" or not namespace or not operation:
        raise ValueError(f"invalid mount point {point!r}: expected '<domain>/<target>'")
    validate_custom_namespace(namespace)
    if not _is_valid_custom_token(operation):
        raise ValueError(f"invalid custom mount operation {operation!r} in {point!r}")
    return "custom", namespace, operation


def _validate_peer_list(values, field_name, *, bundle_id=None):
    if type(values) is not list:
        raise ValueError(f"{field_name}: expected a list of bundle or 'builtin' IDs")
    seen = set()
    for peer in values:
        if type(peer) is not str or (peer != "builtin" and not _BUNDLE_ID.fullmatch(peer)):
            raise ValueError(f"{field_name}: invalid peer ID {peer!r}")
        if bundle_id is not None and peer == bundle_id:
            raise ValueError(f"{field_name}: self-reference cycle for {bundle_id!r}")
        if peer in seen:
            raise ValueError(f"{field_name}: duplicate peer ID {peer!r}")
        seen.add(peer)
    return seen


def _validate_contract(contract, *, revision_field):
    if type(contract) is not dict:
        raise ValueError("contract: expected an object")
    required = {"namespace", "operation", "major", revision_field}
    allowed = required | {"schema_sha256"}
    unknown = contract.keys() - allowed
    missing = required - contract.keys()
    if unknown or missing:
        raise ValueError(
            f"contract: invalid fields (missing={sorted(missing)}, unknown={sorted(unknown)})"
        )
    validate_custom_namespace(contract["namespace"])
    operation = contract["operation"]
    if not _is_valid_custom_token(operation):
        raise ValueError(f"contract: invalid operation {operation!r}")
    for key in ("major", revision_field):
        value = contract[key]
        if type(value) is not int or not 0 < value < 2**32:
            raise ValueError(f"contract.{key}: expected a positive u32 integer")
    digest = contract.get("schema_sha256")
    if digest is not None and (type(digest) is not str or not _SHA256.fullmatch(digest)):
        raise ValueError("contract.schema_sha256: expected a lowercase 64-digit digest")
    return contract["namespace"], operation


def validate_mounts(mounts, *, bundle_id=None):
    """Strictly validate a bundle release's `mounts` metadata."""
    if type(mounts) is not dict:
        raise ValueError("mounts: expected an object")
    unknown = mounts.keys() - {"exports", "consumes"}
    if unknown:
        raise ValueError(f"mounts: unexpected fields {sorted(unknown)}")
    exports = mounts.get("exports")
    if exports is None:
        exports = []
    if type(exports) is not list:
        raise ValueError("mounts.exports: expected a list")
    exported_points = set()
    for export in exports:
        if type(export) is not dict:
            raise ValueError("mounts.exports: each entry must be an object")
        required = {"point", "topology", "mode"}
        allowed = required | {"replaces", "before", "after", "contract", "streams"}
        if required - export.keys() or export.keys() - allowed:
            raise ValueError(f"mounts.exports: unexpected fields {sorted(export.keys())}")
        domain, _, _ = validate_mount_point(export["point"], allow_reserved_override_tools=False)
        point = export["point"]
        if point in exported_points:
            raise ValueError(f"mounts.exports: duplicate mount point {point!r}")
        exported_points.add(point)
        topology = export["topology"]
        if type(topology) is not str or topology not in MOUNT_TOPOLOGIES:
            raise ValueError(f"mounts.exports[{point}]: invalid topology {topology!r}")
        mode = export["mode"]
        if type(mode) is not str or mode not in MOUNT_MODES:
            raise ValueError(f"mounts.exports[{point}]: invalid mode {mode!r}")
        if "streams" in export and export["streams"] is not None and type(export["streams"]) is not bool:
            raise ValueError(f"mounts.exports[{point}]: streams must be a boolean")

        replaces = export.get("replaces")
        replaces_set = _validate_peer_list(
            [] if replaces is None else replaces, f"mounts.exports[{point}].replaces",
            bundle_id=bundle_id,
        )
        before = export.get("before")
        before_set = _validate_peer_list(
            [] if before is None else before, f"mounts.exports[{point}].before",
            bundle_id=bundle_id,
        )
        after = export.get("after")
        after_set = _validate_peer_list(
            [] if after is None else after, f"mounts.exports[{point}].after",
            bundle_id=bundle_id,
        )
        if replaces_set and topology != "exclusive":
            raise ValueError(
                f"mounts.exports[{point}]: replaces is only valid for exclusive topology"
            )
        if (before_set or after_set) and topology != "pipeline":
            raise ValueError(
                f"mounts.exports[{point}]: before/after are only valid for pipeline topology"
            )
        overlap = before_set & after_set
        if overlap:
            raise ValueError(
                f"mounts.exports[{point}]: pipeline ordering cycle on {sorted(overlap)}"
            )
        contract = export.get("contract")
        if contract is not None:
            ns, op = _validate_contract(contract, revision_field="revision")
            if domain == "custom" and f"{ns}/{op}" != point:
                raise ValueError(
                    f"mounts.exports[{point}]: contract {ns}/{op} does not match mount point"
                )

    consumes = mounts.get("consumes")
    if consumes is None:
        consumes = []
    if type(consumes) is not list:
        raise ValueError("mounts.consumes: expected a list")
    consumed_points = set()
    for consume in consumes:
        if type(consume) is not dict:
            raise ValueError("mounts.consumes: each entry must be an object")
        unknown = consume.keys() - {"point", "contract", "optional"}
        if unknown:
            raise ValueError(f"mounts.consumes: unexpected fields {sorted(unknown)}")
        point = consume.get("point")
        contract = consume.get("contract")
        if (point is None) == (contract is None):
            raise ValueError("mounts.consumes: each entry must specify exactly one of point or contract")
        if "optional" in consume and consume["optional"] is not None and type(consume["optional"]) is not bool:
            raise ValueError("mounts.consumes: optional must be a boolean")
        if point is not None:
            validate_mount_point(point, allow_reserved_override_tools=True)
            if point in consumed_points:
                raise ValueError(f"mounts.consumes: duplicate mount point {point!r}")
            consumed_points.add(point)
        else:
            _validate_contract(contract, revision_field="min_revision")


def _detect_cycle(edges, label):
    # Iterative / 3-color DFS over directed adjacency map {node: set(neighbors)}.
    state = {}
    nodes = sorted(set(edges.keys()) | {dst for dsts in edges.values() for dst in dsts})
    for start in nodes:
        if state.get(start, 0) != 0:
            continue
        stack = [(start, iter(sorted(edges.get(start, ()))))]
        state[start] = 1
        while stack:
            node, neighbors = stack[-1]
            try:
                nxt = next(neighbors)
            except StopIteration:
                state[node] = 2
                stack.pop()
                continue
            nxt_state = state.get(nxt, 0)
            if nxt_state == 1:
                raise ValueError(f"{label}: cycle detected involving {node!r} -> {nxt!r}")
            if nxt_state == 0:
                state[nxt] = 1
                stack.append((nxt, iter(sorted(edges.get(nxt, ())))))


def validate_catalog_mount_graph(latest_releases):
    """Reject cross-bundle replaces cycles and pipeline ordering cycles across a catalog."""
    replaces_by_point = defaultdict(lambda: defaultdict(set))
    pipeline_by_point = defaultdict(lambda: defaultdict(set))
    for bundle_id, release in sorted(latest_releases.items()):
        mounts = release.get("mounts")
        if not mounts:
            continue
        for export in mounts.get("exports") or ():
            point = export["point"]
            topology = export["topology"]
            if topology == "exclusive":
                for target in export.get("replaces") or ():
                    replaces_by_point[point][bundle_id].add(target)
            elif topology == "pipeline":
                for peer in export.get("before") or ():
                    pipeline_by_point[point][bundle_id].add(peer)
                for peer in export.get("after") or ():
                    pipeline_by_point[point][peer].add(bundle_id)
    for point, edges in sorted(replaces_by_point.items()):
        _detect_cycle(edges, f"mount {point!r} replaces")
    for point, edges in sorted(pipeline_by_point.items()):
        _detect_cycle(edges, f"mount {point!r} pipeline ordering")


def requires_unified_bus_host(release):
    """Return True if a v2 release requires a unified-bus host (>= 0.68.0)."""
    if release.get("mounts") is not None:
        return True
    containers = list(release.get("artifacts") or ())
    source = release.get("source")
    if isinstance(source, dict):
        containers.append(source)
        sdk_version = source.get("sdk_version")
        if isinstance(sdk_version, str) and re.fullmatch(_CANONICAL_VERSION, sdk_version):
            if version_key(sdk_version) >= version_key(UNIFIED_BUS_MIN_SDK_VERSION):
                return True
        sdk_features = source.get("sdk_features")
        if isinstance(sdk_features, list) and (set(sdk_features) & UNIFIED_BUS_SDK_FEATURES):
            return True
    for container in containers:
        if not isinstance(container, dict):
            continue
        for requirement in container.get("required_interfaces") or ():
            if not isinstance(requirement, dict):
                continue
            min_rev = UNIFIED_BUS_INTERFACE_MIN_REVISIONS.get(requirement.get("interface_id"))
            req_rev = requirement.get("min_revision")
            if min_rev is not None and type(req_rev) is int and req_rev >= min_rev:
                return True
    return False


def validate_unified_bus_host_gating(bundle_id, release):
    """Enforce >=0.68.0 host version bounds when mounts, sdk-v2.1.0, or 16@2 / 112@2 are required."""
    if not requires_unified_bus_host(release):
        return
    req = release.get("hya_version_req")
    if req is None:
        raise ValueError(
            f"{bundle_id}: unified bus mounts, sdk-v{UNIFIED_BUS_MIN_SDK_VERSION}, or 16@2/112@2 "
            f"require hya_version_req >={UNIFIED_BUS_MIN_HOST_VERSION}"
        )
    min_key = parse_host_version_req(req)
    if min_key < version_key(UNIFIED_BUS_MIN_HOST_VERSION):
        raise ValueError(
            f"{bundle_id}: hya_version_req {req!r} is too low; unified bus features "
            f"require >={UNIFIED_BUS_MIN_HOST_VERSION}"
        )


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
