#!/usr/bin/env python3
"""CR-ENG-002 module manifest validator (noncryptographic, stdlib only).

Validates:
  * spec/schemas/meta/module-manifest.schema.json loads cleanly with no duplicate JSON keys
  * every workspace crate in crates/ (and crates/layers.json) has a cipherrep.module.json
    matching the schema, Cargo.toml (id, version, license, publish, workspace/external deps),
    crates/layers.json, existing publicInterfaces/artifacts/consumerExample files, and
    fail-closed capability/qualification rules
  * each SDK package under sdk/ has a manifest that stays UNLICENSED, unpublished and
    provisional, lists existing files, declares no external dependency, and matches the
    workspace version, as do package.json, pyproject.toml and the pkg-config template
  * every fixture in tests/manifests/ (valid-*.json passes; invalid-*.json fails;
    unknown filenames fail closed)

Includes --selftest mutation harness verifying fail-closed behavior.
Exit: 0 clean, 1 findings, 2 usage/setup error.
"""
import argparse
import contextlib
import io
import json
import re
import shutil
import sys
import tempfile
import tomllib
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
SCHEMA_REL = "spec/schemas/meta/module-manifest.schema.json"
LAYERS_REL = "crates/layers.json"
MANIFEST_NAME = "cipherrep.module.json"
MANIFEST_FIXTURES_REL = "tests/manifests"
SCHEMA_DRAFT = "https://json-schema.org/draft/2020-12/schema"
SCHEMA_ID = "https://circuitdriftlabs.invalid/cipherrep/schemas/v0/meta/module-manifest.schema.json"

_TYPE_CHECKS = {
    "object": lambda v: isinstance(v, dict),
    "array": lambda v: isinstance(v, list),
    "string": lambda v: isinstance(v, str),
    "integer": lambda v: isinstance(v, int) and not isinstance(v, bool),
    "boolean": lambda v: isinstance(v, bool),
    "null": lambda v: v is None,
}

PC_TEMPLATE = "packaging/cipherrep.pc.in"
# Package directory -> module id.
SDK_PACKAGES = {
    "sdk/c": "cipherrep-c-sdk",
    "sdk/go/cipherrep": "cipherrep-go",
    "sdk/python": "cipherrep-python",
    "sdk/wasm-ts": "cipherrep-wasm-ts",
}

AMBIENT_CAPABILITIES = frozenset({
    "clock", "entropy", "filesystem", "network", "env", "process", "storage",
})


def _no_duplicate_keys(pairs):
    keys = [k for k, _ in pairs]
    dups = sorted({k for k in keys if keys.count(k) > 1})
    if dups:
        raise ValueError("duplicate JSON keys: " + ", ".join(dups))
    return dict(pairs)


def load_json_strict(path, rel, findings):
    try:
        text = path.read_text(encoding="utf-8")
    except (OSError, UnicodeDecodeError) as exc:
        findings.append(f"{rel}: unreadable: {exc}")
        return None
    try:
        return json.loads(text, object_pairs_hook=_no_duplicate_keys)
    except ValueError as exc:
        findings.append(f"{rel}: invalid JSON: {exc}")
        return None


def _canon(value):
    return json.dumps(value, sort_keys=True, ensure_ascii=False)


def check_schema(value, schema, root, where, findings):
    """Stdlib JSON Schema Draft 2020-12 subset validator (fail-closed)."""
    if "$ref" in schema:
        ref = schema["$ref"]
        if not ref.startswith("#/$defs/"):
            findings.append(f"{where}: unsupported $ref {ref!r}")
            return
        target = root.get("$defs", {}).get(ref[len("#/$defs/"):])
        if target is None:
            findings.append(f"{where}: unresolvable $ref {ref!r}")
            return
        check_schema(value, target, root, where, findings)
        return

    if "anyOf" in schema:
        branches = schema["anyOf"]
        matched = False
        for branch in branches:
            sub_findings = []
            check_schema(value, branch, root, where, sub_findings)
            if not sub_findings:
                matched = True
                break
        if not matched:
            findings.append(f"{where}: value {value!r} does not match anyOf branches")
        return

    types = schema.get("type")
    if types is not None:
        names = types if isinstance(types, list) else [types]
        if not any(_TYPE_CHECKS[n](value) for n in names):
            findings.append(f"{where}: expected {'|'.join(names)}, got {type(value).__name__}")
            return

    if "const" in schema and (value != schema["const"] or type(value) is not type(schema["const"])):
        findings.append(f"{where}: expected const {schema['const']!r}, got {value!r}")

    if "enum" in schema:
        if not any(value == item and type(value) is type(item) for item in schema["enum"]):
            findings.append(f"{where}: value {value!r} not in enum {schema['enum']}")

    if isinstance(value, str):
        if len(value) < schema.get("minLength", 0):
            findings.append(f"{where}: string shorter than minLength {schema['minLength']}")
        if "pattern" in schema and not re.fullmatch(schema["pattern"], value):
            findings.append(f"{where}: {value!r} does not match pattern {schema['pattern']}")

    if isinstance(value, int) and not isinstance(value, bool):
        if "minimum" in schema and value < schema["minimum"]:
            findings.append(f"{where}: {value} < minimum {schema['minimum']}")

    if isinstance(value, list):
        if len(value) < schema.get("minItems", 0):
            findings.append(f"{where}: fewer than minItems {schema['minItems']}")
        if schema.get("uniqueItems"):
            seen = set()
            for item in value:
                c = _canon(item)
                if c in seen:
                    findings.append(f"{where}: duplicate item {item!r} violates uniqueItems")
                    break
                seen.add(c)
        if "items" in schema:
            for idx, item in enumerate(value):
                check_schema(item, schema["items"], root, f"{where}[{idx}]", findings)

    if isinstance(value, dict):
        for key in schema.get("required", []):
            if key not in value:
                findings.append(f"{where}: missing required key {key!r}")
        props = schema.get("properties", {})
        for key, sub in value.items():
            if key in props:
                check_schema(sub, props[key], root, f"{where}.{key}", findings)
            elif schema.get("additionalProperties") is False:
                findings.append(f"{where}: unexpected property {key!r}")


def _is_safe_relpath(p):
    if not isinstance(p, str) or not p:
        return False
    if p.startswith("/") or "\\" in p or ":" in p:
        return False
    parts = p.split("/")
    if any(seg in ("", ".", "..") for seg in parts):
        return False
    return True


def check_manifest_semantics(manifest, rel, findings):
    """Cross-field and path-safety checks beyond JSON Schema."""
    for idx, p in enumerate(manifest.get("publicInterfaces", [])):
        if not _is_safe_relpath(p):
            findings.append(f"{rel}: publicInterfaces[{idx}] unsafe relative path {p!r}")
    for idx, p in enumerate(manifest.get("package", {}).get("artifacts", [])):
        if not _is_safe_relpath(p):
            findings.append(f"{rel}: package.artifacts[{idx}] unsafe relative path {p!r}")
    ce = manifest.get("consumerExample")
    if ce is not None and not _is_safe_relpath(ce):
        findings.append(f"{rel}: consumerExample unsafe relative path {ce!r}")
    fp = manifest.get("test", {}).get("fixturesPath")
    if fp is not None and not _is_safe_relpath(fp):
        findings.append(f"{rel}: test.fixturesPath unsafe relative path {fp!r}")

    layer = manifest.get("layer")
    caps = manifest.get("capabilities", [])
    if layer == "contract" and caps:
        findings.append(f"{rel}: contract layer must declare zero capabilities, got {caps}")
    if layer == "domain":
        bad = [c for c in caps if c in AMBIENT_CAPABILITIES]
        if bad:
            findings.append(f"{rel}: domain layer forbids ambient capabilities {bad}")

    qual = manifest.get("qualification")
    lic = manifest.get("license")
    pstatus = manifest.get("protocolCompatibility", {}).get("status")
    if qual == "qualified" and (lic == "UNLICENSED" or pstatus != "NORMATIVE"):
        findings.append(
            f"{rel}: qualification cannot be 'qualified' while license={lic!r} and protocolCompatibility.status={pstatus!r}"
        )


def _resolve_workspace_field(pkg, ws_pkg, field):
    val = pkg.get(field)
    if isinstance(val, dict) and val.get("workspace") is True:
        return ws_pkg.get(field)
    return val


def _extract_cargo_deps(cargo_doc, workspace_deps, rel, findings):
    ws_deps = set()
    ext_deps = set()
    targets = cargo_doc.get("target", {})
    if not isinstance(targets, dict) or any(not isinstance(v, dict) for v in targets.values()):
        findings.append(f"{rel}: invalid target dependency tables")
        targets = {}
    sections = [cargo_doc, *targets.values()]
    for scope in sections:
        for section, kind in (("dependencies", "runtime"), ("build-dependencies", "build"), ("dev-dependencies", "dev")):
            table = scope.get(section, {})
            if not isinstance(table, dict):
                findings.append(f"{rel}: invalid {section} table")
                continue
            for name, spec in table.items():
                if isinstance(spec, dict) and spec.get("workspace") is True:
                    spec = workspace_deps.get(name)
                package = spec.get("package", name) if isinstance(spec, dict) else name
                if not isinstance(package, str) or not package:
                    findings.append(f"{rel}: {kind} dependency {name!r} has invalid package name")
                    continue
                if isinstance(spec, dict) and "git" in spec:
                    findings.append(f"{rel}: {kind} dependency {name!r} uses an unsupported git source")
                elif isinstance(spec, dict) and "path" in spec:
                    ws_deps.add(package)
                elif isinstance(spec, str):
                    ext_deps.add((package, spec, kind))
                elif isinstance(spec, dict) and isinstance(spec.get("version"), str):
                    ext_deps.add((package, spec["version"], kind))
                else:
                    findings.append(f"{rel}: {kind} dependency {name!r} has no supported source or version")
    return ws_deps, ext_deps


def check_paths_exist(manifest, mdir, rel, findings):
    for field_label, paths in (
        ("publicInterfaces", manifest["publicInterfaces"]),
        ("package.artifacts", manifest["package"]["artifacts"]),
    ):
        for rp in paths:
            target = (mdir / rp).resolve()
            if not target.is_relative_to(mdir.resolve()) or not target.is_file():
                findings.append(f"{rel}: {field_label} path {rp!r} does not exist inside {mdir.name}")
    ce = manifest["consumerExample"]
    if ce is not None:
        target = (mdir / ce).resolve()
        if not target.is_relative_to(mdir.resolve()) or not target.is_file():
            findings.append(f"{rel}: consumerExample {ce!r} does not exist inside {mdir.name}")

    fixtures = manifest["test"].get("fixturesPath")
    if fixtures is not None:
        target = (mdir / fixtures).resolve()
        if not target.is_relative_to(mdir.resolve()) or not target.exists():
            findings.append(f"{rel}: test.fixturesPath {fixtures!r} does not exist inside {mdir.name}")


def check_workspace_crates(root, schema, findings):
    layers_path = root / LAYERS_REL
    layers_doc = load_json_strict(layers_path, LAYERS_REL, findings)
    layer_map = layers_doc.get("layers", {}) if isinstance(layers_doc, dict) else {}

    ws_cargo_path = root / "Cargo.toml"
    try:
        ws_cargo = tomllib.loads(ws_cargo_path.read_text(encoding="utf-8"))
    except (OSError, tomllib.TOMLDecodeError) as exc:
        findings.append(f"Cargo.toml: unreadable TOML: {exc}")
        return 0
    ws_pkg = ws_cargo.get("workspace", {}).get("package", {})
    workspace_deps = ws_cargo.get("workspace", {}).get("dependencies", {})

    crate_dirs = sorted(p.parent for p in (root / "crates").glob("*/Cargo.toml"))
    seen_ids = set()
    checked = 0

    for cdir in crate_dirs:
        cargo_rel = str((cdir / "Cargo.toml").relative_to(root))
        try:
            cdoc = tomllib.loads((cdir / "Cargo.toml").read_text(encoding="utf-8"))
        except (OSError, tomllib.TOMLDecodeError) as exc:
            findings.append(f"{cargo_rel}: unreadable TOML: {exc}")
            continue
        pkg = cdoc.get("package", {})
        cid = pkg.get("name")
        if cid:
            seen_ids.add(cid)

        mpath = cdir / MANIFEST_NAME
        mrel = str(mpath.relative_to(root))
        if not mpath.exists():
            findings.append(f"{mrel}: missing CR-ENG-002 module manifest")
            continue

        doc = load_json_strict(mpath, mrel, findings)
        if doc is None:
            continue
        before = len(findings)
        check_schema(doc, schema, schema, mrel, findings)
        if len(findings) != before:
            continue
        check_manifest_semantics(doc, mrel, findings)

        if doc["id"] != cid:
            findings.append(f"{mrel}: id {doc['id']!r} != Cargo.toml package.name {cid!r}")
        want_ver = _resolve_workspace_field(pkg, ws_pkg, "version")
        if doc["version"] != want_ver:
            findings.append(f"{mrel}: version {doc['version']!r} != Cargo.toml version {want_ver!r}")
        want_lic = _resolve_workspace_field(pkg, ws_pkg, "license")
        if doc["license"] != want_lic:
            findings.append(f"{mrel}: license {doc['license']!r} != Cargo.toml license {want_lic!r}")
        want_pub = _resolve_workspace_field(pkg, ws_pkg, "publish")
        if doc["package"]["publish"] is not want_pub:
            findings.append(f"{mrel}: package.publish {doc['package']['publish']!r} != Cargo.toml publish {want_pub!r}")

        if cid in layer_map and doc["layer"] != layer_map[cid]:
            findings.append(f"{mrel}: layer {doc['layer']!r} != crates/layers.json {layer_map[cid]!r}")
        elif cid not in layer_map:
            findings.append(f"{mrel}: crate {cid!r} missing from crates/layers.json")

        ws_deps, ext_deps = _extract_cargo_deps(cdoc, workspace_deps, cargo_rel, findings)
        got_ws = set(doc["dependencies"]["workspace"])
        if got_ws != ws_deps:
            findings.append(f"{mrel}: dependencies.workspace {sorted(got_ws)} != Cargo.toml {sorted(ws_deps)}")
        got_ext = {(d["name"], d["version"], d["kind"]) for d in doc["dependencies"]["external"]}
        if got_ext != ext_deps:
            findings.append(f"{mrel}: dependencies.external {sorted(got_ext)} != Cargo.toml {sorted(ext_deps)}")

        if doc["capabilities"]:
            findings.append(f"{mrel}: workspace crate must declare zero capabilities, got {doc['capabilities']}")

        check_paths_exist(doc, cdir, mrel, findings)

        checked += 1

    for cid in sorted(set(layer_map) - seen_ids):
        findings.append(f"{LAYERS_REL}: listed crate {cid!r} has no workspace Cargo.toml")
    return checked


def _check_package_files(root, pdir, version, findings):
    """Version and dependency declarations in the package's own metadata files."""
    def read(name):
        try:
            return (root / pdir / name).read_text(encoding="utf-8")
        except (OSError, UnicodeDecodeError) as exc:
            findings.append(f"{pdir}/{name}: unreadable: {exc}")
            return None

    versions, deps = {}, {}
    if pdir == "sdk/wasm-ts":
        doc = load_json_strict(root / pdir / "package.json", f"{pdir}/package.json", findings)
        if doc is not None:
            versions["package.json"] = doc.get("version")
            deps["package.json"] = [k for k in ("dependencies", "peerDependencies", "optionalDependencies",
                                                "devDependencies") if doc.get(k)]
    elif pdir == "sdk/python":
        text = read("pyproject.toml")
        if text is not None:
            try:
                doc = tomllib.loads(text)
            except tomllib.TOMLDecodeError as exc:
                findings.append(f"{pdir}/pyproject.toml: unreadable TOML: {exc}")
                return
            project = doc.get("project", {})
            versions["pyproject.toml"] = project.get("version")
            deps["pyproject.toml"] = (project.get("dependencies", []) + doc.get("build-system", {}).get("requires", []))
    elif pdir == "sdk/go/cipherrep":
        text = read("go.mod")
        if text is not None:
            deps["go.mod"] = re.findall(r"^\s*require\b", text, re.M)
    elif pdir == "sdk/c":
        # tools/install_native.py fills @VERSION@ from the workspace version.
        text = read(PC_TEMPLATE)
        if text is not None and not re.search(r"^Version: @VERSION@$", text, re.M):
            findings.append(f"{pdir}/{PC_TEMPLATE}: Version must be the @VERSION@ placeholder")
    for name, got in versions.items():
        if got != version:
            findings.append(f"{pdir}/{name}: version {got!r} != workspace version {version!r}")
    for name, declared in deps.items():
        if declared:
            findings.append(f"{pdir}/{name}: declares dependencies {declared}, manifest allows none")


def check_sdk_packages(root, schema, findings):
    try:
        ws_cargo = tomllib.loads((root / "Cargo.toml").read_text(encoding="utf-8"))
        version = ws_cargo["workspace"]["package"]["version"]
    except (OSError, KeyError, tomllib.TOMLDecodeError) as exc:
        findings.append(f"Cargo.toml: no workspace version: {exc}")
        return 0
    crates = {p.parent.name for p in (root / "crates").glob("*/Cargo.toml")}

    for path in sorted((root / "sdk").rglob(MANIFEST_NAME)):
        if path.parent.relative_to(root).as_posix() not in SDK_PACKAGES:
            findings.append(f"{path.relative_to(root).as_posix()}: not a known SDK package directory")

    checked = 0
    for pdir, module_id in sorted(SDK_PACKAGES.items()):
        rel = f"{pdir}/{MANIFEST_NAME}"
        if not (root / rel).exists():
            findings.append(f"{rel}: missing CR-ENG-002 module manifest")
            continue
        doc = load_json_strict(root / rel, rel, findings)
        if doc is None:
            continue
        before = len(findings)
        check_schema(doc, schema, schema, rel, findings)
        if len(findings) != before:
            continue
        check_manifest_semantics(doc, rel, findings)
        for label, got, want in (
            ("id", doc["id"], module_id),
            ("version", doc["version"], version),
            ("license", doc["license"], "UNLICENSED"),
            ("package.publish", doc["package"]["publish"], False),
            ("qualification", doc["qualification"], "provisional"),
            ("dependencies.external", doc["dependencies"]["external"], []),
        ):
            if got != want:
                findings.append(f"{rel}: {label} must be {want!r}, got {got!r}")
        unknown = sorted(set(doc["dependencies"]["workspace"]) - crates)
        if unknown:
            findings.append(f"{rel}: dependencies.workspace {unknown} are not workspace crates")
        check_paths_exist(doc, root / pdir, rel, findings)
        _check_package_files(root, pdir, version, findings)
        checked += 1
    return checked


def check_manifest_fixtures(root, schema, findings):
    fdir = root / MANIFEST_FIXTURES_REL
    if not fdir.is_dir():
        findings.append(f"{MANIFEST_FIXTURES_REL}: missing fixtures directory")
        return 0, 0
    files = sorted(fdir.glob("*.json"))
    if not files:
        findings.append(f"{MANIFEST_FIXTURES_REL}: no manifest fixtures found")
        return 0, 0

    pos_count = 0
    neg_count = 0
    for p in files:
        rel = str(p.relative_to(root))
        if p.name.startswith("valid-"):
            pos_count += 1
            doc = load_json_strict(p, rel, findings)
            if doc is not None:
                check_schema(doc, schema, schema, rel, findings)
                check_manifest_semantics(doc, rel, findings)
        elif p.name.startswith("invalid-"):
            neg_count += 1
            sub = []
            doc = load_json_strict(p, rel, sub)
            if doc is not None:
                check_schema(doc, schema, schema, rel, sub)
                if not sub:
                    check_manifest_semantics(doc, rel, sub)
            if not sub:
                findings.append(f"{rel}: negative manifest fixture unexpectedly passed validation")
        else:
            findings.append(f"{rel}: fixture filename must start with 'valid-' or 'invalid-'")
    if pos_count == 0 or neg_count == 0:
        findings.append(f"{MANIFEST_FIXTURES_REL}: require both positive and negative fixtures (got pos={pos_count}, neg={neg_count})")
    return pos_count, neg_count


def validate_root(root):
    findings = []
    schema_path = root / SCHEMA_REL
    schema = load_json_strict(schema_path, SCHEMA_REL, findings)
    if schema is None:
        return findings, 0, 0, 0, 0
    if schema.get("$schema") != SCHEMA_DRAFT:
        findings.append(f"{SCHEMA_REL}: $schema {schema.get('$schema')!r} != {SCHEMA_DRAFT!r}")
    if schema.get("$id") != SCHEMA_ID:
        findings.append(f"{SCHEMA_REL}: $id {schema.get('$id')!r} != {SCHEMA_ID!r}")
    if schema.get("additionalProperties") is not False:
        findings.append(f"{SCHEMA_REL}: top-level additionalProperties must be false")

    crates_checked = check_workspace_crates(root, schema, findings)
    sdk_checked = check_sdk_packages(root, schema, findings)
    pos_count, neg_count = check_manifest_fixtures(root, schema, findings)
    return findings, crates_checked, sdk_checked, pos_count, neg_count


def _mutate_json(base, rel, fn):
    p = base / rel
    doc = json.loads(p.read_text(encoding="utf-8"))
    fn(doc)
    p.write_text(json.dumps(doc, indent=2) + "\n", encoding="utf-8")


def _mutate_text(base, rel, old, new):
    p = base / rel
    txt = p.read_text(encoding="utf-8")
    assert old in txt, f"{old!r} not in {rel}"
    p.write_text(txt.replace(old, new, 1), encoding="utf-8")


SELFTEST_CASES = [
    ("baseline-clean", None, False),
    ("missing-crate-manifest", lambda b: (b / "crates/cipherrep-types/cipherrep.module.json").unlink(), True),
    ("duplicate-json-key", lambda b: _mutate_text(b, "crates/cipherrep-types/cipherrep.module.json", '"id": "cipherrep-types",', '"id": "cipherrep-types",\n  "id": "evil",'), True),
    ("unknown-manifest-version", lambda b: _mutate_json(b, "crates/cipherrep-types/cipherrep.module.json", lambda d: d.update(manifestVersion=2)), True),
    ("bad-layer", lambda b: _mutate_json(b, "crates/cipherrep-verifier/cipherrep.module.json", lambda d: d.update(layer="magic")), True),
    ("path-traversal-publicInterfaces", lambda b: _mutate_json(b, "crates/cipherrep-types/cipherrep.module.json", lambda d: d.update(publicInterfaces=["../Cargo.toml"])), True),
    ("absolute-path-consumerExample", lambda b: _mutate_json(b, "crates/cipherrep-reputation/cipherrep.module.json", lambda d: d.update(consumerExample="/etc/passwd")), True),
    ("missing-required-field", lambda b: _mutate_json(b, "crates/cipherrep-lifecycle/cipherrep.module.json", lambda d: d.pop("qualification")), True),
    ("undeclared-capability", lambda b: _mutate_json(b, "crates/cipherrep-conformance/cipherrep.module.json", lambda d: d.update(capabilities=["telepathy"])), True),
    ("domain-ambient-capability", lambda b: _mutate_json(b, "crates/cipherrep-verifier/cipherrep.module.json", lambda d: d.update(capabilities=["network"])), True),
    ("workspace-dep-drift", lambda b: _mutate_json(b, "crates/cipherrep-verifier/cipherrep.module.json", lambda d: d["dependencies"]["workspace"].append("cipherrep-reputation")), True),
    ("premature-qualified-unlicensed", lambda b: _mutate_json(b, "crates/cipherrep-types/cipherrep.module.json", lambda d: d.update(qualification="qualified")), True),
    ("missing-sdk-manifest", lambda b: (b / "sdk/c/cipherrep.module.json").unlink(), True),
    ("sdk-license-change", lambda b: _mutate_json(b, "sdk/python/cipherrep.module.json", lambda d: d.update(license="MIT")), True),
    ("sdk-publish-true", lambda b: _mutate_json(b, "sdk/go/cipherrep/cipherrep.module.json", lambda d: d["package"].update(publish=True)), True),
    ("sdk-version-drift", lambda b: _mutate_json(b, "sdk/c/cipherrep.module.json", lambda d: d.update(version="0.2.0")), True),
    ("package-json-version-drift", lambda b: _mutate_json(b, "sdk/wasm-ts/package.json", lambda d: d.update(version="0.2.0")), True),
    ("pyproject-version-drift", lambda b: _mutate_text(b, "sdk/python/pyproject.toml", 'version = "0.1.0"', 'version = "0.2.0"'), True),
    ("pc-template-hardcoded-version", lambda b: _mutate_text(b, "sdk/c/packaging/cipherrep.pc.in", "Version: @VERSION@", "Version: 0.1.0"), True),
    ("negative-fixture-became-valid", lambda b: shutil.copy2(b / "tests/manifests/valid-manifest.json", b / "tests/manifests/invalid-bad-layer.json"), True),
]


def copy_sdk(base):
    shutil.copytree(ROOT / "sdk", base / "sdk",
                    ignore=shutil.ignore_patterns("__pycache__", "node_modules", "pkg"))


def run_selftest():
    failed = 0
    for name, mutate, expect_fail in SELFTEST_CASES:
        with tempfile.TemporaryDirectory(prefix="vmf-") as td:
            base = Path(td)
            (base / "spec/schemas/meta").mkdir(parents=True)
            shutil.copy2(ROOT / SCHEMA_REL, base / SCHEMA_REL)
            shutil.copy2(ROOT / "Cargo.toml", base / "Cargo.toml")
            shutil.copytree(ROOT / "crates", base / "crates")
            copy_sdk(base)
            shutil.copytree(ROOT / "tests/manifests", base / "tests/manifests")
            if mutate is not None:
                mutate(base)
            buf = io.StringIO()
            try:
                with contextlib.redirect_stdout(buf):
                    rc = main(["--root", str(base)])
                crashed = False
            except Exception as exc:
                rc, crashed = None, repr(exc)
        found = "FINDING" in buf.getvalue()
        ok = (not crashed) and ((rc == 1 and found) if expect_fail else (rc == 0 and not found))
        print(f"SELFTEST {'PASS' if ok else 'FAIL'} {name}" + (f" crashed={crashed}" if crashed else ""))
        if not ok:
            failed += 1
    print(f"selftest cases={len(SELFTEST_CASES)} failed={failed}")
    return 1 if failed else 0


def main(argv=None):
    ap = argparse.ArgumentParser(description="Validate CR-ENG-002 module manifests (stdlib only).")
    ap.add_argument("--root", default=str(ROOT), help="repository root (default: this repo)")
    ap.add_argument("--selftest", action="store_true", help="run mutation self-tests on scratch copies")
    args = ap.parse_args(argv)
    if args.selftest:
        return run_selftest()
    root = Path(args.root).resolve()
    findings, crates_checked, sdk_checked, pos_count, neg_count = validate_root(root)
    for f in findings:
        print(f"FINDING: {f}")
    print(
        f"validate_manifests: crates={crates_checked}, sdk={sdk_checked}, fixtures(pos={pos_count}, neg={neg_count}); "
        f"{len(findings)} finding(s)"
    )
    return 1 if findings else 0


if __name__ == "__main__":
    sys.exit(main())
