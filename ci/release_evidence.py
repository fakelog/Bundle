#!/usr/bin/env python3
"""Bind release bytes to explicit local build, SBOM and qualification evidence."""
import argparse
from contextlib import contextmanager
import gzip
import hashlib
import hmac
import json
import os
from pathlib import Path, PurePosixPath
import re
import stat
import sys
import tarfile
import zlib

import sbom

SHA = re.compile(r"[0-9a-f]{64}\Z")
GIT = re.compile(r"(?:[0-9a-f]{40}|[0-9a-f]{64})\Z")
TOKEN = re.compile(r"[a-z0-9][a-z0-9_-]{1,64}\Z")
PATH_SEGMENT = re.compile(r"[A-Za-z0-9._+~-]{1,160}\Z")
SEMVER = re.compile(r"[0-9][A-Za-z0-9.+-]{0,63}\Z")
OCTAL = re.compile(r"0[0-7]{3}\Z")
TARGET = "x86_64-unknown-linux-musl"
JSON_LIMIT = 16 * 1024 * 1024
FILE_LIMIT = 512 * 1024 * 1024
ARCHIVE_EXPANDED_LIMIT = 1024 * 1024 * 1024
MAX_ARCHIVE_MEMBERS = 512
STATES = {"PASS", "FAIL", "NOT_RUN"}
GATES = (
    "headless", "reproducibility", "enterprise-operator", "target-vm",
    "independent-distro", "independent-security-review",
)
BINARIES = {
    "cli": {"bundle", "bundle-runtime"},
    "desktop": {"bundle", "bundle-runtime", "bundle-manager"},
}


def require(ok, why):
    if not ok:
        raise ValueError(why)


def shape(value, keys, desc):
    require(isinstance(value, dict) and value.keys() == set(keys), f"invalid {desc} fields")


def valid_hex(value, rule=SHA):
    return isinstance(value, str) and rule.fullmatch(value) is not None


def path_parts(name):
    require(isinstance(name, str) and 0 < len(name) <= 1024, "invalid evidence path")
    parts = name.split("/")
    require(len(parts) <= 12 and all(
        PATH_SEGMENT.fullmatch(p) and p not in (".", "..") for p in parts
    ), "expected normalized relative evidence path (no symlinks)")
    return parts


def strict_json(data):
    def unique(pairs):
        result = {}
        for key, value in pairs:
            require(key not in result, "duplicate JSON field")
            result[key] = value
        return result

    def invalid_constant(_):
        raise ValueError("non-finite JSON numbers not allowed")

    return json.loads(data, object_pairs_hook=unique, parse_constant=invalid_constant)


def digest_file(source, limit=FILE_LIMIT, prefix=b""):
    count, digest = len(prefix), hashlib.sha256(prefix)
    while block := source.read(1024 * 1024):
        count += len(block)
        require(count <= limit, "evidence file exceeds size limit")
        digest.update(block)
    return {"sha256": digest.hexdigest(), "size_bytes": count}


class Kit:
    """Reader limited to regular files beneath one explicitly selected directory."""

    def __init__(self, root):
        self.dir = os.open(root, os.O_DIRECTORY | os.O_NOFOLLOW | os.O_RDONLY)

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        os.close(self.dir)

    @contextmanager
    def file(self, name):
        parts = path_parts(name)
        parent = os.dup(self.dir)
        try:
            for part in parts[:-1]:
                next_dir = os.open(part, os.O_DIRECTORY | os.O_NOFOLLOW | os.O_RDONLY, dir_fd=parent)
                os.close(parent)
                parent = next_dir
            # Stat an anchored O_PATH descriptor first, then reopen the same
            # inode; never even activate a device or block on a FIFO.
            fd = os.open(parts[-1], os.O_PATH | os.O_NOFOLLOW, dir_fd=parent)
            try:
                info = os.fstat(fd)
                require(stat.S_ISREG(info.st_mode), "expected regular evidence file")
                with open(f"/proc/self/fd/{fd}", "rb") as source:
                    yield source, info
            finally:
                os.close(fd)
        finally:
            os.close(parent)

    def metadata(self, name, limit=JSON_LIMIT):
        with self.file(name) as (f, info):
            require(info.st_size <= limit, "metadata file exceeds size limit")
            data = f.read(limit + 1)
            require(len(data) == info.st_size and len(data) <= limit, "metadata file changed or oversized")
        return data, {"sha256": hashlib.sha256(data).hexdigest(), "size_bytes": len(data)}

    def record(self, name):
        with self.file(name) as (f, info):
            require(info.st_size <= FILE_LIMIT, "evidence file exceeds size limit")
            record = digest_file(f)
            require(record["size_bytes"] == info.st_size, "evidence file changed length")
        return record


def descriptor_coordinates(commit, tree, target, profile):
    require(valid_hex(commit, GIT) and valid_hex(tree, GIT) and len(commit) == len(tree), "invalid Git commit/tree IDs")
    require(target == TARGET, "unsupported release target")
    require(profile in BINARIES, "unsupported release profile")
    return {"source": {"commit": commit, "tree": tree}, "target": target, "profile": profile}


def identity(value, expected):
    require(value == expected, "release source, target or profile mismatch")


def record_shape(value, *, mode=False):
    fields = {"sha256", "size_bytes"} | ({"mode"} if mode else set())
    shape(value, fields, "file record")
    require(valid_hex(value["sha256"]) and type(value["size_bytes"]) is int
            and 0 <= value["size_bytes"] <= FILE_LIMIT, "invalid file digest or size")
    if mode:
        require(isinstance(value["mode"], str) and OCTAL.fullmatch(value["mode"]), "invalid file mode")


def compare_record(a, b):
    require(a == {k: b[k] for k in ("sha256", "size_bytes")}, "release file digest or size mismatch")


def load_build(kit, name, selected, files):
    data, files[name] = kit.metadata(name)
    build = strict_json(data)
    shape(build, {"schema", "source", "version", "lock_sha256", "toolchain", "profiles"}, "build report")
    require(type(build["schema"]) is int and build["schema"] == 1, "unsupported build schema")
    source = build["source"]
    shape(source, {"commit", "tree", "source_date_epoch"}, "build source")
    require(type(source["source_date_epoch"]) is int and source["source_date_epoch"] >= 0, "invalid source epoch")
    profile = selected["profile"]
    identity({"source": {k: source[k] for k in ("commit", "tree")},
              "target": build["toolchain"]["target"], "profile": profile}, selected)
    require(valid_hex(build["lock_sha256"]), "invalid Cargo.lock hash")
    require(isinstance(build["version"], str) and SEMVER.fullmatch(build["version"]), "invalid build version")
    require(isinstance(build["profiles"], dict) and profile in build["profiles"], "build profile not found")
    p = build["profiles"][profile]
    shape(p, {"name", "archive_name", "archive", "stage", "elf"}, "build profile")
    prefix = "bundle" if profile == "cli" else "bundle-desktop"
    expected = f"{prefix}-{build['version']}-linux-x86_64"
    require(p["name"] == expected and p["archive_name"] == expected + ".tar.gz", "unexpected release archive name")
    require(profile != "desktop" or "qt" in build["toolchain"], "desktop profile lacks Qt inputs")
    record_shape(p["archive"], mode=True)
    shape(p["stage"], {"directories", "files"}, "release stage")
    directories, members = p["stage"]["directories"], p["stage"]["files"]
    require(isinstance(directories, dict) and isinstance(members, dict) and
            0 < len(directories) + len(members) < MAX_ARCHIVE_MEMBERS and not directories.keys() & members.keys(),
            "invalid stage inventory size or contents")
    for n, m in directories.items():
        path_parts(n)
        require(isinstance(m, str) and OCTAL.fullmatch(m), "invalid directory mode")
    for n, rec in members.items():
        path_parts(n)
        record_shape(rec, mode=True)
    shape(p["elf"], BINARIES[profile], "release ELF members")
    for n, rec in p["elf"].items():
        require(rec == members[n] and rec["mode"] == "0755" and rec["size_bytes"] >= 64,
                "ELF record differs from staged members")
    require(profile != "cli" or "bundle-manager" not in members, "Qt manager found in CLI profile")
    archive_name = (PurePosixPath(name).parent / "artifacts" / p["archive_name"]).as_posix()
    sidecar = archive_name + ".sha256"
    files[archive_name] = kit.record(archive_name)
    compare_record(files[archive_name], p["archive"])
    sidecar_data, files[sidecar] = kit.metadata(sidecar, 1024)
    require(sidecar_data == f"{p['archive']['sha256']}  {p['archive_name']}\n".encode(),
            "archive checksum sidecar does not match")
    return build["lock_sha256"], p, archive_name, build


def load_sbom(kit, name, selected, lock, files, offline_validator):
    data, files[name] = kit.metadata(name)
    index = strict_json(data)
    shape(index, {"schema", "format", "spec_version", "scope", "excluded", "source", "target",
                  "lock_sha256", "generator", "schema_validation", "source_date_epoch",
                  "source_timestamp", "documents"}, "SBOM index")
    require(type(index["schema"]) is int and index["schema"] == 1 and index["scope"] == sbom.SCOPE and
            index["format"] == sbom.FORMAT and index["spec_version"] == sbom.SCHEMA_VERSION,
            "unsupported SBOM format or scope")
    require(index["excluded"] == list(sbom.EXCLUSIONS), "incorrect SBOM scope exclusions")
    require(index["lock_sha256"] == lock, "SBOM/build Cargo.lock mismatch")
    identity({"source": index["source"], "target": index["target"], "profile": selected["profile"]}, selected)
    require(index["generator"] == {"name": "cargo-cyclonedx", "version": sbom.PIN, "sha256": sbom.GENERATOR_SHA256},
            "unrecognized SBOM generator")
    require(index["schema_validation"] == {"status": "PASS", "tag": sbom.SCHEMA_TAG, "files": sbom.SCHEMAS},
            "missing official schema-validation record")
    require(isinstance(index["documents"], list) and 0 < len(index["documents"]) <= 256, "invalid SBOM document list")
    found = set()
    for row in index["documents"]:
        shape(row, {"crate", "file", "sha256", "size"}, "SBOM document index entry")
        crate = row["crate"]
        require(isinstance(crate, str) and re.fullmatch(r"[A-Za-z0-9_-]{1,100}", crate) and crate not in found
                and row["file"] == f"{crate}.cdx.json", "invalid or duplicate SBOM document")
        found.add(crate)
        filename = (PurePosixPath(name).parent / row["file"]).as_posix()
        body, files[filename] = kit.metadata(filename)
        rec = {"sha256": row["sha256"], "size_bytes": row["size"]}
        record_shape(rec)
        compare_record(files[filename], rec)
        doc = strict_json(body)
        require(doc["bomFormat"] == sbom.FORMAT and doc["specVersion"] == sbom.SCHEMA_VERSION
                and doc["metadata"]["component"]["name"] == crate, "SBOM document identity mismatch")
        properties = doc["metadata"].get("properties", [])
        require({"name": "cdx:rustc:sbom:target:triple", "value": selected["target"]} in properties,
                "SBOM document target mismatch")
        if offline_validator is not None:
            offline_validator.validate(doc)
    require({"bundle-cli", "bundle-runtime"} <= found, "SBOM lacks release Cargo crates")


def required_gates(profile):
    return set(GATES) | ({"qt-desktop"} if profile == "desktop" else set())


def check_gate_record(kit, path, name, status, selected, archive, build, files):
    raw, files[path] = kit.metadata(path)
    proof = strict_json(raw)
    shape(proof, {"schema", "gate", "status", "subject", "archive_sha256", "observations"}, "gate proof")
    require(type(proof["schema"]) is int and proof["schema"] == 1 and proof["gate"] == name
            and proof["status"] == status, f"gate proof does not show {name}={status}")
    identity(proof["subject"], selected)
    require(proof["archive_sha256"] == archive["sha256"], "gate proof refers to different archive bytes")
    observations = proof["observations"]
    require(isinstance(observations, list) and 0 < len(observations) <= 8, "missing gate observations")
    docs = {}
    for row in observations:
        shape(row, {"path", "sha256", "size_bytes"}, "gate observation")
        source = row["path"]
        require(isinstance(source, str) and source != path and source not in docs, "invalid or duplicate gate observation")
        rec = {"sha256": row["sha256"], "size_bytes": row["size_bytes"]}
        record_shape(rec)
        require(kit.record(source) == rec, "gate observation digest or size mismatch")
        files[source] = rec
        docs[source] = rec
    if name == "reproducibility" and status == "PASS":
        validate_reproducibility(kit, docs, selected, build)


def validate_reproducibility(kit, docs, selected, build):
    summary = [p for p in docs if PurePosixPath(p).name == "rebuild.json"]
    runs = sorted(p for p in docs if PurePosixPath(p).name == "build.json")
    require(len(summary) == 1 and len(runs) == 2, "reproducibility requires rebuild.json and two separate build inventories")
    result = strict_json(kit.metadata(summary[0])[0])
    require(type(result["schema"]) is int and result["schema"] == 1 and result["status"] == "PASS",
            "independent rebuild has no PASS")
    source = result["source"]
    identity({"source": {k: source[k] for k in ("commit", "tree")}, "target": result["design"]["target"],
              "profile": selected["profile"]}, selected)
    require(result["runs"] == {"build-a": "PASS", "build-b": "PASS"} and
            all(result["design"].get(f) is True for f in ("fresh_target_each_run", "separate_source_paths",
                                                         "separate_cargo_home", "separate_staging")),
            "rebuild proof lacks two successful independent builds")
    kind = selected["profile"]
    require(result["comparison"]["toolchain"] == result["comparison"]["lock"] == "PASS",
            "rebuild toolchain or dependency lock not matched")
    comparison = result["comparison"]["profiles"][kind]
    require(comparison["archive"] == comparison["staged_tree"] == "PASS" and
            comparison["elf"] == dict.fromkeys(BINARIES[kind], "PASS"), "rebuild archive/stage/ELF comparison not PASS")
    require({PurePosixPath(p).parent.name for p in runs} == {"build-a", "build-b"},
            "rebuild inventory paths are not two distinct runs")
    require(source == build["source"] and result["cache"]["lock_sha256"] == build["lock_sha256"],
            "rebuild summary source epoch or dependency lock differs from selected build")
    expected_profile = build["profiles"][kind]
    for path in runs:
        observed = strict_json(kit.metadata(path)[0])
        shape(observed, build.keys(), "independent build report")
        require(all(observed[field] == build[field] for field in (
                    "schema", "source", "version", "lock_sha256", "toolchain")
                ),
                "independent build inputs differ from selected build")
        require(observed["profiles"][kind] == expected_profile,
                "independent archive, stage or ELF inventory differs from selected build")



def load_qualification(kit, name, selected, archive, build, classification, files):
    data, files[name] = kit.metadata(name)
    doc = strict_json(data)
    shape(doc, {"schema", "subject", "archive_sha256", "gates"}, "qualification report")
    require(type(doc["schema"]) is int and doc["schema"] == 1, "unsupported qualification schema")
    identity(doc["subject"], selected)
    require(doc["archive_sha256"] == archive["sha256"], "qualification belongs to different archive bytes")
    gates = doc["gates"]
    shape(gates, required_gates(selected["profile"]), "qualification gates")
    states = {}
    for name, gate in gates.items():
        shape(gate, {"status", "proofs"}, "gate entry")
        status, proofs = gate["status"], gate["proofs"]
        require(isinstance(status, str) and status in STATES, f"invalid {name} gate result")
        require(isinstance(proofs, list) and len(proofs) <= 8 and
                all(isinstance(p, str) for p in proofs) and len(set(proofs)) == len(proofs),
                f"invalid {name} proof list")
        if status != "NOT_RUN":
            require(bool(proofs), f"{name} requires explicit evidence")
        else:
            require(not proofs, f"{name} NOT_RUN must not carry successful proof")
        for proof in proofs:
            check_gate_record(kit, proof, name, status, selected, archive, build, files)
        states[name] = status
    if classification == "production":
        require(all(s == "PASS" for s in states.values()), "production requires every gate PASS")
    return states


class Bounded:
    """Upper bound decompression even for malformed header metadata."""
    def __init__(self, source):
        self.source = source
        self.left = ARCHIVE_EXPANDED_LIMIT

    def read(self, size):
        require(size >= 0 and size <= self.left, "release archive exceeds expanded limit")
        data = self.source.read(size)
        self.left -= len(data)
        return data


def validate_archive(kit, name, profile, *, manager_inspector=None):
    # Inspect streamed member descriptors and bytes; no archive extraction,
    # execution, link traversal, dynamic loader or filesystem changes.
    with kit.file(name) as (raw, _), gzip.GzipFile(fileobj=raw) as gz, tarfile.open(fileobj=Bounded(gz), mode="r|") as tar:
        root = profile["name"]
        expected = profile["stage"]
        seen_dirs, seen_files = set(), set()
        for i, member in enumerate(tar):
            require(i < MAX_ARCHIVE_MEMBERS, "too many archive members")
            parts = path_parts(member.name.rstrip("/"))
            require(parts[0] == root, "archive does not have the expected release root")
            label = "/".join(parts[1:])
            if member.isdir():
                require(label not in seen_dirs and (not label or label in expected["directories"]),
                        "unexpected or duplicate release directory")
                seen_dirs.add(label)
                mode = "0755" if not label else expected["directories"][label]
                require(f"{member.mode:04o}" == mode, "release directory mode mismatch")
            else:
                require(member.isreg() and label not in seen_files and label in expected["files"],
                        "unexpected, linked or duplicate release member")
                seen_files.add(label)
                rec = expected["files"][label]
                require(member.size == rec["size_bytes"] and f"{member.mode:04o}" == rec["mode"],
                        "release member size or mode mismatch")
                f = tar.extractfile(member)
                require(f is not None, "release member not readable")
                with f:
                    prefix = b""
                    if label in profile["elf"]:
                        prefix = f.read(20)
                        require(len(prefix) == 20 and prefix[:7] == b"\x7fELF\x02\x01\x01"
                                and prefix[18:20] == b"\x3e\0", "expected Linux x86_64 ELF release executable")
                    observed = (manager_inspector(f, prefix) if label == "bundle-manager" and
                                manager_inspector is not None else digest_file(f, prefix=prefix))
                    compare_record(observed, rec)
        require(seen_files == expected["files"].keys() and
                seen_dirs == expected["directories"].keys() | {""}, "release archive member set incomplete")


def build_descriptor(kit, selected, build, index, qualification, classification, *, check_archive, offline_validator):
    require(classification in {"rc", "production"}, "unknown release classification")
    files = {}
    lock, profile, archive_name, build_record = load_build(kit, build, selected, files)
    load_sbom(kit, index, selected, lock, files, offline_validator)
    states = load_qualification(kit, qualification, selected, files[archive_name], build_record, classification, files)
    if check_archive:
        validate_archive(kit, archive_name, profile)
    return {
        "schema": 1, "kind": "bundle-local-release-evidence",
        "subject": selected, "classification": classification,
        "build": build, "sbom": index, "qualification": qualification,
        "archive": archive_name, "gate_states": states, "files": files,
    }


def write_fresh(path, value):
    body = sbom.canonical(value)
    with path.open("xb") as source:
        source.write(body)
    return hashlib.sha256(body).hexdigest()


def make(args, kit, expected, validator):
    descriptor = build_descriptor(kit, expected, args.build, args.sbom, args.qualification, args.classification,
                                  check_archive=True, offline_validator=validator)
    print(f"descriptor_sha256={write_fresh(args.output, descriptor)}")


def verify(args, kit, expected, validator):
    raw, info = kit.metadata(args.descriptor)
    require(valid_hex(args.expected_sha256) and hmac.compare_digest(args.expected_sha256, info["sha256"]),
            "descriptor does not match the required out-of-band SHA-256")
    doc = strict_json(raw)
    shape(doc, {"schema", "kind", "subject", "classification", "build", "sbom", "qualification",
                "archive", "gate_states", "files"}, "release descriptor")
    require(type(doc["schema"]) is int and doc["schema"] == 1 and
            doc["kind"] == "bundle-local-release-evidence", "unsupported descriptor")
    identity(doc["subject"], expected)
    require(not args.require_production or doc["classification"] == "production", "descriptor is not a production claim")
    require(raw == sbom.canonical(doc), "descriptor not canonical")
    expected_doc = build_descriptor(kit, expected, doc["build"], doc["sbom"], doc["qualification"],
                                    doc["classification"], check_archive=args.check_archive,
                                    offline_validator=validator)
    require(doc == expected_doc, "descriptor or member evidence mismatch")
    print("PASS: exact release evidence content matched; publisher provenance is NOT established")


def template(args, kit, expected):
    files = {}
    _, _, archive, _ = load_build(kit, args.build, expected, files)
    doc = {"schema": 1, "subject": expected, "archive_sha256": files[archive]["sha256"],
           "gates": {g: {"status": "NOT_RUN", "proofs": []} for g in sorted(required_gates(expected["profile"]))}}
    write_fresh(args.output, doc)


def gate_record(args, kit, expected):
    require(args.gate in required_gates(expected["profile"]), "unknown gate for requested profile")
    _, _, path, build = load_build(kit, args.build, expected, files := {})
    require(1 <= len(args.observation) <= 8 and len(set(args.observation)) == len(args.observation),
            "expected one to eight distinct observations")
    evidence = [{"path": name, **kit.record(name)} for name in sorted(args.observation)]
    if args.gate == "reproducibility" and args.status == "PASS":
        validate_reproducibility(kit, args.observation, expected, build)
    write_fresh(args.output, {"schema": 1, "gate": args.gate, "status": args.status, "subject": expected,
                              "archive_sha256": files[path]["sha256"], "observations": evidence})


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    sub = parser.add_subparsers(dest="operation", required=True)
    for mode in ("make", "verify", "qualification-template", "gate-record"):
        cmd = sub.add_parser(mode)
        cmd.add_argument("--root", required=True, type=Path)
        cmd.add_argument("--commit", required=True)
        cmd.add_argument("--tree", required=True)
        cmd.add_argument("--target", required=True)
        cmd.add_argument("--profile", required=True, choices=sorted(BINARIES))
        if mode in ("make", "verify"):
            cmd.add_argument("--schema-dir", type=Path)
        if mode in ("make", "qualification-template", "gate-record"):
            cmd.add_argument("--build", default="build.json")
            cmd.add_argument("--output", required=True, type=Path)
        if mode == "make":
            cmd.add_argument("--sbom", default="sbom/index.json")
            cmd.add_argument("--qualification", default="qualification.json")
            cmd.add_argument("--classification", default="rc", choices=("rc", "production"))
        if mode == "gate-record":
            cmd.add_argument("--gate", required=True)
            cmd.add_argument("--status", required=True, choices=("PASS", "FAIL"))
            cmd.add_argument("--observation", required=True, action="append")
        if mode == "verify":
            cmd.add_argument("--descriptor", default="release-evidence.json")
            cmd.add_argument("--expected-sha256", required=True)
            cmd.add_argument("--check-archive", action="store_true")
            cmd.add_argument("--require-production", action="store_true")
    args = parser.parse_args()
    try:
        subject = descriptor_coordinates(args.commit, args.tree, args.target, args.profile)
        with Kit(args.root) as kit:
            schema_dir = getattr(args, "schema_dir", None)
            validator = sbom.validator(schema_dir) if schema_dir else None
            if args.operation == "make":
                make(args, kit, subject, validator)
            elif args.operation == "verify":
                verify(args, kit, subject, validator)
            elif args.operation == "qualification-template":
                template(args, kit, subject)
            else:
                gate_record(args, kit, subject)
    except (ValueError, KeyError, OSError, TypeError, IndexError, ImportError, RecursionError,
            tarfile.TarError, EOFError, zlib.error) as exc:
        print(f"release evidence: {exc}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
