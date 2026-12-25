#!/usr/bin/env python3
"""Inventory two authenticated CLI ELF files; never install, execute or admit a release."""
import argparse
import gzip
import os
from pathlib import Path
import re
import resource
import subprocess
import sys
import tarfile
import tempfile
import zlib

import release_evidence as ev
import release_gate as gate

TOOLS = ("bundle", "bundle-runtime")
BUILD_TOOLS = {"ar", "assembler", "cargo", "cc", "gzip", "ld_bfd", "readelf", "rustc", "tar"}
READELF = Path("/usr/bin/readelf")
ENV = {"PATH": "/usr/bin:/bin", "LC_ALL": "C", "DEBUGINFOD_URLS": ""}
MAX_OUTPUT = 256 * 1024
CHECK = ev.require


def match(pattern, text):
    result = re.fullmatch(pattern, text)
    CHECK(result, "unsupported readelf output")
    return result


def run_readelf(option, file, work):
    # Regular anonymous files allow a kernel-enforced output bound, not an unbounded pipe.
    def limit():
        resource.setrlimit(resource.RLIMIT_FSIZE, (MAX_OUTPUT + 1, MAX_OUTPUT + 1))

    with tempfile.TemporaryFile(dir=work) as out, tempfile.TemporaryFile(dir=work) as err:
        r = subprocess.run([READELF, "-W", "-wN", option, "--", file], env=ENV, cwd=work,
                           stdin=subprocess.DEVNULL, stdout=out, stderr=err,
                           preexec_fn=limit, timeout=10, check=False)
        CHECK(r.returncode == 0 and err.tell() == 0 and 0 < out.tell() <= MAX_OUTPUT,
              "readelf failed, warned or exceeded output limit")
        out.seek(0)
        return out.read(MAX_OUTPUT).decode("ascii").strip()


def header(doc):
    lines = doc.splitlines()
    CHECK(lines[0] == "ELF Header:", "unknown ELF header")
    fields = {}
    for line in lines[1:]:
        k, v = match(r"  ([^:]+):\s+(.+?)\s*", line).groups()
        fields.setdefault(k, []).append(v)
    def one(key):
        CHECK(len(fields.get(key, [])) == 1, "ambiguous or missing ELF header field")
        return fields[key][0]
    CHECK(one("Class") == "ELF64" and one("Data") == "2's complement, little endian"
          and one("Machine") == "Advanced Micro Devices X86-64", "non-profile ELF identity")
    kind = match(r"(DYN|EXEC) \([^()]+\)", one("Type"))[1]
    count = int(match(r"[0-9]{1,3}", one("Number of program headers"))[0])
    CHECK(0 < count < 256, "unexpected program header count")
    return "ET_" + kind, count


def programs(doc, count):
    CHECK(doc.count("Program Headers:") == 1 and doc.count("Section to Segment mapping:") == 1,
          "ambiguous or unsupported program header table")
    table = doc.split("Program Headers:\n")[1].split("Section to Segment mapping:")[0].strip().splitlines()
    CHECK(table[0].split() == "Type Offset VirtAddr PhysAddr FileSiz MemSiz Flg Align".split(),
          "unexpected program header columns")
    tags, awaiting_interp = [], False
    for line in table[1:]:
        if not line.strip():
            continue
        if awaiting_interp:
            match(r"\s*\[Requesting program interpreter: [^\[\]\n]+\]\s*", line)
            awaiting_interp = False
            continue
        tag = match(r"\s*([A-Z0-9_]+)(?:\s+0x[0-9a-f]+){5}\s+([RWE ]*)\s+0x[0-9a-f]+\s*", line)[1]
        tags.append(tag)
        awaiting_interp = tag == "INTERP"
    CHECK(not awaiting_interp and len(tags) == count and tags.count("INTERP") <= 1
          and tags.count("DYNAMIC") <= 1 and "LOAD" in tags, "incomplete program headers")
    return "INTERP" in tags, "DYNAMIC" in tags


def dynamic(doc, present):
    empty = "There is no dynamic section in this file."
    if not present:
        CHECK(doc == empty, "dynamic segment/table mismatch")
        return [], False, False, False, False
    lines = doc.splitlines()
    n = int(match(r"Dynamic section at offset 0x[0-9a-f]+ contains ([0-9]{1,4}) entries:", lines[0])[1])
    CHECK(lines[1].split() == ["Tag", "Type", "Name/Value"] and len(lines) == n + 2 and n > 0,
          "unexpected dynamic table shape")
    names, flags = [], set()
    # Bind field labels to tag numbers, not to incidental strings embedded in other rows.
    recognized = {1: "NEEDED", 15: "RPATH", 29: "RUNPATH", 0x6ffffffb: "FLAGS_1",
                  0x6ffffffe: "VERNEED", 0x6fffffff: "VERNEEDNUM", 0: "NULL"}
    pie = False
    for i, line in enumerate(lines[2:]):
        tag, kind, value = match(r"\s*(0x[0-9a-f]+) \(([A-Z0-9_]+)\)\s+(.+?)\s*", line).groups()
        tag = int(tag, 16)
        CHECK(recognized.get(tag, kind) == kind and (kind not in recognized.values() or tag in recognized)
              and ((kind == "NULL") == (i == n - 1)), "unknown or inconsistent dynamic tag")
        CHECK(kind not in {"AUXILIARY", "FILTER", "AUDIT", "DEPAUDIT"}, "unsupported dynamic dependency tag")
        if kind in {"VERNEED", "VERNEEDNUM"}:
            CHECK(kind not in flags, "duplicate version-needs tag")
            flags.add(kind)
        if kind == "NEEDED":
            name = match(r"Shared library: \[([A-Za-z0-9_+.-]{1,160})\]", value)[1]
            CHECK(name not in (".", "..") and name not in names, "ambiguous DT_NEEDED")
            names.append(name)
        if kind in ("RPATH", "RUNPATH", "FLAGS_1"):
            CHECK(kind not in flags, "duplicate dynamic field")
            flags.add(kind)
            if kind == "FLAGS_1":
                pie = "PIE" in match(r"Flags:( [A-Z0-9_]+)*", value)[0].split()[1:]
            else:
                label = "rpath" if kind == "RPATH" else "runpath"
                match(r"Library " + label + r": \[[^\[\]\n]*\]", value)
    CHECK(("VERNEED" in flags) == ("VERNEEDNUM" in flags), "incomplete dynamic version-needs tags")
    return sorted(names), "RPATH" in flags, "RUNPATH" in flags, pie, "VERNEED" in flags


def glibc_requirement(doc, has_needs):
    if doc == "No version information found in this file.":
        CHECK(not has_needs, "version requirements absent from readelf table")
        return False
    CHECK(has_needs, "version requirements absent from dynamic tags")
    # A name in the symbol table or a version *definition* is not a requirement.
    # v1 accepts a single standard GNU version-needs table, with optional symbol table.
    blocks = re.split(r"\n\s*\n", doc)
    CHECK(1 <= len(blocks) <= 2, "unsupported version tables")
    if len(blocks) == 2:
        sym = blocks.pop(0).splitlines()
        count = int(match(r"Version symbols section '[^']+' contains ([0-9]+) entries:", sym[0])[1])
        match(r"\s*Addr: 0x[0-9a-f]+\s+Offset: 0x[0-9a-f]+\s+Link: \d+ \([^()]+\)", sym[1])
        seen = 0
        for line in sym[2:]:
            off, values = match(r"\s*([0-9a-f]+):\s*(.+)", line).groups()
            CHECK(int(off, 16) == seen, "incomplete version-symbol table")
            row = re.findall(r"[0-9a-f]+h?\s*\([^()]+\)", values)
            CHECK(row and "".join(values.split()) == "".join("".join(row).split()),
                  "unsupported version-symbol row")
            seen += len(row)
        CHECK(seen == count, "incomplete version-symbol table")
    lines = blocks[0].splitlines()
    count = int(match(r"Version needs section '[^']+' contains ([0-9]+) entr(?:y|ies):", lines[0])[1])
    match(r"\s*Addr: 0x[0-9a-f]+\s+Offset: 0x[0-9a-f]+\s+Link: \d+ \([^()]+\)", lines[1])
    files = left = 0
    has_glibc = False
    for line in lines[2:]:
        if left == 0:
            left = int(match(r"\s*0x[0-9a-f]+: Version: 1\s+File: [A-Za-z0-9_.+-]+\s+Cnt: ([0-9]+)", line)[1])
            CHECK(left > 0, "empty version needs file")
            files += 1
        else:
            name = match(r"\s*0x[0-9a-f]+:\s+Name: ([A-Za-z0-9_.+-]+)\s+Flags: [A-Za-z0-9_| ]+\s+Version: \d+", line)[1]
            has_glibc |= name.startswith("GLIBC_")
            left -= 1
    CHECK(files == count and count > 0 and left == 0, "incomplete version-needs table")
    return has_glibc


def file_record(path):
    with path.open("rb") as stream:
        return ev.digest_file(stream)


def observe(path, record, work):
    want = {k: record[k] for k in ("size_bytes", "sha256")}
    CHECK(file_record(path) == want, "ELF differs before inspection")
    kind, count = header(run_readelf("-h", path, work))
    interp, segment = programs(run_readelf("-l", path, work), count)
    needed, rpath, runpath, pie, has_needs = dynamic(run_readelf("-d", path, work), segment)
    glibc = glibc_requirement(run_readelf("-V", path, work), has_needs)
    CHECK(file_record(path) == want, "ELF differs after inspection")
    return want | {"name": path.name, "elf_class": "ELF64", "byte_order": "little", "machine": "x86_64",
                   "elf_type": kind, "pt_interp": interp, "pt_dynamic": segment, "dt_needed": needed,
                   "dt_rpath_present": rpath, "dt_runpath_present": runpath, "df_1_pie": pie,
                   "visible_glibc_version_requirement": glibc,
                   "static_pie_layout": kind == "ET_DYN" and pie and not interp and not needed}


def stage_tools(archive, profile, work):
    # The *whole* archive was verified earlier and copied by exact hash. Only
    # these two regular member streams can become private, non-executable files.
    names = {profile["name"] + "/" + name: name for name in TOOLS}
    found = set()
    with gzip.open(archive, "rb") as gz, tarfile.open(fileobj=ev.Bounded(gz), mode="r|") as tar:
        for i, member in enumerate(tar):
            CHECK(i < ev.MAX_ARCHIVE_MEMBERS, "too many archive members")
            name = names.get(member.name)
            if name is None:
                continue
            expected = profile["elf"][name]
            CHECK(member.isreg() and name not in found and member.size == expected["size_bytes"]
                  and member.mode == 0o755, "wrong, duplicate or linked ELF member")
            found.add(name)
            with tar.extractfile(member) as src, (work / name).open("xb") as out:
                while chunk := src.read(1 << 20):
                    out.write(chunk)
    CHECK(found == set(TOOLS), "missing regular ELF member")


def fingerprints(toolchain):
    CHECK(set(toolchain) == BUILD_TOOLS | {"target"} and toolchain["target"] == ev.TARGET,
          "unsupported CLI-only build toolchain")
    result = {}
    for name in sorted(BUILD_TOOLS):
        row = toolchain[name]
        ev.shape(row, {"version", "sha256"}, "tool fingerprint")
        CHECK(ev.valid_hex(row["sha256"]) and isinstance(row["version"], str)
              and re.fullmatch(r"[ -~\n]{1,1024}", row["version"]) and "/" not in row["version"],
              "unsupported tool fingerprint")
        result[name] = row
    return result


def deb_fields(raw, expected_version):
    # Interpret only the actual control bytes, after the first-party matcher.
    gate.verify_deb_control(raw, expected_version)
    fields = {}
    for k in ("Package", "Architecture", "Version", "Depends"):
        values = re.findall(r"^" + k + r": ([^\n]+)$", raw.decode("ascii"), re.MULTILINE)
        CHECK(len(values) == 1, "unexpected Debian control field")
        fields[k] = values[0]
    deps = [part.strip() for part in fields["Depends"].split(",")]
    CHECK(deps == ["openssl", "erofs-utils"], "unsupported Debian Depends")
    return {"package": fields["Package"], "version": fields["Version"], "architecture": fields["Architecture"],
            "direct_depends": deps, "dependency_packages_shipped_in_deb": False,
            "transitive_debian_closure": "NOT_RUN", "system_install": "NOT_RUN"}


def inventory(args):
    CHECK(os.geteuid() != 0, "unprivileged operator required")
    args.scope = "headless-pilot"
    CHECK(args.profile == "cli", "only CLI profile supported")
    with ev.Kit(args.proof_root) as proof, ev.Kit(args.release_root) as release:
        request, req_rec, subject = gate.decide_request(args, proof)
        desc, build, _, desc_rec = gate.verify_release(args, release, request, subject)
        CHECK(desc["classification"] == "rc", "only headless RC descriptor supported")
        profile = build["profiles"]["cli"]
        tools = fingerprints(build["toolchain"])
        CHECK(file_record(READELF)["sha256"] == tools["readelf"]["sha256"],
              "fixed system examiner differs from recorded GNU readelf")
        ar = desc["files"][desc["archive"]]
        with tempfile.TemporaryDirectory(prefix=".bundle-deps-") as tmp:
            work = Path(tmp).resolve()
            deb, deb_rec, _, _ = gate.verify_deb(proof, request["proofs"], work, subject,
                                                desc_rec["sha256"], build, ar["sha256"], profile)
            control, _ = gate.read_deb_tar(deb, "ctrl")
            ver = gate.debian_version(build["version"], subject["source"]["commit"])
            fields = deb_fields(control["control"][1], ver)
            CHECK(file_record(deb) == deb_rec, "Debian bytes changed")
            archive = work / "release.tar.gz"
            gate.copy_exact(release, desc["archive"], archive, ar)
            stage_tools(archive, profile, work)
            rows = [observe(work / n, profile["elf"][n], work) for n in TOOLS]
            CHECK(file_record(archive) == ar, "archive bytes changed")
    return {"schema": "bundle-release-dependencies/v1", "subject": subject,
            "authority": "informational_only_not_an_admission_or_provenance",
            "inputs": {"request_sha256": req_rec["sha256"], "descriptor_sha256": desc_rec["sha256"],
                       "archive": {"name": profile["archive_name"], **ar}},
            "shipped_observed": rows,
            "build_declared": {"target": subject["target"], "toolchain": tools,
                               "build_record_sha256": desc["files"][desc["build"]]["sha256"],
                               "musl_version": "UNKNOWN", "rust_std_artifact_version": "UNKNOWN",
                               "static_link_component_graph": "UNKNOWN",
                               "cargo_cyclonedx": {"scope": ev.sbom.SCOPE, "index": desc["sbom"],
                                                   **desc["files"][desc["sbom"]]}},
            "deb_declared": {"name": deb.name, **deb_rec, **fields},
            "host_requirements_not_shipped": {
                "meaning": "role_requirements_not_observed_installations",
                "packing": ["erofs-utils (mkfs.erofs)"],
                "signed_verification": ["OpenSSL command-line tool"],
                "app_runtime": ["bubblewrap (bwrap)", "erofsfuse", "/dev/fuse and usable kernel FUSE",
                                "user namespace and sandbox support", "compatible application payload ABI"],
                "packing_tree_v1": ["explicit bounded native source", "matching trusted sibling bundle-runtime with tree-v1 ELF capability note"],
                "app_runtime_tree_v1": ["bubblewrap (bwrap) with --size, --file, --remount-ro",
                                        "sealed memfd, private tmpfs, user namespace and sandbox support",
                                        "valid signature and exact locally trusted publisher", "compatible application payload ABI",
                                        "no payload FUSE driver; portal workloads may separately need FUSE"],
                "optional_desktop": ["Qt for desktop manager (not in CLI profile)",
                                     "Wayland compositor and session services as required",
                                     "desktop portal/backend for portal-enabled workloads"]},
            "app_payloads": "OUT_OF_SCOPE", "host_inventory": "NOT_RUN"}


def publish(path, body):
    # A reader sees either no result or the complete canonical file. Never overwrite.
    with tempfile.NamedTemporaryFile(dir=path.parent, prefix=".bundle-inventory-") as f:
        f.write(body)
        f.flush()
        os.fsync(f.fileno())
        os.link(f.name, path)


class Once(argparse.Action):
    def __call__(self, parser, namespace, values, option_string=None):
        if hasattr(namespace, self.dest):
            parser.error("duplicate option: " + option_string)
        setattr(namespace, self.dest, values)


def main():
    p = argparse.ArgumentParser(description=__doc__, allow_abbrev=False, argument_default=argparse.SUPPRESS)
    for key in ("release-root", "proof-root", "schema-dir"):
        p.add_argument("--" + key, type=Path, required=True, action=Once)
    for key in ("expected-request-sha256", "expected-descriptor-sha256", "commit", "tree", "target", "profile"):
        p.add_argument("--" + key, required=True, action=Once)
    p.add_argument("--request", action=Once)
    p.add_argument("--output", type=Path, action=Once, help="publish a fresh JSON file; default stdout")
    args = p.parse_args()
    if not hasattr(args, "request"):
        args.request = "admission-request.json"
    # Imported gate's dpkg-deb subprocess uses PATH; keep it on trusted system directories.
    tmpdir = tempfile.gettempdir()
    os.environ.clear()
    os.environ.update(ENV)
    tempfile.tempdir = tmpdir
    try:
        doc = inventory(args)
        body = ev.sbom.canonical(doc)
        if hasattr(args, "output"):
            publish(args.output, body)
        else:
            sys.stdout.buffer.write(body)  # Emit only after all checks succeeded.
    except (ValueError, OSError, KeyError, TypeError, IndexError, EOFError, ImportError,
            RecursionError, tarfile.TarError, subprocess.SubprocessError, zlib.error) as exc:
        print("inventory refused: " + (str(exc) if isinstance(exc, gate.Rejected)
                                       else type(exc).__name__), file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
