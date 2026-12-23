#!/usr/bin/env python3
"""Make or verify an offline patch handoff; Python stdlib and Git only."""
import argparse
import gzip
import hashlib
import io
from pathlib import Path
import os
import re
import subprocess
import sys
import tempfile
from zipfile import ZIP_DEFLATED, ZipFile, ZipInfo

REPORTS = ("README-RU.md", "ANALYSIS-SPEC.md", "TEST-REPORT.md")
METADATA = {"BASE_COMMIT", "RESULT_TREE", "series", *REPORTS}
PATCH = re.compile(r"patches/[0-9]{4}\.patch\Z")
OID = re.compile(r"(?:[a-f0-9]{40}|[a-f0-9]{64})\Z")


def git(repo, *args):
    return subprocess.run(
        ["git", "-C", str(repo), "-c", "core.hooksPath=/dev/null",
         "-c", "user.name=Bundle verification", "-c", "user.email=verify@localhost",
         "-c", "commit.gpgsign=false", "-c", "am.threeWay=false", *map(str, args)],
        check=True, stdout=subprocess.PIPE,
    ).stdout


def oid(repo, value, kind):
    result = git(repo, "rev-parse", "--verify", "--end-of-options", f"{value}^{{{kind}}}")
    result = result.decode("ascii").strip()
    if not OID.fullmatch(result):
        raise ValueError("invalid Git object ID")
    return result


def sha(data):
    return hashlib.sha256(data).hexdigest()


def sums(members):
    return "".join(f"{sha(data)}  {name}\n" for name, data in sorted(members.items())).encode()


def source_bytes(repo, head):
    # Keep the Git metadata in the tar header (one full source revision).
    tar = git(repo, "archive", "--format=tar", "--prefix=Bundle/", head)
    result = io.BytesIO()
    with gzip.GzipFile(fileobj=result, filename="", mode="wb", mtime=0) as f:
        f.write(tar)
    return result.getvalue()


def make(repo, base_arg, head_arg, reports, output, include_source):
    base = oid(repo, base_arg, "commit")
    head = oid(repo, head_arg, "commit")
    tree = oid(repo, head, "tree")
    git(repo, "merge-base", "--is-ancestor", base, head)
    revs = git(repo, "rev-list", "--reverse", f"{base}..{head}").decode().splitlines()
    if not (1 <= len(revs) <= 9999) or git(repo, "rev-list", "--merges", f"{base}..{head}"):
        raise ValueError("expected 1–9999 linear, non-merge commits")
    members = {name: (reports / name).read_bytes() for name in REPORTS}
    for name, data in members.items():
        if not data.decode("utf-8").strip():
            raise ValueError(f"empty UTF-8 report: {name}")
    names = []
    for i, rev in enumerate(revs, 1):
        name = f"patches/{i:04d}.patch"
        names.append(name)
        members[name] = git(repo, "format-patch", "--stdout", "--no-cover-letter",
                            "--binary", "--full-index", "--no-signature", "--no-notes",
                            "--no-stat", "-1", rev)
    members.update({"BASE_COMMIT": (base + "\n").encode(),
                    "RESULT_TREE": (tree + "\n").encode(),
                    "series": ("\n".join(names) + "\n").encode()})
    if include_source:
        members["source.tar.gz"] = source_bytes(repo, head)
    members["SHA256SUMS"] = sums(members)
    # Publish a complete, verified artifact only. Never overwrite another file.
    with tempfile.TemporaryDirectory(dir=output.parent) as d:
        candidate = Path(d) / "handoff.zip"
        with ZipFile(candidate, "x", compression=ZIP_DEFLATED) as archive:
            for name, data in sorted(members.items()):
                entry = ZipInfo(name, (1980, 1, 1, 0, 0, 0))
                entry.create_system = 3
                entry.external_attr = 0o100644 << 16
                archive.writestr(entry, data, compress_type=ZIP_DEFLATED, compresslevel=9)
        verify(repo, candidate, base, tree, head if include_source else None)
        os.link(candidate, output)
    print(f"{len(revs)} patches; base {base}; result tree {tree}")
    print(f"{sha(output.read_bytes())}  {output.name}")


def verify(repo, archive, expected_base, expected_tree, source_head=None):
    # Only the designated reports, metadata, optional source and numbered patches
    # are accepted. Never invoke project code or extract arbitrary ZIP names.
    base = oid(repo, expected_base, "commit")
    if not OID.fullmatch(expected_tree):
        raise ValueError("supply the independently recorded full RESULT_TREE")
    with ZipFile(archive) as z:
        names = z.namelist()
        if len(set(names)) != len(names):
            raise ValueError("duplicate ZIP member")
        members = {name: z.read(name) for name in names}
    checksum = members.pop("SHA256SUMS")
    if sums(members) != checksum:
        raise ValueError("checksum list does not match all files")
    series = members["series"].decode("ascii").splitlines()
    if not series or series != [f"patches/{i:04d}.patch" for i in range(1, len(series)+1)]:
        raise ValueError("invalid or unordered series")
    if not all(PATCH.fullmatch(name) for name in series):
        raise ValueError("invalid patch name")
    wanted = METADATA | set(series)
    if "source.tar.gz" in members:
        wanted.add("source.tar.gz")
    if set(members) != wanted:
        raise ValueError("missing or extra ZIP member")
    if members["BASE_COMMIT"] != (base + "\n").encode():
        raise ValueError("unexpected base revision")
    if members["RESULT_TREE"] != (expected_tree + "\n").encode():
        raise ValueError("unexpected result tree")
    for name in REPORTS:
        if not members[name].decode("utf-8").strip():
            raise ValueError(f"empty UTF-8 report: {name}")
    if source_head is not None:
        source_head = oid(repo, source_head, "commit")
        if oid(repo, source_head, "tree") != expected_tree:
            raise ValueError("source commit does not identify expected result tree")
        if members.get("source.tar.gz") != source_bytes(repo, source_head):
            raise ValueError("source archive does not match release commit")
    with tempfile.TemporaryDirectory() as temp:
        tmp = Path(temp)
        clean = tmp / "checkout"
        git(tmp, "init", "-q", clean)
        git(clean, "fetch", "--quiet", "--no-tags", "--depth=1", str(repo.resolve()), base)
        git(clean, "checkout", "--quiet", "--detach", base)
        for name in series:
            patch = tmp / Path(name).name
            patch.write_bytes(members[name])
            git(clean, "am", "--quiet", patch)
        if oid(clean, "HEAD", "tree") != expected_tree:
            raise ValueError("git am result differs from expected tree")
    print("PASS: all members, checksums, ordered git am and result tree")


def main():
    ap = argparse.ArgumentParser(description=__doc__)
    sub = ap.add_subparsers(dest="command", required=True)
    m = sub.add_parser("make")
    m.add_argument("--repo", type=Path, default=Path("."))
    m.add_argument("--base", required=True)
    m.add_argument("--head", default="HEAD")
    m.add_argument("--reports", type=Path, required=True)
    m.add_argument("--output", type=Path, required=True)
    m.add_argument("--include-source", action="store_true")
    v = sub.add_parser("verify")
    v.add_argument("--repo", type=Path, default=Path("."))
    v.add_argument("--archive", type=Path, required=True)
    v.add_argument("--base", required=True)
    v.add_argument("--tree", required=True, help="independently recorded full Git tree ID")
    v.add_argument("--source-head", help="also regenerate and compare source.tar.gz from this commit")
    args = vars(ap.parse_args())
    command = args.pop("command")
    if command == "make":
        make(args["repo"], args["base"], args["head"], args["reports"], args["output"], args["include_source"])
    else:
        verify(args["repo"], args["archive"], args["base"], args["tree"], args["source_head"])


if __name__ == "__main__":
    try:
        main()
    except (OSError, KeyError, ValueError, subprocess.CalledProcessError) as exc:
        sys.exit(f"patchset: {exc}")
