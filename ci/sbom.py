"""Generate schema-validated, path-normalized Cargo workspace SBOMs."""
import argparse
import datetime
import hashlib
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import sys
import tempfile
from urllib.parse import urljoin

PIN = "0.5.10"
GENERATOR_SHA256 = "5f428d2accd14bda6ae8d95efccda5d921a3562c526c170c3715e2251b560e57"
SCHEMA_VERSION = "1.5"
SCHEMA_TAG = "1.5.1"
SCHEMAS = {
    "bom-1.5.schema.json": "2d956c1d05c092695457a91f3b5c57c749793c013ec224a0935807cfc8ae4480",
    "spdx.schema.json": "4f6e2b05c05d26a4f2dc5879fbc2fca94b0a28db46289d0c51345621b71cfbfc",
    "jsf-0.82.schema.json": "8bae002c25e723db7ee1f26afde680ae1a2b1a8f6b4b4b0fd65dc3becb090aae",
}
EXCLUSIONS = (
    "bundled-app-payloads",
    "bubblewrap",
    "erofs-and-fuse",
    "kernel-and-libc",
    "openssl",
    "qt-and-system-libraries",
    "rust-standard-library-and-toolchain",
)
FORMAT = "CycloneDX"
SCOPE = "cargo-workspace-source"


def sha(data):
    return hashlib.sha256(data).hexdigest()


def canonical(value):
    return (json.dumps(value, sort_keys=True, indent=2, ensure_ascii=True, allow_nan=False) + "\n").encode()


def require(ok, why):
    if not ok:
        raise ValueError(why)


def validator(path):
    from jsonschema import Draft7Validator
    from referencing import Registry, Resource
    from referencing.jsonschema import DRAFT7

    schemas = {}
    for name, digest in SCHEMAS.items():
        data = (path / name).read_bytes()
        require(sha(data) == digest, f"official schema digest mismatch: {name}")
        schemas[name] = json.loads(data)
    bom = schemas["bom-1.5.schema.json"]
    # Registry has no network retriever. Register inter-schema references by
    # their declared IDs and their resolution against the BOM base URI.
    resources = []
    for name, data in schemas.items():
        ref = Resource.from_contents(data, default_specification=DRAFT7)
        resources.append((urljoin(bom["$id"], name), ref))
        if "$id" in data:
            resources.append((data["$id"], ref))
    Draft7Validator.check_schema(bom)
    return Draft7Validator(bom, registry=Registry().with_resources(resources))


def git(repo, *args):
    return subprocess.check_output(["git", "-C", str(repo), *args], text=True).strip()


def materialize(repo, source, commit):
    # Only our committed source tree is packaged, not current untracked files.
    # git archive avoids consulting a dirty index to construct the SBOM graph.
    a = subprocess.Popen(["git", "-C", str(repo), "archive", commit], stdout=subprocess.PIPE)
    assert a.stdout is not None
    try:
        subprocess.run(["tar", "-xf", "-", "-C", str(source)], stdin=a.stdout, check=True)
    finally:
        a.stdout.close()
        require(a.wait() == 0, "git archive failed")


def normalized(value, origin):
    if isinstance(value, str):
        # cargo-cyclonedx embeds Cargo's local package IDs as references.
        # Replace only the verified workspace prefix wherever used; preserves
        # the same IDs and all dependency edges, without the builder's path.
        return value.replace(origin, "urn:bundle:workspace:")
    if isinstance(value, list):
        return [normalized(child, origin) for child in value]
    if isinstance(value, dict):
        return {key: normalized(child, origin) for key, child in value.items()}
    return value


def generate(repo, output, tool, schemas, target):
    require(re.fullmatch(r"[a-z0-9][a-z0-9_-]{1,63}", target) is not None, "invalid Cargo target")
    require(not output.exists() and not output.is_symlink(), "output directory already exists")
    output = output.absolute()
    binary = tool.resolve(strict=True)
    require(sha(binary.read_bytes()) == GENERATOR_SHA256, "cargo-cyclonedx 0.5.10 binary hash differs from the reviewed x86_64 GNU asset")
    official = validator(schemas)
    commit = git(repo, "rev-parse", "--verify", "HEAD^{commit}")
    tree = git(repo, "rev-parse", "--verify", f"{commit}^{{tree}}")
    epoch = int(git(repo, "show", "-s", "--format=%ct", commit))
    env = {**os.environ, "CARGO_NET_OFFLINE": "true", "SOURCE_DATE_EPOCH": str(epoch), "LC_ALL": "C"}
    with tempfile.TemporaryDirectory(prefix="bundle-sbom-") as directory:
        source = Path(directory).resolve()
        materialize(repo, source, commit)
        lock = (source / "Cargo.lock").read_bytes()
        cargo = json.loads(subprocess.check_output(
            ["cargo", "metadata", "--locked", "--offline", "--no-deps", "--format-version", "1"],
            cwd=source, env=env,
        ))
        members = {p["id"]: p for p in cargo["packages"] if p["id"] in cargo["workspace_members"]}
        require(set(members) == set(cargo["workspace_members"]), "Cargo workspace member metadata incomplete")
        subprocess.run(
            [str(binary), "cyclonedx", "--target", target, "--format", "json",
             "--spec-version", SCHEMA_VERSION, "--override-filename", "release-bom"],
            cwd=source, env=env, check=True,
        )
        require(lock == (source / "Cargo.lock").read_bytes(), "generator changed Cargo.lock")
        files = {}
        documents = []
        for pkg in sorted(members.values(), key=lambda m: m["name"]):
            name = pkg["name"]
            require(re.fullmatch(r"[a-zA-Z0-9_-]+", name) is not None, "unexpected Cargo workspace member")
            base = Path(pkg["manifest_path"]).resolve().parent
            require(base.is_relative_to(source), "workspace member outside committed source")
            path = base / "release-bom.json"
            require(path.is_file() and path.stat().st_size <= 2**24, f"missing or oversized generator output: {name}")
            doc = normalized(json.loads(path.read_bytes()), f"path+{source.as_uri()}/")
            require(doc.get("bomFormat") == FORMAT and doc.get("specVersion") == SCHEMA_VERSION, "unexpected SBOM format")
            require(doc["metadata"]["component"]["name"] == name, "SBOM root component differs from Cargo member")
            official.validate(doc)
            data = canonical(doc)
            require(str(source).encode() not in data and source.as_uri().encode() not in data,
                    "SBOM unexpectedly contains the builder's directory")
            filename = f"{name}.cdx.json"
            require(filename not in files, "duplicate Cargo workspace name")
            files[filename] = data
            documents.append({"crate": name, "file": filename, "sha256": sha(data), "size": len(data)})
        require(bool(files), "empty workspace SBOM")
        timestamp = datetime.datetime.fromtimestamp(epoch, datetime.timezone.utc).isoformat()
        index = {
            "schema": 1, "format": FORMAT, "spec_version": SCHEMA_VERSION,
            "scope": SCOPE, "excluded": list(EXCLUSIONS),
            "source": {"commit": commit, "tree": tree}, "target": target, "lock_sha256": sha(lock),
            "generator": {"name": "cargo-cyclonedx", "version": PIN, "sha256": GENERATOR_SHA256},
            "schema_validation": {"status": "PASS", "tag": SCHEMA_TAG, "files": SCHEMAS},
            "source_date_epoch": epoch, "source_timestamp": timestamp, "documents": documents,
        }
        output.parent.mkdir(parents=True, exist_ok=True)
        with tempfile.TemporaryDirectory(prefix=".bundle-sbom-", dir=output.parent) as stage:
            staged = Path(stage) / "documents"
            staged.mkdir()
            for filename, data in files.items():
                (staged / filename).write_bytes(data)
            (staged / "index.json").write_bytes(canonical(index))
            # A newly created output in a user-controlled build directory is
            # not silently overwritten if another run selected the same name.
            output.mkdir(mode=0o700)
            for path in staged.iterdir():
                shutil.move(path, output / path.name)
    print(f"PASS: official CycloneDX {SCHEMA_VERSION} schemas offline; {len(files)} Cargo workspace documents")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output", required=True, type=Path)
    parser.add_argument("--generator", required=True, type=Path)
    parser.add_argument("--schema-dir", required=True, type=Path)
    parser.add_argument("--repo", type=Path, default=Path(__file__).resolve().parents[1])
    parser.add_argument("--target", default="x86_64-unknown-linux-musl")
    args = parser.parse_args()
    try:
        generate(args.repo, args.output, args.generator, args.schema_dir.resolve(), args.target)
    except (ValueError, KeyError, OSError, TypeError, ImportError, subprocess.CalledProcessError) as exc:
        print(f"SBOM error: {exc}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
