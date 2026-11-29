"""Check that a BuildKit OCI layout holds an SBOM and a provenance attestation for its image.

Usage: python3 -I .github/scripts/check_oci_attestations.py <oci-dir> --expect-package <name>

Exit codes: 0 pass, 1 an attestation is missing or wrong, 2 usage, parse or
I/O error (never a pass).

The layout comes from `docker buildx build --attest type=sbom,… --attest
type=provenance,… --output type=oci,dest=<dir>,tar=false`. It must contain:
  - exactly one linux image manifest (the image), and
  - an attestation manifest (`vnd.docker.reference.type=attestation-manifest`)
    whose `vnd.docker.reference.digest` is that image manifest, with
      - an SPDX in-toto statement about the image manifest that lists
        `--expect-package` among its packages, and
      - a SLSA provenance statement (v0.2 or v1) about the image manifest with
        a build definition and non-empty materials / resolved dependencies.

BuildKit stores the statements in the attestation manifest with an empty
`subject` (seen on every CI run, BuildKit v0.35.1): the image they describe is
the one named by the manifest's `vnd.docker.reference.digest`, which is
checked above. A statement that does name subjects must name the image.

Every digest read from JSON must be `sha256:<64 hex>` before it is used as a
path, and each blob is capped at 64 MiB.

NIST 800-53 Rev5: SR-4 (provenance), CM-8 (component inventory) tested outside release tags.
"""

from __future__ import annotations

import hashlib
import json
import os
import re
import sys

MAX_BLOB_BYTES = 64 * 1024 * 1024
DIGEST = re.compile(r"^sha256:([0-9a-f]{64})$")
INDEX_TYPES = {
    "application/vnd.oci.image.index.v1+json",
    "application/vnd.docker.distribution.manifest.list.v2+json",
}
MANIFEST_TYPES = {
    "application/vnd.oci.image.manifest.v1+json",
    "application/vnd.docker.distribution.manifest.v2+json",
}
REF_TYPE = "vnd.docker.reference.type"
REF_DIGEST = "vnd.docker.reference.digest"
PREDICATE_TYPE = "in-toto.io/predicate-type"
SPDX = "https://spdx.dev/Document"
SLSA = ("https://slsa.dev/provenance/v0.2", "https://slsa.dev/provenance/v1")


class Fatal(Exception):
    """A parse or I/O error: exit 2."""


def blob(root: str, digest: object) -> bytes:
    if not isinstance(digest, str):
        raise Fatal(f"digest is not a string: {digest!r}")
    m = DIGEST.match(digest)
    if not m:
        raise Fatal(f"invalid digest {digest!r}")
    path = os.path.join(root, "blobs", "sha256", m.group(1))
    try:
        with open(path, "rb") as f:
            data = f.read(MAX_BLOB_BYTES + 1)
    except OSError as e:
        raise Fatal(f"blob {digest}: {e.strerror}") from None
    if len(data) > MAX_BLOB_BYTES:
        raise Fatal(f"blob {digest}: larger than {MAX_BLOB_BYTES} bytes")
    if hashlib.sha256(data).hexdigest() != m.group(1):
        raise Fatal(f"blob {digest}: content does not match its digest")
    return data


def as_json(data: bytes, what: str) -> dict:
    try:
        doc = json.loads(data)
    except ValueError:
        raise Fatal(f"{what}: invalid JSON") from None
    if not isinstance(doc, dict):
        raise Fatal(f"{what}: not a JSON object")
    return doc


def descriptors(doc: dict, what: str) -> list[dict]:
    items = doc.get("manifests")
    if not isinstance(items, list) or not all(isinstance(d, dict) for d in items):
        raise Fatal(f"{what}: no manifests list")
    return items


def annotations(d: dict) -> dict:
    a = d.get("annotations")
    return a if isinstance(a, dict) else {}


def subject_digests(statement: dict) -> set[str]:
    out = set()
    subjects = statement.get("subject")
    if isinstance(subjects, list):
        for s in subjects:
            dig = s.get("digest") if isinstance(s, dict) else None
            if isinstance(dig, dict) and isinstance(dig.get("sha256"), str):
                out.add("sha256:" + dig["sha256"])
    return out


def check(root: str, expect_package: str) -> list[str]:
    try:
        with open(os.path.join(root, "index.json"), "rb") as f:
            top = as_json(f.read(MAX_BLOB_BYTES + 1), "index.json")
    except OSError as e:
        raise Fatal(f"index.json: {e.strerror}") from None
    entries = descriptors(top, "index.json")
    # BuildKit writes index.json -> one image index -> image + attestation manifests.
    if len(entries) == 1 and entries[0].get("mediaType") in INDEX_TYPES:
        index = as_json(blob(root, entries[0].get("digest")), "image index")
        entries = descriptors(index, "image index")
    images = []
    attestations = []
    for d in entries:
        if d.get("mediaType") not in MANIFEST_TYPES:
            raise Fatal(f"unexpected descriptor media type {d.get('mediaType')!r}")
        if not isinstance(d.get("digest"), str) or not DIGEST.match(d["digest"]):
            raise Fatal(f"invalid digest {d.get('digest')!r}")
        if annotations(d).get(REF_TYPE) == "attestation-manifest":
            attestations.append(d)
        else:
            plat = d.get("platform")
            if isinstance(plat, dict) and plat.get("os") == "linux":
                images.append(d)
            else:
                raise Fatal(f"manifest {d['digest']} is neither a linux image nor an attestation")
    problems: list[str] = []
    if len(images) != 1:
        return [f"expected exactly one linux image manifest, found {len(images)}"]
    image = images[0]["digest"]
    bound = [a for a in attestations if annotations(a).get(REF_DIGEST) == image]
    if not bound:
        return [f"no attestation manifest refers to the image manifest {image}"]
    sbom_ok = prov_ok = False
    sbom_seen = prov_seen = False
    for att in bound:
        manifest = as_json(blob(root, att["digest"]), "attestation manifest")
        layers = manifest.get("layers")
        if not isinstance(layers, list):
            raise Fatal("attestation manifest has no layers")
        for layer in layers:
            if not isinstance(layer, dict):
                raise Fatal("attestation layer is not an object")
            ptype = annotations(layer).get(PREDICATE_TYPE)
            if ptype != SPDX and ptype not in SLSA:
                continue
            statement = as_json(blob(root, layer.get("digest")), f"{ptype} statement")
            if statement.get("predicateType") != ptype:
                problems.append(f"{ptype}: statement predicateType is {statement.get('predicateType')!r}")
                continue
            subjects = subject_digests(statement)
            raw = statement.get("subject")
            empty = raw is None or raw == []
            if not empty and image not in subjects:
                names = [x.get("name") for x in statement.get("subject", []) if isinstance(x, dict)][:4]
                problems.append(
                    f"{ptype}: statement subject is not the image manifest {image}"
                    f" (subject digests: {sorted(subjects)[:4] or 'none'}; names: {names})"
                )
                continue
            pred = statement.get("predicate")
            if not isinstance(pred, dict):
                problems.append(f"{ptype}: no predicate")
                continue
            if ptype == SPDX:
                sbom_seen = True
                pkgs = pred.get("packages")
                names = {p.get("name") for p in pkgs if isinstance(p, dict)} if isinstance(pkgs, list) else set()
                if expect_package in names:
                    sbom_ok = True
            else:
                prov_seen = True
                if ptype.endswith("v0.2"):
                    deps = pred.get("materials")
                    defined = isinstance(pred.get("buildType"), str) and pred["buildType"] != ""
                else:
                    bd = pred.get("buildDefinition")
                    defined = isinstance(bd, dict)
                    deps = bd.get("resolvedDependencies") if defined else None
                if defined and isinstance(deps, list) and deps:
                    prov_ok = True
    if not sbom_seen:
        problems.append(f"no SPDX SBOM attestation for {image}")
    elif not sbom_ok:
        problems.append(f"SBOM for {image} does not list package {expect_package!r}")
    if not prov_seen:
        problems.append(f"no SLSA provenance attestation for {image}")
    elif not prov_ok:
        problems.append(f"provenance for {image} has no build definition or no materials")
    return problems


def main(argv: list[str]) -> int:
    if len(argv) != 4 or argv[2] != "--expect-package" or not argv[3] or not os.path.isdir(argv[1]):
        print(__doc__)
        return 2
    try:
        problems = check(argv[1], argv[3])
    except Fatal as e:
        print(f"error: {e}")
        return 2
    for p in problems:
        print(p)
    print(f"{len(problems)} attestation problem(s) in {argv[1]}")
    return 1 if problems else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
