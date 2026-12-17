"""Shared by the protocol tests: the test world, a built PKI, a copy of the generated tree."""
from __future__ import annotations

import copy
import json
import shutil
from pathlib import Path

from cryptography import x509

from conftest import REPO
from sbtools import certcheck, pki as pkimod
from sbtools.paths import vectors_dir

# The vectors folder relative to the repository root, for paths in the repository and in vectors (decision 0046).
VREL = vectors_dir(Path(".")).as_posix()
WORLD = json.loads((vectors_dir(REPO) / "fixtures" / "world.json").read_text(encoding="utf-8"))


def world_pki(**crl_overrides) -> dict:
    """A deep copy of world.pki, optionally with every CRL given new this_update and next_update times."""
    w = copy.deepcopy(WORLD["pki"])
    if crl_overrides:
        for crl in w["crls"]:
            crl.update(crl_overrides)
    return w


def anchors_and_crls(built: pkimod.Pki):
    """The root, and each CA's base CRL, the issue named for the CA itself; other issues are for the vectors that name them."""
    anchors = [built.identities["root-ca"].cert]
    cas = [built.world_pki["root"]["name"], *(c["name"] for c in built.world_pki["cas"])]
    crls = [built.crls[n] for n in cas]
    return anchors, crls


def check_leaf(built: pkimod.Pki, name: str, at: int, **kw) -> certcheck.CertResult:
    anchors, crls = anchors_and_crls(built)
    ident = built.identities[name]
    args = dict(participant=ident.participant, named_cas=None, min_level=None,
                eku_oid=built.world_pki["message_signing_eku"], levels=built.world_pki["levels"])
    args.update(kw)
    return certcheck.check_certificate(ident.x5c, at, anchors, crls, **args)


def epoch(text: str) -> int:
    return int(pkimod.parse_time(text).timestamp())


def copy_tree(dest: Path) -> Path:
    """The parts of the repository the protocol checks read, copied under dest."""
    for rel in ("spec/schemas", "spec/api", "spec/examples", VREL):
        shutil.copytree(REPO / rel, dest / rel)
    return dest


def subject_of(cert: x509.Certificate) -> str:
    return cert.subject.rfc4514_string()
