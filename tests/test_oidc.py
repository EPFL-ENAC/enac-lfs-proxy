"""CI tokens (OIDC) through /internal/auth-check: who may read and write which LFS repository."""

import os
import time

os.environ.setdefault("GITHUB_CLIENT_ID", "test")
os.environ.setdefault("GITHUB_CLIENT_SECRET", "test")

import jwt
import pytest
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from fastapi.testclient import TestClient
from jwt.algorithms import RSAAlgorithm

from api.config import OidcIssuer, config
from api.main import app
from api.services import oidc

GITHUB = "https://token.actions.githubusercontent.com"
GITLAB = "https://gitlab.example"
KEYCLOAK = "https://sso.example/realms/enac"
DATA = "EPFL-ENAC/data"


def make_key(kid: str):
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    pem = key.private_bytes(
        serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()
    ).decode()
    public = RSAAlgorithm.to_jwk(key.public_key(), as_dict=True) | {"kid": kid, "use": "sig", "alg": "RS256"}
    return pem, public


PEM, PUBLIC = make_key("k1")
OTHER_PEM, _ = make_key("k1")


@pytest.fixture(autouse=True)
def setup(monkeypatch):
    async def fetch_jwks(issuer):
        return {"keys": [PUBLIC]}

    monkeypatch.setattr(oidc, "fetch_jwks", fetch_jwks)
    monkeypatch.setattr(
        config,
        "OIDC_ISSUERS",
        {
            GITHUB: OidcIssuer(claim="repository"),
            GITLAB: OidcIssuer(claim="project_path", owners=["EPFL-ENAC"]),
            KEYCLOAK: OidcIssuer(claim="azp", owners=["EPFL-ENAC"], prefix="lfs:"),
        },
    )
    monkeypatch.setattr(config, "OIDC_READ_OWNERS", ["EPFL-ENAC"])
    oidc._jwks_cache.clear()


def token(pem=PEM, algorithm="RS256", **claims):
    claims = {"iss": GITHUB, "aud": "enac-lfs", "exp": time.time() + 300, "ref": "refs/heads/main"} | claims
    return jwt.encode(claims, pem, algorithm=algorithm, headers={"kid": "k1"})


def check(tok, method="POST", repo=DATA):
    """Status of the auth check for `method` on `repo`: POST is a read (batch), PUT is a write."""
    headers = {"X-Original-URL": f"https://lfs/api/{repo}/objects/batch", "X-Original-Method": method}
    return TestClient(app).get("/internal/auth-check", headers=headers, auth=("git", tok)).status_code


def test_own_repository():
    own = token(repository=DATA)
    assert check(own) == 200
    assert check(own, "PUT") == 200
    assert check(token(repository="epfl-enac/DATA")) == 200  # GitHub names ignore case


def test_write_needs_a_listed_branch():
    for branch in ("main", "dev", "stage"):
        assert check(token(repository=DATA, ref=f"refs/heads/{branch}"), "PUT") == 200
    assert check(token(repository=DATA, ref="refs/heads/feature"), "PUT") == 403
    assert check(token(repository=DATA, ref="refs/pull/3/merge"), "PUT") == 403
    assert check(token(repository=DATA, ref="refs/tags/main"), "PUT") == 403
    assert check(token(repository=DATA, ref="refs/heads/feature")) == 200


def test_other_repository():
    # A job of a listed owner reads every repository of that owner, and writes none.
    assert check(token(repository="EPFL-ENAC/site")) == 200
    assert check(token(repository="EPFL-ENAC/site"), "PUT") == 403
    # Another owner reads nothing here, and nothing of its own unless listed.
    assert check(token(repository="evil/data")) == 403
    assert check(token(repository="evil/site"), repo="evil/data") == 403


def test_gitlab():
    base = {"iss": GITLAB, "ref": "main", "ref_type": "branch", "ref_protected": "true"}
    assert check(token(**base, project_path=DATA), "PUT") == 200
    assert check(token(**base | {"ref_protected": "false"}, project_path=DATA), "PUT") == 403
    assert check(token(**base | {"ref_type": "tag"}, project_path=DATA), "PUT") == 403
    # The issuer speaks for its listed owners only.
    assert check(token(**base, project_path="someone/repo"), repo="someone/repo") == 403
    # The claim of another issuer does not count.
    assert check(token(**base, repository=DATA)) == 403


def test_service_account():
    """A Keycloak client "lfs:owner/repo" reads and writes that repository only."""
    backend = {"iss": KEYCLOAK, "azp": f"lfs:{DATA}", "aud": ["enac-lfs", "account"]}
    assert check(token(**backend), "PUT") == 200
    assert check(token(**backend | {"ref": "refs/heads/feature"}), "PUT") == 200  # no branch rule
    assert check(token(**backend), repo="epfl-enac/DATA") == 200
    assert check(token(**backend), repo="EPFL-ENAC/other") == 403
    # Without the prefix, a client of another application gets nothing.
    assert check(token(**backend | {"azp": DATA}), "PUT") == 403
    assert check(token(**backend | {"azp": DATA})) == 403
    # The issuer speaks for its listed owners only.
    assert check(token(**backend | {"azp": "lfs:someone/repo"}), "PUT", repo="someone/repo") == 403
    # Keycloak tokens need the audience too.
    assert check(token(**backend | {"aud": "account"})) == 401


def test_owner_wide_read_client():
    """A Keycloak client "lfs:owner" reads every repository of that owner, and writes none."""
    reader = {"iss": KEYCLOAK, "azp": "lfs:EPFL-ENAC", "aud": "enac-lfs"}
    assert check(token(**reader)) == 200
    assert check(token(**reader), repo="EPFL-ENAC/other") == 200
    assert check(token(**reader), "PUT") == 403
    assert check(token(**reader | {"azp": "lfs:someone"}), repo="someone/data") == 403
    assert check(token(**reader | {"azp": "EPFL-ENAC"})) == 403


def test_owner_wide_write_client():
    """A Keycloak client "lfs:owner:write" reads and writes every repository of that owner."""
    writer = {"iss": KEYCLOAK, "azp": "lfs:EPFL-ENAC:write", "aud": "enac-lfs"}
    assert check(token(**writer), "PUT") == 200
    assert check(token(**writer), "PUT", repo="EPFL-ENAC/other") == 200
    assert check(token(**writer | {"azp": "lfs:someone:write"}), "PUT", repo="someone/data") == 403
    assert check(token(**writer | {"azp": "lfs:EPFL-ENAC:admin"})) == 403
    assert check(token(**writer | {"azp": f"lfs:{DATA}:write"}), "PUT") == 403


def test_invalid_tokens():
    assert check(token(repository=DATA, aud="other")) == 401
    assert check(token(repository=DATA, exp=time.time() - 10)) == 401
    assert check(token(pem=OTHER_PEM, repository=DATA)) == 401
    assert check(token(pem="secret", algorithm="HS256", repository=DATA)) == 401
    no_exp = jwt.encode({"iss": GITHUB, "aud": "enac-lfs", "repository": DATA}, PEM, "RS256", headers={"kid": "k1"})
    assert check(no_exp) == 401
    # HS256 signed with the public key (algorithm confusion).
    assert check(token(pem=str(PUBLIC["n"]), algorithm="HS256", repository=DATA)) == 401


def test_unknown_issuer_takes_the_basic_path(monkeypatch):
    """Not a trusted issuer: the token goes to the GitHub permission path, here refused by the IP rule."""
    assert check(token(iss="https://evil.example", repository=DATA)) == 403
    monkeypatch.setattr(config, "FULL_ACCESS_USERNAME", "git")
    monkeypatch.setattr(config, "FULL_ACCESS_TOKEN", "full")
    assert check("full", "PUT") == 200
