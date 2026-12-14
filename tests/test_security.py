"""Findings of the security audit of 14.12.2026: prefix rule, path check, login state."""

import os
from urllib.parse import parse_qs, urlsplit

os.environ.setdefault("GITHUB_CLIENT_ID", "test")
os.environ.setdefault("GITHUB_CLIENT_SECRET", "test")

import pytest
from fastapi.testclient import TestClient
from test_oidc import DATA, KEYCLOAK, PUBLIC, token

from api.config import OidcIssuer, config
from api.main import app, lfs_repository, same_secret
from api.services import oidc
from api.views import auth as auth_views


@pytest.fixture(autouse=True)
def setup(monkeypatch):
    async def fetch_jwks(issuer):
        return {"keys": [PUBLIC]}

    monkeypatch.setattr(oidc, "fetch_jwks", fetch_jwks)
    oidc._jwks_cache.clear()


def auth_check(path, tok, method="POST"):
    headers = {"X-Original-URL": f"https://lfs{path}", "X-Original-Method": method}
    return TestClient(app).get("/internal/auth-check", headers=headers, auth=("git", tok)).status_code


@pytest.mark.parametrize("client_id", [DATA, "EPFL-ENAC", "EPFL-ENAC:write", f"lfs:{DATA}"])
def test_a_service_account_issuer_with_no_prefix_gives_nothing(monkeypatch, client_id):
    """With the default prefix (empty), a bare client ID was a scope: "owner/repo" could write."""
    monkeypatch.setattr(config, "OIDC_ISSUERS", {KEYCLOAK: OidcIssuer(claim="azp", owners=["EPFL-ENAC"])})
    client = token(iss=KEYCLOAK, azp=client_id)
    assert auth_check(f"/api/{DATA}/objects/batch", client) == 403
    assert auth_check(f"/api/{DATA}/objects/batch", client, "PUT") == 403


def test_a_service_account_with_the_prefix_still_passes(monkeypatch):
    issuer = OidcIssuer(claim="azp", owners=["EPFL-ENAC"], prefix="lfs:")
    monkeypatch.setattr(config, "OIDC_ISSUERS", {KEYCLOAK: issuer})
    client = token(iss=KEYCLOAK, azp=f"lfs:{DATA}")
    assert auth_check(f"/api/{DATA}/objects/batch", client, "PUT") == 200


@pytest.mark.parametrize(
    "path",
    [
        "/api/EPFL-ENAC/data/../other/objects/batch",
        "/api/EPFL-ENAC/data/%2e%2e/other/objects/batch",
        "/api/EPFL-ENAC/data/%2E%2E%2Fother/objects/batch",
        "/api/EPFL-ENAC/data%2F..%2Fother/objects/batch",
        "/api/EPFL-ENAC/./data/objects/batch",
        "/api/EPFL-ENAC//data/objects/batch",
        "/api/EPFL-ENAC/data\\..\\other/objects/batch",
    ],
)
def test_a_path_that_can_name_two_repositories_is_refused(path):
    assert lfs_repository(path) is None
    own = token(repository=DATA)
    assert auth_check(path, own) == 403


def test_a_plain_path_names_its_repository():
    assert lfs_repository("/api/EPFL-ENAC/data/objects/batch") == ("EPFL-ENAC", "data")
    assert lfs_repository("/api/EPFL-ENAC") is None
    assert lfs_repository("/other/EPFL-ENAC/data/x") is None


def test_the_proxy_route_refuses_an_encoded_parent_segment():
    own = token(repository=DATA)
    r = TestClient(app).post("/api/EPFL-ENAC/data/%2e%2e/other/objects/batch", auth=("git", own))
    assert r.status_code == 400


def test_secrets_compare_whole_values():
    assert same_secret("s3cret", "s3cret")
    assert not same_secret("s3cret", "s3cre")
    assert not same_secret("é", "e")


def test_login_callback_needs_the_state_of_this_browser(monkeypatch):
    async def allowed(request, client_ip=None):
        return None

    async def generate_token(code):
        return "gho_token"

    monkeypatch.setattr(auth_views, "ensure_ip_allowed", allowed)
    monkeypatch.setattr(auth_views, "generate_token", generate_token)
    client = TestClient(app, follow_redirects=False)

    login = client.get("/auth/login")
    assert login.status_code in (302, 307)
    state = parse_qs(urlsplit(login.headers["location"]).query)["state"][0]
    assert len(state) >= 16
    assert "httponly" in login.headers["set-cookie"].lower()

    # No state, or a state from another browser: refused before the code is used.
    assert TestClient(app).get("/auth/callback", params={"code": "c"}).status_code == 400
    assert TestClient(app).get("/auth/callback", params={"code": "c", "state": state}).status_code == 400
    assert client.get("/auth/callback", params={"code": "c", "state": "other"}).status_code == 400

    done = client.get("/auth/callback", params={"code": "c", "state": state})
    assert done.status_code == 200
    assert "gho_token" in done.text
    assert done.headers["cache-control"] == "no-store"
