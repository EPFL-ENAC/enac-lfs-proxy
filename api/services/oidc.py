"""Tokens of trusted issuers (OIDC): CI jobs of GitHub and GitLab, and Keycloak service accounts."""

import logging
import time

import httpx
import jwt
from fastapi import HTTPException
from jwt import PyJWKSet, PyJWTError

from api.config import config
from api.models.auth import GitHubPermissions

logger = logging.getLogger("uvicorn.error")

JWKS_TTL_SECONDS = 3600
JWKS_MIN_REFRESH_SECONDS = 60
# Claims that name the repository of a CI job: GitHub Actions, GitLab CI.
CI_CLAIMS = ("repository", "project_path")

# issuer -> (time of fetch, JWKS)
_jwks_cache: dict[str, tuple[float, dict]] = {}


def unverified_issuer(token: str) -> str | None:
    """The `iss` of a JWT from a trusted issuer, read before any signature check. None: not ours."""
    try:
        issuer = jwt.decode(token, options={"verify_signature": False}).get("iss")
    except PyJWTError:
        return None
    return issuer if issuer in config.OIDC_ISSUERS else None


async def fetch_jwks(issuer: str) -> dict:
    async with httpx.AsyncClient(timeout=10) as client:
        discovery = await client.get(f"{issuer}/.well-known/openid-configuration")
        discovery.raise_for_status()
        jwks = await client.get(discovery.json()["jwks_uri"])
        jwks.raise_for_status()
        return jwks.json()


async def get_jwks(issuer: str, max_age: float) -> dict:
    cached = _jwks_cache.get(issuer)
    if cached and time.time() - cached[0] < max_age:
        return cached[1]
    try:
        jwks = await fetch_jwks(issuer)
    except (httpx.HTTPError, KeyError, ValueError) as e:
        logger.error(f"Cannot fetch the signing keys of {issuer}: {e!r}")
        raise HTTPException(status_code=502, detail="Token issuer unreachable")
    _jwks_cache[issuer] = (time.time(), jwks)
    return jwks


async def verify(token: str, issuer: str) -> dict:
    """The claims of `token`, or a 401. `issuer` is a key of config.OIDC_ISSUERS."""

    def decode(jwks: dict) -> dict:
        try:
            key = PyJWKSet.from_dict(jwks)[jwt.get_unverified_header(token).get("kid", "")]
        except (KeyError, PyJWTError) as e:
            raise PyJWTError(f"no signing key for this token: {e}")
        return jwt.decode(
            token,
            key.key,
            algorithms=["RS256"],
            audience=config.OIDC_AUDIENCE,
            issuer=issuer,
            options={"require": ["exp", "aud", "iss"]},
        )

    try:
        try:
            return decode(await get_jwks(issuer, JWKS_TTL_SECONDS))
        except PyJWTError:
            # The issuer may have rotated its keys since the last fetch.
            return decode(await get_jwks(issuer, JWKS_MIN_REFRESH_SECONDS))
    except PyJWTError as e:
        logger.info(f"Refused a token of {issuer}: {e}")
        raise HTTPException(status_code=401, detail=f"Invalid token: {e}")


def permissions(claims: dict, owner: str, repo: str) -> tuple[str, GitHubPermissions]:
    """Who the token is (for the log) and what it can do on the LFS repository `owner/repo`.

    The convention: a caller writes only the repository whose name it proves. A CI token
    carries the name of its repository. A service account carries it as its client ID.
    """
    issuer = config.OIDC_ISSUERS[claims["iss"]]
    source = str(claims.get(issuer.claim, ""))
    if issuer.claim not in CI_CLAIMS:
        # A service account counts only with the prefix, then the rest is its scope.
        # An issuer with no prefix gives nothing: a bare client ID such as "owner/repo" must
        # not count as a scope.
        has_prefix = bool(issuer.prefix) and source.startswith(issuer.prefix)
        source = source[len(issuer.prefix) :] if has_prefix else ""
    ref = str(claims.get("ref", ""))
    identity = f"{claims['iss']} {source}@{ref}"
    none = GitHubPermissions(pull=False, push=False, admin=False)

    source_owner = source.split("/", 1)[0].split(":", 1)[0].lower()
    if not source or (issuer.owners and source_owner not in [o.lower() for o in issuer.owners]):
        return identity, none
    own = source.lower() == f"{owner}/{repo}".lower()

    # A service account has no branch. "owner/repo" reads and writes that repository.
    # "owner" reads every repository of that owner, and "owner:write" also writes them.
    # An upload can only add a file under its own SHA256, never change or delete one.
    if issuer.claim not in CI_CLAIMS:
        name, _, mode = source.partition(":")
        owner_wide = "/" not in name and name.lower() == owner.lower() and mode in ("", "write")
        org_write = owner_wide and mode == "write"
        return identity, GitHubPermissions(pull=own or owner_wide, push=own or org_write, admin=False)

    same_owner = source_owner == owner.lower()
    org_read = same_owner and source_owner in [o.lower() for o in config.OIDC_READ_OWNERS]
    # GitHub: ref is "refs/heads/<branch>". GitLab: ref is the name and ref_type says "branch".
    is_branch = ref.startswith("refs/heads/") or claims.get("ref_type") == "branch"
    branch = ref.removeprefix("refs/heads/") if is_branch else None
    # GitLab says if the ref is protected. GitHub does not, so the branch list decides alone.
    protected = str(claims.get("ref_protected", "true")) == "true"
    push = own and protected and branch in config.OIDC_WRITE_BRANCHES
    return identity, GitHubPermissions(pull=own or org_read, push=push, admin=False)
