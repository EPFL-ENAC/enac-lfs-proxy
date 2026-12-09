"""CI tokens: a GitHub Actions or GitLab CI job proves its repository and ref with a signed JWT (OIDC)."""

import logging
import time

import httpx
from fastapi import HTTPException
from jose import JWTError, jwt

from api.config import config
from api.models.auth import GitHubPermissions

logger = logging.getLogger("uvicorn.error")

JWKS_TTL_SECONDS = 3600
# Claims that name the repository of a CI job: GitHub Actions, GitLab CI.
CI_CLAIMS = ("repository", "project_path")
JWKS_MIN_REFRESH_SECONDS = 60

# issuer -> (time of fetch, JWKS)
_jwks_cache: dict[str, tuple[float, dict]] = {}


def unverified_issuer(token: str) -> str | None:
    """The `iss` of a JWT from a trusted issuer, read before any signature check. None: not ours."""
    try:
        issuer = jwt.get_unverified_claims(token).get("iss")
    except JWTError:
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
        return jwt.decode(
            token,
            jwks,
            algorithms=["RS256"],
            audience=config.OIDC_AUDIENCE,
            issuer=issuer,
            options={"require_exp": True, "require_aud": True, "require_iss": True},
        )

    try:
        try:
            return decode(await get_jwks(issuer, JWKS_TTL_SECONDS))
        except JWTError:
            # The issuer may have rotated its keys since the last fetch.
            return decode(await get_jwks(issuer, JWKS_MIN_REFRESH_SECONDS))
    except JWTError as e:
        logger.info(f"Refused a token of {issuer}: {e}")
        raise HTTPException(status_code=401, detail=f"Invalid token: {e}")


def permissions(claims: dict, owner: str, repo: str) -> tuple[str, GitHubPermissions]:
    """Who the token is (for the log) and what it may do on the LFS repository `owner/repo`."""
    issuer = config.OIDC_ISSUERS[claims["iss"]]
    source = str(claims.get(issuer.claim, ""))
    ref = str(claims.get("ref", ""))
    identity = f"{claims['iss']} {source}@{ref}"
    target = f"{owner}/{repo}".lower()

    source_owner = source.split("/", 1)[0].lower()
    if not source or (issuer.owners and source_owner not in [o.lower() for o in issuer.owners]):
        return identity, GitHubPermissions(pull=False, push=False, admin=False)

    writers = {k.lower(): [w.lower() for w in v] for k, v in issuer.writers.items()}.get(target, [])
    if source.lower() in writers:
        return identity, GitHubPermissions(pull=True, push=True, admin=False)
    # The repository and ref rule below is for CI tokens only. Any other caller (a
    # service account) gets the writers list above and nothing else.
    if issuer.claim not in CI_CLAIMS:
        return identity, GitHubPermissions(pull=False, push=False, admin=False)

    own = source.lower() == target
    granted = source.lower() in [g.lower() for g in config.OIDC_READ_GRANTS.get(f"{owner}/{repo}", [])]
    # GitHub: ref is "refs/heads/<branch>". GitLab: ref is the name and ref_type says "branch".
    is_branch = ref.startswith("refs/heads/") or claims.get("ref_type") == "branch"
    branch = ref.removeprefix("refs/heads/") if is_branch else None
    # GitLab says if the ref is protected. GitHub does not, so the branch list decides alone.
    protected = str(claims.get("ref_protected", "true")) == "true"
    push = own and protected and branch in config.OIDC_WRITE_BRANCHES
    return identity, GitHubPermissions(pull=own or granted, push=push, admin=False)
