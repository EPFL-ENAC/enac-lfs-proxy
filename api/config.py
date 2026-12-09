from functools import lru_cache

from pydantic import BaseModel
from pydantic_settings import BaseSettings


class OidcIssuer(BaseModel):
    # Claim that names the caller: "repository" (GitHub Actions), "project_path" (GitLab CI),
    # "azp" (the client ID of a Keycloak service account).
    claim: str
    # Owners this issuer may speak for. Empty: any. Set it for GitLab, where a user can
    # create a group with the name of a GitHub organization.
    owners: list[str] = []
    # LFS repository -> callers of this issuer that may read and write it, from any ref.
    # For service accounts (backends, bots), which have no repository and no branch.
    writers: dict[str, list[str]] = {}


class Config(BaseSettings):
    APP_URL: str = "http://localhost:8000"
    FULL_ACCESS_USERNAME: str | None = None
    FULL_ACCESS_TOKEN: str | None = None
    LFS_SERVER_HOST: str = "http://localhost:8080"
    PUSH_IP_RANGES: list[str] = ["127.0.0.0/8", "::1/128"]

    # Github OAuth
    GITHUB_CLIENT_ID: str
    GITHUB_CLIENT_SECRET: str
    GITHUB_PERMISSIONS_CACHE_TTL_SECONDS: int = 60

    # CI tokens (OIDC): a job reads its own LFS repository, and writes to it from these branches.
    OIDC_AUDIENCE: str = "enac-lfs"
    OIDC_ISSUERS: dict[str, OidcIssuer] = {
        "https://token.actions.githubusercontent.com": OidcIssuer(claim="repository"),
    }
    OIDC_WRITE_BRANCHES: list[str] = ["main", "dev"]
    # LFS repository -> other repositories whose jobs may read it.
    OIDC_READ_GRANTS: dict[str, list[str]] = {}


@lru_cache()
def get_config():
    return Config()


config = get_config()
