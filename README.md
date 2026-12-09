# Git LFS Proxy

_FastAPI proxy for bare Git LFS server, with GitHub OAuth_


# 📋 Requirements

- uv Python dependency and environment manager
- Make


# 💾 Installation for development

```bash
make install
```


# ✅ Running

```bash
make lfs-up
make run
```

# 🔑 CI tokens (OIDC)

A GitHub Actions or GitLab CI job needs no secret. It asks its platform for a
signed token (a JWT) with the audience `enac-lfs`. It sends the token as the
Basic password or as a Bearer token. The proxy checks the signature with the
issuer's public keys, then the audience and the expiry. The token says which
repository and which ref the job runs for:

- A job reads the LFS repository that has the same `owner/repo` name.
- A job writes to it only from a branch in `OIDC_WRITE_BRANCHES`. On GitLab the branch must also be protected.
- If `OIDC_READ_OWNERS` lists the owner of the job, the job reads every LFS repository of that owner.
- The IP rule does not apply to these tokens.

| Variable | Default | Role |
| --- | --- | --- |
| `OIDC_AUDIENCE` | `enac-lfs` | The `aud` a token must carry. |
| `OIDC_ISSUERS` | GitHub Actions | Trusted issuers: the claim that holds `owner/repo`, and the owners that the issuer can speak for (empty: any). |
| `OIDC_WRITE_BRANCHES` | `["main","dev","stage"]` | Branches whose jobs can write. |
| `OIDC_READ_OWNERS` | `[]` | Owners whose jobs read every LFS repository of the same owner. |

Each value is JSON. To trust the EPFL GitLab too:

```sh
OIDC_ISSUERS={"https://token.actions.githubusercontent.com":{"claim":"repository"},"https://gitlab.epfl.ch":{"claim":"project_path","owners":["EPFL-ENAC"]}}
OIDC_READ_OWNERS=["EPFL-ENAC"]
```

Set `owners` for GitLab. If you do not, a GitLab user who creates a group
with the name of a GitHub organization can read and write its LFS files.

## Service accounts (backends and bots)

A backend is not a CI job, so it has no repository and no branch. It gets a
token from a Keycloak client with the client credentials grant. The rule is
a naming convention: the client ID is the name of the LFS repository, for
example `EPFL-ENAC/eesd-modern-masonry-walls-data`. The client reads and
writes that repository only. No list in this configuration names it.

```sh
OIDC_ISSUERS={"https://token.actions.githubusercontent.com":{"claim":"repository"},"https://<keycloak>/realms/<realm>":{"claim":"azp","owners":["EPFL-ENAC"]}}
```

The Keycloak client needs service accounts only, RS256 signatures, and an
audience mapper that adds `enac-lfs` to the access token. A person who can
create a client with a repository name can write that repository, so only
ENAC-IT creates clients in this realm.

## GitHub Actions

The job needs `permissions: id-token: write`. The token lives 5 minutes, so
get it immediately before the pull.

```yaml
- uses: actions/github-script@v8
  id: lfs
  with:
    script: core.setOutput('token', await core.getIDToken('enac-lfs'))
- env:
    LFS_TOKEN: ${{ steps.lfs.outputs.token }}
  run: |
    auth=$(printf 'git:%s' "$LFS_TOKEN" | base64 -w0)
    git config --local http.https://enac-it-git-lfs.epfl.ch/.extraheader "Authorization: Basic $auth"
    git config --local http.https://enac-it-git-lfs.epfl.ch/.version HTTP/1.1
    git lfs pull
```

## GitLab CI

The token lives as long as the job.

```yaml
pull:
  id_tokens:
    LFS_TOKEN:
      aud: enac-lfs
  script:
    - auth=$(printf 'git:%s' "$LFS_TOKEN" | base64 -w0)
    - git config --local http.https://enac-it-git-lfs.epfl.ch/.extraheader "Authorization: Basic $auth"
    - git config --local http.https://enac-it-git-lfs.epfl.ch/.version HTTP/1.1
    - git lfs pull
```

# 🧪 Tests

```sh
make test
```
