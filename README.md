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

# 🔑 Tokens (OIDC)

A caller sends a signed token (a JWT) as the Basic password. The token must
have the audience `enac-lfs`. The proxy reads and writes only the
repository whose name the token proves. The IP rule does not apply.

| Caller | Name in the token | Reads | Writes |
| --- | --- | --- | --- |
| GitHub or GitLab CI job | Its repository | Every repository of an owner in `OIDC_READ_OWNERS` | Its repository, from a branch in `OIDC_WRITE_BRANCHES` |
| Keycloak client `lfs:<owner>/<repo>` | Its client ID | `<owner>/<repo>` | `<owner>/<repo>` |
| Keycloak client `lfs:<owner>` | Its client ID | Every repository of `<owner>` | Nothing |
| Keycloak client `lfs:<owner>:write` | Its client ID | Every repository of `<owner>` | Every repository of `<owner>` |

```sh
OIDC_ISSUERS={"https://token.actions.githubusercontent.com":{"claim":"repository"},"https://enac-it-sso2.epfl.ch/realms/EPFL":{"claim":"azp","owners":["EPFL-ENAC"],"prefix":"lfs:"}}
OIDC_READ_OWNERS=["EPFL-ENAC"]
OIDC_WRITE_BRANCHES=["main","dev","stage"]
```

- `owners` limits an issuer to these owners. Set it for GitLab and for
  Keycloak.
- A Keycloak client ID without the `prefix` gets no access. Only ENAC-IT
  creates `lfs:` clients.
- On GitLab, the branch must also be protected to write.
- A write can only add a file. The LFS server stores each file under its
  SHA256 and checks the hash on upload, so a write cannot change or delete
  a file that a repository uses.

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

Add `https://gitlab.epfl.ch` to `OIDC_ISSUERS` with
`{"claim":"project_path","owners":["EPFL-ENAC"]}`. The token lives as long
as the job.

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
