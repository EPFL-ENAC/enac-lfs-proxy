---
status: in-progress
issue: none, pull request 5
last_updated: 2026-12-09
summary: Each caller proves its repository. No shared token writes all ENAC LFS data.
---

# LFS access without a shared token

This plan replaces the shared full-access token of the ENAC LFS server.
Today one secret reads and writes every repository, and many GitHub
repositories keep a copy. The plan gives each caller a token that proves
which repository it acts for. A developer does not wait for ENAC-IT to
set up a repository.

## The rule

The rule is a convention, not a configuration. A caller writes only the LFS repository whose name it proves. The
`.lfsconfig` of a repository already uses this name, for example
`https://enac-it-git-lfs.epfl.ch/api/EPFL-ENAC/eesd-modern-masonry-walls-data`.
The proxy compares the proved name with the path of the request.

| Caller | Proof of the repository | Reads | Writes |
| --- | --- | --- | --- |
| CI job, GitHub or GitLab | The platform signs the repository name (OIDC token) | Every repository of its organization | Its own repository, from `main`, `dev` or `stage` |
| Backend | Keycloak client ID `lfs:<owner>/<repo>` | Its repository | Its repository |
| Job or backend that reads | Keycloak client ID `lfs:<owner>` | Every repository of the owner | Nothing |
| Person | GitHub permission on the repository | What GitHub allows | What GitHub allows |
| Break-glass account | The full-access token, in Infisical only | All | All |

A shared secret cannot apply this rule. Every caller sends the same
token and chooses the URL itself. For this reason, the plan has no shared
write client.

## Decisions of 2026-12-09

1. CI jobs use the OIDC token of their platform. They keep no secret (D1 A).
2. A CI job of a trusted organization reads every LFS repository of that
   organization. This replaces the list of read grants (D7).
3. Each backend that writes gets one Keycloak client, `lfs:<owner>/<repo>`.
   One shared client, `lfs:EPFL-ENAC`, reads every EPFL-ENAC repository.
   This replaces the `writers` list (D3). A shared write client is not
   possible, because the proxy cannot tell which repository calls.
4. A person without the GitHub CLI gets a token from the proxy login
   page. Git keeps it in the system keychain.
5. The full-access token becomes a break-glass account, then retires (D5).

## Work

### 1. Proxy: the rule in code (pull request 5, done 2026-12-09)

1. Add the service account rule. If the client ID of a Keycloak token
   equals `owner/repo` of the request, the client can read and write.
   Remove the `writers` list.
2. Add `OIDC_READ_OWNERS`. A CI job of a listed owner reads every LFS
   repository of that owner. Remove `OIDC_READ_GRANTS`.
3. Request the OAuth scope `repo` on the login page. GitHub does not
   define the current scope `read:repo`. Without `repo`, the check fails
   for private repositories.
4. Write tests for each row of the table above.

### 2. ENAC-IT: one time for all repositories

1. Merge and deploy pull request 5.
2. Trust the issuers: GitHub Actions, the Keycloak issuer, and
   `https://gitlab.epfl.ch` with `owners: ["EPFL-ENAC"]`.
3. Set `OIDC_READ_OWNERS=["EPFL-ENAC"]`.
4. Pull one repository with an OIDC token through the WAF. The JWT is
   much longer than the Basic credentials of today.
5. Remove the EPFL network rule for tokens (D4).

### 3. Deploy action (build-push-deploy-action pull request 42)

1. Run the OIDC mode once in a real deploy, then release a minor version.
2. Move the eesd site to `id-token: write` and remove its LFS secrets.

### 4. eesd: photos from the contribution form

1. ENAC-IT creates the Keycloak client
   `lfs:EPFL-ENAC/eesd-modern-masonry-walls-data`. It uses service accounts
   only, RS256, and an audience mapper for `enac-lfs`.
2. Put the client secret in Infisical, for dev first.
3. Release the library with `LfsStore` (enacit4r-contrib pull request 7).
   Then tag the data tools (`tools-0.x`), because the data tools pin the
   library.
4. The eesd backend gets a Keycloak token for each upload and passes it
   to `LfsStore`.
5. The validator accepts the photo folders. The ingest moves the photos.
   The withdraw removes them.
6. Submit one contribution with a photo on dev. Make sure that the site
   build shows the photo.

### 5. People

1. Document the login page and the keychain setup in the wiki.
2. Later, test `git-credential-oauth` with the GitHub device flow. If it
   works, people do not copy a token.

### 6. All other repositories

1. Move the CI of each repository to `id-token: write`, then remove its
   LFS secrets.
2. Rotate the full-access token, keep it in Infisical only, and set a
   "not after" date.

## Checks before step 4

- The Keycloak issuer for service accounts: `realms/EPFL` or
  `realms/external` on `enac-it-sso2.epfl.ch`.
- Keycloak accepts `/` in a client ID. If it does not, use a fixed
  replacement, for example `EPFL-ENAC.eesd-modern-masonry-walls-data`.
- Only ENAC-IT can create clients in that issuer. A person who can create
  a client with a repository name can write that repository.
- No EPFL-ENAC LFS repository holds data that other EPFL-ENAC CI jobs
  must not read. The read rule of decision 2 opens these repositories to
  every EPFL-ENAC CI job.

## Out of scope

- resslab-hub. Its data repository uses GitHub LFS.
- Presigned storage URLs (D6).
- A GitHub App token for backends. It needs a measurement first. If the
  measurement passes, it can replace the Keycloak client of step 4.

## Done when

- [ ] Pull request 5 has the rule of this plan, with tests, and is deployed.
- [ ] The eesd site deploy uses no LFS secret.
- [ ] A contribution with a photo reaches the eesd dev site.
- [ ] The wiki shows the setup for people.
- [ ] No GitHub repository holds the full-access token.

Next action: answer the checks before step 4, then review pull request 5.
