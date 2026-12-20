# Releases

Pushing a stable tag `vX.Y.Z` runs `.github/workflows/release.yml`. It builds, attests and publishes one
immutable GitHub release. It never deploys anything. The private infrastructure repository pins that exact
version and its digests in a reviewed pull request, and its existing apply job installs it.

## Release contents

| Asset | Contents |
|---|---|
| `infra-agent-linux-amd64`, `infra-agent-linux-arm64` | Static binaries from `make build-linux`, with `VERSION` taken from the tag |
| `infra-agent-linux-amd64.sigstore.json`, `infra-agent-linux-arm64.sigstore.json` | One Sigstore bundle per binary: SLSA build provenance signed by this workflow at this tag |
| `infra-agent-release.yaml` | `version` and both SHA-256 digests from `release.Manifest`, byte for byte the infrastructure file `agent-releases/X.Y.Z.yaml` |

The release is never marked latest, and nothing may install "the latest release".

## What the workflow checks

Before building, it refuses to continue unless:

- the push created the tag (a forced update or a deletion is refused), the tag matches `vX.Y.Z` without leading
  zeros or suffixes, and the version has at most 32 characters. A tag that was deleted and created again still
  looks newly created to this check; only the tag ruleset (setting 5) prevents that. The infrastructure verifier
  still pins the commit the tag points to when it downloads;
- the repository is `Lascade-Co/infra-agent` and the runner is GitHub-hosted;
- the run's commit, the tag's commit and the commit of this workflow file are the same commit, and that commit is
  in the default branch history;
- no release for the tag exists, including a draft.

After building, it publishes only if:

- both binaries were built for `linux` and their architecture with CGO disabled and trimmed paths, and the amd64
  binary, run with an empty environment, prints exactly `X.Y.Z`;
- each binary is between 64 bytes and 128 MiB, the limits of the infrastructure downloader, so a version is never
  published that it would refuse;
- the manifest from `release.Manifest` equals independently computed `sha256sum` digests in the exact
  infrastructure format;
- each binary has its own attestation (`actions/attest`, no registry push or storage record), its bundle names
  exactly that binary and digest, and `gh attestation verify` accepts it with the infrastructure verifier's flags,
  run like the verifier with no token and only `PATH`, `HOME`, `GH_PROMPT_DISABLED` and `GH_NO_UPDATE_NOTIFIER` in
  its environment.
  The verifier's own checks on release metadata and download limits are not repeated here;
- the draft, created with `--verify-tag --latest=false` and all five assets, shows each asset exactly once, fully
  uploaded, with the staged size and SHA-256 digest.

After publishing (still not latest), the release must report `immutable: true` with the same assets, or the job
fails and the release must not be pinned.

The job holds only the job token: `contents: write` for the release, `id-token: write` and
`attestations: write` for provenance. It uses no repository or environment secrets. Its output is sealed like
`test.yml`.

## Repository settings required before the first release

Enable all of these before pushing the first tag, then check them with the commands in the
[checklist](#checking-the-settings).

Only settings 1–3 fail closed: without them the workflow stops, or the infrastructure verifier rejects what it
published. **Settings 4–7 are not detected. Check them by hand.** Without them a release still publishes and still
passes the verifier, but without the review and tag protections it is meant to have:

- If the `release` environment does not exist, GitHub creates it unprotected when the job first references it,
  so the job runs with no reviewer at all. The job cannot read environment settings to catch this, because that
  needs `actions: read`, which it deliberately does not hold.
- Missing tag or branch rulesets, or looser Actions settings, silently drop the two-person and reviewed-code
  guarantees.

1. **Public repository.** Attestations then use the public-good Sigstore instance, and the apply job reads
   release metadata and assets anonymously.
2. **Sealed CI key.** `.github/seal/repo-key.pub` must be committed. `test.yml` already needs it, and without it
   the first step of every job fails.
3. **Release immutability.** Settings → General → Releases → enable release immutability, or enforce it for the
   organization. Assets and the tag of a published release can then never change.
4. **Protected `release` environment.** Settings → Environments → `release`:
   - required reviewers are the release maintainers, with "Prevent self-review" on, so whoever pushes the tag
     cannot approve the run alone;
   - deployment branches and tags: selected tags only, with the tag rule `v*.*.*`;
   - administrators may not bypass the protection rules;
   - no environment secrets or variables.
5. **Tag rulesets** for tags matching `v*`, both active:
   - one restricts creations, with only the release maintainers on its bypass list;
   - one restricts updates and deletions and blocks force pushes, with an empty bypass list. A bypass actor
     bypasses every rule in its ruleset, so keep these two separate.
6. **Default branch ruleset.** Require pull requests with review and the passing `test` check, and block force
   pushes and deletion. The workflow only checks that the tagged commit is in that history, so this rule is what
   makes the released code reviewed. It also covers changes to `.github/workflows/release.yml`.
7. **Actions settings.** Read-only default workflow permissions, and Actions may not approve pull requests.
   Allow only GitHub-owned actions and `Lascade-Co/actions`. Require full-length commit SHA pins.

### Checking the settings

Run these read-only commands as a repository administrator before the first release and after any settings
change. Every line only reads. Several need admin read access, and bypass lists are hidden from non-admins.

```sh
r=Lascade-Co/infra-agent
b=$(gh api "repos/$r" --jq .default_branch)

# 1. Prints "public".
gh api "repos/$r" --jq .visibility

# 2. Prints the key path. Run it on the default branch; a 404 means the key is missing.
gh api "repos/$r/contents/.github/seal/repo-key.pub?ref=$b" --jq .path

# 3. Prints "enabled": true. A 404 means immutability is off.
gh api "repos/$r/immutable-releases"

# 4. Expect one required_reviewers rule with prevent_self_review true and the intended reviewers,
#    and custom_branch_policies true.
gh api "repos/$r/environments/release" \
  --jq '{rules: [.protection_rules[] | {type, prevent_self_review, reviewers: [.reviewers[]?.reviewer | .login // .slug]}],
         policy: .deployment_branch_policy}'
# Expect only {"name": "v*.*.*", "type": "tag"}.
gh api "repos/$r/environments/release/deployment-branch-policies" --jq '.branch_policies[] | {name, type}'
# Both print 0.
gh api "repos/$r/environments/release/secrets" --jq .total_count
gh api "repos/$r/environments/release/variables" --jq .total_count
# Not in the REST API: in Settings → Environments → release, confirm that
# "Allow administrators to bypass configured protection rules" is off.

# 5. Expect two active tag rulesets covering refs/tags/v*: one with "creation" and only release
#    maintainers in bypass_actors, one with "update", "deletion" and "non_fast_forward" and no bypass_actors.
for id in $(gh api "repos/$r/rulesets?targets=tag" --jq '.[].id'); do
  gh api "repos/$r/rulesets/$id" --jq '{name, enforcement, include: .conditions.ref_name.include,
    rules: [.rules[].type], bypass: [.bypass_actors[]? | {actor_type, actor_id, bypass_mode}]}'
done

# 6. Expect pull_request (required_approving_review_count of at least 1), required_status_checks
#    including test, non_fast_forward and deletion.
gh api "repos/$r/rules/branches/$b" --jq '[.[] | {type, parameters}]'

# 7. Expect allowed_actions "selected" and sha_pinning_required true, then github_owned_allowed true with
#    only Lascade-Co/actions patterns, then default_workflow_permissions "read" and
#    can_approve_pull_request_reviews false.
gh api "repos/$r/actions/permissions"
gh api "repos/$r/actions/permissions/selected-actions"
gh api "repos/$r/actions/permissions/workflow"
```

## Cutting a release

1. Merge to the default branch and wait for `test` to pass on that commit.
2. Tag that commit and push only the tag:

   ```sh
   git tag vX.Y.Z <commit>
   git push origin vX.Y.Z
   ```

   An annotated tag is fine. The workflow refuses if GitHub reports any commit other than the tagged one for the
   run.
3. Check the tag and commit, then approve the pending `release` deployment.
4. The release appears with five assets, marked immutable and not latest.

Never reuse a version. Once a version is published, any fix needs the next patch version.

## If a run fails

- **Before the draft exists**, nothing was published. Fix the cause and re-run the failed job. Attestations from
  the failed attempt stay in the attestation store. They describe only bytes built from that same tagged commit.
- **After the draft was created but before publishing**, the draft is not public and not immutable. Inspect the
  sealed log, delete the draft in the GitHub UI, then re-run the job. The workflow never replaces an existing
  release or asset.
- **After publishing**, if the final check fails, do not pin the release. Fix the setting (usually immutability)
  and release the next patch version.

## Verifying a release by hand

```sh
v=X.Y.Z
dir=$(mktemp -d)
gh release download "v$v" --repo Lascade-Co/infra-agent --dir "$dir"
gh api "repos/Lascade-Co/infra-agent/releases/tags/v$v" --jq '{immutable, draft, prerelease}'
commit=$(gh api "repos/Lascade-Co/infra-agent/commits/v$v" --jq .sha)
for arch in amd64 arm64; do
  gh attestation verify "$dir/infra-agent-linux-$arch" \
    --bundle "$dir/infra-agent-linux-$arch.sigstore.json" \
    --repo Lascade-Co/infra-agent \
    --cert-identity "https://github.com/Lascade-Co/infra-agent/.github/workflows/release.yml@refs/tags/v$v" \
    --source-ref "refs/tags/v$v" --source-digest "$commit" --signer-digest "$commit" \
    --predicate-type https://slsa.dev/provenance/v1 \
    --cert-oidc-issuer https://token.actions.githubusercontent.com \
    --deny-self-hosted-runners --digest-alg sha256
done
(cd "$dir" && sha256sum infra-agent-linux-amd64 infra-agent-linux-arm64 && cat infra-agent-release.yaml)
rm -rf "$dir"
```

## Pinning a release in the infrastructure repository

This repository never deploys and never holds a credential for the infrastructure repository. A maintainer, or
a separately approved private bot, opens the pull request there:

1. Add `agent-releases/X.Y.Z.yaml` with exactly the contents of the `infra-agent-release.yaml` asset. Never edit
   or delete an existing file there. The checks treat reviewed releases as immutable, so a fix is always a new
   version.
2. Pin the version on one staging droplet first, with that droplet's `monitoring.agent.version: X.Y.Z`. Once it
   runs the new version healthily, move the fleet pin `monitoring.agent.version` in `account.yaml` in a separate
   pull request. Never use `latest`, a range or a URL.
3. Reviewers confirm that the tag and version match, that the release is immutable and is neither a draft nor a
   pre-release, and that the digests in the file equal the digests GitHub shows for the assets and the output of
   the verification above.
4. After merge, the existing apply job resolves the pin and downloads the binary and its sibling bundle from the
   immutable release. Before installing, it checks the reviewed SHA-256 and the provenance: this workflow at
   `refs/tags/vX.Y.Z`, source and signer digests equal to the tagged commit, and a GitHub-hosted runner. It
   checks the digest again on the node before switching. There is no separate deployment trigger.
