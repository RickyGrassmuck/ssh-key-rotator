# Releasing

Releases are built and published by [`.github/workflows/release.yml`](.github/workflows/release.yml)
when a version tag is pushed. Nobody uploads binaries by hand.

## Cutting a release

1. Make sure `main` is green in CI and has everything the release should contain.
2. Tag the commit and push the tag. A signed, annotated tag is best:

   ```sh
   git checkout main && git pull
   git tag -s v1.2.3 -m "v1.2.3"     # or -a if you don't sign tags
   git push origin v1.2.3
   ```

   Use `v1.2.3-rc.1` and similar for pre-releases; they're published as GitHub pre-releases.
3. The workflow then:
   - checks the tag is a version (`vMAJOR.MINOR.PATCH[-PRERELEASE]`);
   - runs `make test` on the tagged commit;
   - runs `make dist`, which builds static, stripped, reproducible binaries for
     linux/amd64, linux/arm64, darwin/amd64 and darwin/arm64, packs each with the README and
     LICENSE into `ssh-key-rotator_<version>_<os>_<arch>.tar.gz`, and writes `SHA256SUMS`;
   - signs a SLSA build-provenance attestation for every archive (Sigstore, through GitHub
     artifact attestations);
   - creates the GitHub release with the archives, `SHA256SUMS`, and notes generated from the
     merged pull requests.

Version tags and published releases are permanent: the tag ruleset blocks moving or deleting
`v*` tags, and immutable releases lock a release's assets and tag once it's published. So:

- If the workflow failed for a transient reason (a runner or network problem), re-run it from
  the Actions tab. It runs again on the same tag.
- If the tagged code is wrong, fix it on `main` and release the next patch version. A version
  number is never reused.

## Verifying a release

```sh
# Checksums
sha256sum -c SHA256SUMS --ignore-missing

# Provenance: proves the archive was built by this repository's release workflow from the
# tagged commit
gh attestation verify ssh-key-rotator_v1.2.3_linux_amd64.tar.gz --repo RickyGrassmuck/ssh-key-rotator

# Release integrity: proves the release is immutable and the asset is the one GitHub published
gh release verify v1.2.3 --repo RickyGrassmuck/ssh-key-rotator
gh release verify-asset v1.2.3 ssh-key-rotator_v1.2.3_linux_amd64.tar.gz --repo RickyGrassmuck/ssh-key-rotator
```

Builds are reproducible: checking out the tag and running `make dist VERSION=v1.2.3` on Linux
with the same Go version yields byte-identical archives, so `SHA256SUMS` matches. The Go version
used is printed by `ssh-key-rotator version` and in the workflow log.

## Repository settings

These live in GitHub's settings, not in this repository. Releases rely on them:

- **Tag ruleset** for `v*`: restricts updates and deletions and blocks force pushes, with no
  bypass, so a tag always points at the commit its release was built from.
- **Immutable releases** (Settings → General → Releases): once published, a release's assets and
  tag can't be changed or deleted, and GitHub signs a release attestation. `gh release create`
  uploads assets to a draft before publishing, so the workflow works with it.
- **Branch ruleset** on `main`: require a pull request and the `ci` checks before merging.
