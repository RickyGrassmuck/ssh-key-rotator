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

If the workflow fails, fix the problem on `main`, then delete the tag (locally and on GitHub)
and tag again. If a release was already published, publish a new patch version instead of
replacing its files.

## Verifying a release

```sh
# Checksums
sha256sum -c SHA256SUMS --ignore-missing

# Provenance: proves the archive was built by this repository's release workflow from the
# tagged commit
gh attestation verify ssh-key-rotator_v1.2.3_linux_amd64.tar.gz --repo RickyGrassmuck/ssh-key-rotator
```

Builds are reproducible: checking out the tag and running `make dist VERSION=v1.2.3` on Linux
with the same Go version yields byte-identical archives, so `SHA256SUMS` matches. The Go version
used is printed by `ssh-key-rotator version` and in the workflow log.

## Recommended repository settings

These live in GitHub's settings, not in this repository:

- **Tag ruleset** for `v*`: only maintainers can create tags, and nobody can update or delete
  them. That keeps a release tag pointing at the commit it was built from.
- **Immutable releases**: published release assets can't be replaced or deleted.
- **Branch protection** on `main`: require pull requests and the `ci` checks before merging.
