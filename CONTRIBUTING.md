# Developing TACO

## Branches and pull requests

1. Start from current `main`. Create a short-lived branch such as `codex/fortigate-placement-records` for each feature, fix, or documentation change.
2. Keep the pull request focused. Describe the operator-visible change, how you verified it, and any migration, configuration, or upgrade impacts.
3. Review the changes and wait for the **Containers** workflow to pass on the pull request. Have a second person review changes to authentication, credentials, or live infrastructure writes when another maintainer is available.
4. Squash merge to `main` with a descriptive commit title. Check the resulting main build before using it as a release candidate.

Use [repository guidance](AGENTS.md) for the architecture and security conventions. Use [project continuity](docs/continuity.md) for current milestones and open decisions.

## Verification

Run the existing tests and migration checks before opening a pull request. Use PostgreSQL for database and migration changes. Exercise the [documented development setup](docs/deployment.md#build-from-source-for-development) or the Compose smoke test for changes to startup, dependencies, or images. For behavior that touches Google Workspace or FortiGate, use mock providers in automated tests and verify live behavior against a designated lab target before release.

```sh
python manage.py test
python manage.py makemigrations --check --dry-run
git diff --check
```

Include successful and failed cases when changing authorization, sync, approvals, provisioning, or key handling. Check upgrades against existing data when changing migrations or deployment configuration. Keep credentials, local state, and database backups out of the repository.

## Versions and releases

Use [Semantic Versioning](https://semver.org/) with Git tags in the form `vMAJOR.MINOR.PATCH`. Start the pilot at `v0.1.0`. During the pilot, increment the patch for fixes and the minor version for features or intentional compatibility changes. Document the upgrade path for breaking pilot changes. After `v1.0.0`, bump the major version for breaking changes to documented operator-facing behavior, including deployment configuration, supported upgrade paths, and published integrations.

1. Select a commit on `main` whose **Containers** workflow passed. Write release notes covering operator-visible changes, migrations, and any upgrade or rollback steps.
2. Create an annotated tag on that commit and push the specific tag. The tag annotation becomes the GitHub Release notes.

   ```sh
   git fetch origin main
   release_tag=vX.Y.Z
   git tag -a --cleanup=verbatim "$release_tag" -F /path/to/release-notes.md origin/main
   git push origin "refs/tags/$release_tag"
   ```

3. Watch the [Containers workflow](https://github.com/thewifininja/TACO/actions/workflows/containers.yml). It runs the PostgreSQL suite and recovery checks on native AMD64 and ARM64 runners, publishes the matching multi-architecture tag to GHCR, and mirrors it to Docker Hub when `DOCKERHUB_TOKEN` is configured. GitHub publishes the Release after image publishing completes. Tags with a suffix such as `-rc.1` become prereleases.
4. Verify the release page and the matching image tag. Use the versioned tag and its matching source files for deployed instances. If publication fails, fix the publishing issue and rerun the workflow for the original tag. If the code needs a correction, ship a new version.

The separate [Docker Desktop workflow](https://github.com/thewifininja/TACO/actions/workflows/desktop-extension.yml) publishes tested development builds from the configured branches. The README button uses that channel. For upgrade procedures, see the [deployment guide](docs/deployment.md#choose-an-upgrade-path).
