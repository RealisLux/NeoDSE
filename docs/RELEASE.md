# Release checklist

[All documentation](README.md)

Use this checklist for stable and prerelease tags. See
[DEVELOPMENT.md](DEVELOPMENT.md) for build/test commands,
[DEPLOYMENT.md](DEPLOYMENT.md) for installation, and
[backup and recovery](OPERATIONS.md#backup-and-recovery) for restore checks.

## Repository controls

- Protect `main`, `dev` and `v*` tags and require the CI quality jobs, including
  workflow validation, and dependency review where available.
- Configure production release with permitted deployment tags. Enable immutable releases.
- Enable Dependabot, dependency review, secret scanning/push protection and
  private vulnerability reporting. Keep default workflow permissions read-only
  and credentials out of build jobs.

Configure these protections in GitHub; workflow YAML does not create them.
Check [environment availability](https://docs.github.com/en/actions/how-tos/deploy/configure-and-manage-deployments/manage-environments)
and [immutable release protections](https://docs.github.com/en/code-security/concepts/supply-chain-security/immutable-releases)
before enabling publication.

## Evidence

On the exact release commit:

- Pass formatting, vet, unit/race/fuzz tests, security coverage, Staticcheck,
  gosec, runtime source/binary govulncheck, actionlint, ShellCheck, C analysis and
  sanitizers, OpenAPI and package lifecycle checks.
- Exercise the direct WSS enrollment, content relay and control integration on a clean display and controller.
- Run `make verify-release-tests` with all unit-test prerequisites installed.
  Retain its JSON evidence and run all three deferred integrations separately;
  unexpected skips fail validation.
- Resolve reachable vulnerabilities and high/critical findings. Record accepted
  exceptions with owner, rationale, scope and evidence in
  [SECURITY_EXCEPTIONS.md](SECURITY_EXCEPTIONS.md). Publication rejects
  high/critical package findings in both Grype's active and ignored lists.
  Scans must include all fix states, including won't-fix, and all package paths.
  Ignore rules and VEX cannot bypass the gate; a package exception needs a
  separately reviewed policy change.
- Review dependencies, action/image pins, licenses, notices,
  package contents and SBOMs. Check that docs, provisioning, configuration,
  OpenAPI, service units and SELinux policy agree.
- For each package, compare the extracted executables with the build outputs.
  Check their modes, ELF hardening and exact version strings. Verify that the
  SBOM component version matches the native package metadata, including the
  RPM epoch and release. Check installed services and sockets for root
  ownership and mode `0644`.
- Generate SPDX evidence with `anchore/sbom-action` and scan that SBOM using
  `anchore/scan-action`. Keep their full commit pins and reviewed executable
  version inputs. Set `SYFT_SOURCE_NAME` to `sha256:` plus the package archive's
  SHA-256 and `GRYPE_DISTRO` to the target distribution; extracted payloads lack
  OS-release metadata. Keep `severity-cutoff: high`, `fail-build: true` and
  `only-fixed: false`. Disable the SBOM Action's automatic artifact/release
  uploads and dependency submission. The package job retains its own reports;
  the publication validator checks their package identity and all fix states.
  This metadata relies on trusted CI; it neither signs the SBOM nor proves its
  bytes stayed unchanged after scanning.
- Check host-library advisories and record exact installed versions. Package
  SBOMs do not cover the host's GTK/WebKit, Weston, PAM, graphics stack or kernel.
  Apply distribution security updates and repeat native/browser qualification
  after library updates.

Run and retain both fleet tests:

```bash
make integration INTEGRATION_RACE=true INTEGRATION_DURATION=10m INTEGRATION_TIMEOUT=15m
CGO_ENABLED=0 make integration INTEGRATION_RACE=false INTEGRATION_DURATION=10m \
  INTEGRATION_TIMEOUT=15m BUILD_DIR=build/fleet-production
```

The first checks race stress. The second matches packaged Go programs by disabling
CGO and checks resident-memory growth across 100 simulated displays. CI runs both
and keeps separate results. Ten-minute tests cannot establish long-term capacity
or detect growth that takes hours to appear.

Run a longer soak when lifecycle, timer or retention changes could fail only over
time, resource growth is unexplained, or the deployment requires endurance evidence.
Cover the relevant timers and workload; for example, this runs for 24 hours with
less frequent bursts:

```bash
CGO_ENABLED=0 make integration INTEGRATION_RACE=false INTEGRATION_DURATION=24h \
  INTEGRATION_TIMEOUT=25h INTEGRATION_INTERVAL=30s BUILD_DIR=build/fleet-extended
```

Record the duration, reason and completed results. An interrupted run helps
diagnosis but does not count as a pass. For installed-target checks,
record commit, checksums, host/architecture, commands, results and reviewer:

| Target | Required checks |
| --- | --- |
| Debian 13 / Ubuntu 26.04, amd64/arm64 | Client/server install, fresh initialization, same-build restore and removal, sandbox, journald, Weston/WebKit/proxy and hardware smoke tests |
| EL9 / EL10, amd64 | Server install, fresh initialization, same-build restore and removal, native policy build, enforcing SELinux operation, denial review and package verification |

Test the [upgrade and rollback procedure](OPERATIONS.md#upgrade-neodse) on
plaintext and encrypted controllers. Include a package reinstall and confirm
that conflicting [service groups](DEPLOYMENT.md#service-groups) stop the
upgrade without changing memberships. Verify that fresh databases run
[`0001_initial.sql`](../internal/store/migrations/0001_initial.sql) and existing
`NDSE` databases record that baseline without recreating tables. Check that
startup or unlock applies pending migrations atomically before serving and
that a second start preserves data. Verify that migration `0002` retires
display-level full-screen clock settings and that republishing the overlay
restores the intended schedule.
Check rejection of unmarked 1.0.x and pre-refactor `NDSG` databases without
modifying them. Verify recovery from a failed migration.

On installed clients, check that renderer state stays in the documented volatile
`/run` directories and browser cookies and cache disappear after restart.
Managed settings and sound files should persist under `/var/lib/neodse-agent`. Test
GPU rendering, physical DRM mirroring, configured peripherals and representative
stream load.

## Publish

Public builds and publication require CodeQL for Go, C, JavaScript, Python and
Actions on the exact commit. Require it in public branch protections. For private
personal repositories, the workflow skips this gate and attestations.

1. Merge the reviewed commit and wait for required checks. Stable tags must point
   directly to current `main`; SemVer prereleases to current `dev`.
2. Prepare release notes with security actions and limitations. Create and push
   an annotated, signed tag; GitHub must verify its signature:

   ```bash
   git tag --sign --file docs/1.1.0.md v1.1.0 RELEASE_COMMIT
   git push origin v1.1.0
   ```

   Replace the example version and `RELEASE_COMMIT` with the reviewed values.
3. Approve the protected environment only after attaching source/target evidence.
4. Verify CI evidence: ten packages, each with `.sha256`, `.spdx.json` and
   `.vulnerabilities.json` sidecars, plus `SHA256SUMS`. Reports stay in GitHub
   Actions artifacts for 90 days under repository permissions. Published releases
   contain ten packages, ten `.sha256` sidecars and `SHA256SUMS` (21 assets).
   The manifest covers only packages and checksum sidecars; there are no SBOM
   attestations. Every filename must match the application version in the tag.

   ```bash
   python3 scripts/check-release-assets.py release-assets --version 1.1.0 --manifest
   ```

   The validator checks exact targets, regular files, complete nonduplicate
   checksums, and SPDX evidence with the expected component and archive SHA-256.
   The SBOM name and Grype source must be `sha256:<archive SHA-256>`. Grype reports
   must identify the target distribution, include all fix states and package
   paths, and have valid database metadata and scan/database timestamps within
   five days. High/critical findings block publication. Refresh scans if approval
   takes longer.
5. From a clean host, verify the downloaded set and public build provenance attestations:

   ```bash
   sha256sum --check SHA256SUMS
   gh attestation verify NeoDSE-server_1.1.0_ubuntu26.04_amd64.deb --repo RealisLux/NeoDSE
   ```

6. Install verified packages on clean hosts and repeat readiness, enrollment,
   display, proxy and removal smoke tests.

The signed tag name and direct commit must match the release ref and checkout.
The workflow rechecks the verified tag object before creating a draft, uploading
assets and publishing. A resumed draft must match the tag and prerelease status.
The workflow checks that the draft contains exactly the 21 expected, fully
uploaded assets. Each digest reported
by GitHub must match the SHA-256 of the corresponding local file before publication.
Lookup/API failures stop uploads, and existing published releases are rejected.
If a release fails, keep the draft and fix it through normal review. After
publication, use a new version; never replace assets or disable immutability to
rerun it.

## Retain evidence

Release builds explicitly request both ten-minute fleet phases from the reusable
quality gate, including manually triggered package builds. Routine CI's shorter
fleet smoke checks do not replace release qualification. Weekly CI and manual
CI with `full-integration` enabled also run the full soaks.

Logs, packages and native diagnostics stay in CI for 90 days, subject to
repository limits. Before they expire, export evidence to durable,
access-controlled storage and keep it throughout the release's support lifetime.
