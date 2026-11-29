# Windows native dependency builds

Standalone workflows for building candidate Windows x64 binaries of public open-source libraries from pinned sources. This repository contains build recipes only, not consumer application code or data.

## First workflow: libarchive

Open **Actions → Build libarchive Windows x64 candidate → Run workflow** on the default branch. The workflow builds libarchive 3.8.11 on the standard Windows 2022 runner with static zlib, liblzma and bzip2 dependencies. The source archive SHA-256 and vcpkg registry commit are pinned in the workflow. No checkout of this repository, secrets, external application access, self-hosted runner or deployment is required. The workflow is manually triggered, and the token is read-only.

The resulting artifact `libarchive-3.8.11-win-x64-candidate` contains the candidate DLL, manifest, dependency versions, PE inventory, CMake configuration and upstream licenses. Artifacts are retained for seven days. Download from the completed run and review before consuming. Neither a passing build nor an artifact hash constitutes security approval. The workflow does not load the candidate DLL or execute upstream regression tests.

## Conventions

- One workflow per library or build profile; explicitly pin sources and third-party actions.
- Publish only generic build instructions and public source references. Never include private repositories, organizational infrastructure, credentials, proprietary data or private fixtures.
- Keep artifact approval and deployment in the consuming environment. Verify source provenance, dependency licenses and security, binary hashes, PE imports and runtime isolation before use.
- No automatic releases or deployments. No claim of reproducible bit-for-bit builds: hosted runner images and toolchains can change.

Upstream source: https://github.com/libarchive/libarchive
Dependency registry: https://github.com/microsoft/vcpkg
