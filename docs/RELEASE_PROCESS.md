# Release process
1. All CI jobs green on `main`. 2. Update CHANGELOG.md, bump workspace version. 3. Tag `vX.Y.Z`.
4. `release.yml` builds Linux x86_64/ARM64 tarballs and the Windows MSI, runs tests, generates
`SHA256SUMS`, and creates a **draft** release. 5. A maintainer verifies artifacts and publishes.
Owner/repo are never hardcoded in code: they come from `[updates]` in the configuration.
