# Screenshots

A tour of the `aura` web UI. Click any image to view it full size.

[← Back to the README](../README.md)

## Findings overview

The source is shown on the left with each flagged line highlighted; the panel on
the right lists every finding with its severity, rule ID, and an explanation.
Clicking a finding jumps to the matching line.

[![aura web UI with a scanned PKGBUILD and a list of annotated findings](screenshot-findings-overview.png)](screenshot-findings-overview.png)

## Paste, upload, or scan by URL

Paste a `PKGBUILD`, drop a file or source archive, give an AUR package name, or
point `aura` at a URL — nothing in the package is ever executed, only analyzed.

[![aura input view with paste box, URL field, AUR package name, and file upload](screenshot-upload-scan.png)](screenshot-upload-scan.png)

## Supply-chain detection

`aura` flags supply-chain risks such as a package manager pulling unverified
third-party code from the network at build/install time, or a VCS source that
isn't pinned to a specific commit.

[![aura showing supply-chain findings for network installs and unpinned VCS sources](screenshot-supplychain.png)](screenshot-supplychain.png)
