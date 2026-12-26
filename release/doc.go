// Package release is the shared half of the release-push upgrade: what a
// node does with an uploaded release tarball before anything is installed.
//
// A release is the product's "make dist" tarball plus two files at its root:
// release.json (the Manifest: product, version, a sha256 per file, upgrade
// constraints) and release.sig (an ed25519 signature over release.json).
//
// The steps, each usable on its own:
//
//   - Receive streams an upload to a file in the staging area with a hard size
//     cap and computes its sha256 on the way.
//   - Keyring holds the trusted ed25519 public keys (a directory of *.pub files).
//   - Stage unpacks the tarball into <root>/<version>/ after it has verified
//     the trust (signature against the keyring, or the sha256 the owner pinned),
//     every path (no traversal, no links, no special files) and every file's
//     sha256 against the manifest. Nothing appears under its final name unless
//     all of it checked out.
//   - Store keeps the bookkeeping: which versions are staged, which is
//     installed, which one is the previous one (the rollback target).
//
// The package installs nothing and needs no root: running the installer is the
// node agent's job (hostjob kind release.install).
package release
