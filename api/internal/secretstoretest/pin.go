package secretstoretest

// The pinned secret store: the one OpenBao release the harness runs, and the
// one tarball CI accepts for it. scripts/install-openbao.sh reads both
// constants out of this file with an anchored sed, so keep each on its own
// line in the `Name = "value"` form, and keep them in this file.
//
// OpenBaoRelease is the GitHub owner/repo:tag. It is also the pin that
// .github/third-party-capabilities.tsv rows T20-T57 and T60-T64 point at
// (go-const:api/internal/secretstoretest/pin.go#OpenBaoRelease), so changing
// the tag fails gatereg until those rows are re-verified at the new release.
//
// OpenBaoLinuxAMD64SHA256 is the sha256 of
// openbao_<version>_linux_amd64.tar.gz. Its provenance is the point of it:
//
//   - It is copied ONLY from an upstream checksums.txt whose signature has
//     been verified with both GPG (the OpenBao release key) and cosign (the
//     release workflow's identity), as geekdojo-brain#678's
//     verify-signatures.sh does. For v2.7.4 that is
//     projects/rasputin/research/openbao-evidence/1024/raw/signature-verification-v2.7.4.txt
//     (the #678 script run with V=2.7.4, recorded for geekdojo-brain#1024 and
//     carried into the pin by geekdojo-brain#1189), which records
//     checksums.txt sha256=98122072…c9ef passing both, this tarball's line
//     matching it, and VERDICT: ALL PASS.
//   - A hash copied from an unverified checksums.txt proves only that the
//     bytes match what the download host served. gatereg fires when the TAG
//     changes, not when this hash does, so nothing but this rule stops a
//     bump from taking an unverified hash.
//   - A bump changes both constants together, re-runs that verification for
//     the new release, and re-verifies T20-T57 and T60-T64 at it. The
//     rasputin-os OPENBAO_VERSION pin is kept in step by hand until
//     geekdojo-brain#769 automates it (docs/testing-secret-store.md).
const (
	OpenBaoRelease          = "openbao/openbao:v2.7.4"
	OpenBaoLinuxAMD64SHA256 = "07da74902ea02b35acf06dd5e446e02fd8dd982f82ca06a0ae6c4e27a38d0cd4"
)
