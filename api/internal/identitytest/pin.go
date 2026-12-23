package identitytest

// The pinned identity service, its runtime, its database and the browser: the
// one release of each the harness runs, and the one download CI accepts for
// it. scripts/install-identity.sh reads these constants out of this file with
// an anchored sed, so keep each on its own line in the `Name = "value"` form,
// and keep them in this file.
//
// The release constants use the `owner/repo:version` form, so a later
// capability row can pin one as go-const: (gatereg reads the text after the
// last ':').
//
// Provenance of each hash, which is the point of it:
//
//   - KCDistSHA256 is the sha256 of Maven Central's
//     keycloak-quarkus-dist-26.8.2.tar.gz, copied only after its .asc
//     signature verified under the key keycloak.org/keys lists for Maven
//     artifacts: geekdojo-brain
//     projects/rasputin/research/identity-evidence/958/raw/signature-verification-keycloak-26.8.2.txt
//     (958's verify-signatures.sh run with KC_V=26.8.2 for
//     geekdojo/geekdojo-brain#966). It equals the hash
//     geekdojo/geekdojo-brain#959's probe ran.
//   - JRELinuxX64SHA256 is the sha256 of Adoptium's
//     OpenJDK25U-jre_x64_linux_hotspot_25.0.5.1_2.tar.gz, signature-verified in
//     the same evidence directory: raw/signature-verification-jre-25.0.5.1+2.txt
//     (958's verify-signatures.sh run with JRE_V=25.0.5.1+2 for the bump
//     recorded in identity-evidence/rasputin-os-251-jre).
//   - PostgresImage is addressed by digest, so docker itself verifies the
//     content it pulls; the digest is Docker Hub's index for tag 18.7
//     (2026-11-12), the release rasputin-os carries
//     (geekdojo/geekdojo-brain#972). Capability rows T69 and T70 pin it.
//   - ChromeLinux64SHA256 is the sha256 of Chrome for Testing's
//     chrome-linux64.zip for this version, taken at pin time
//     (2026-11-12). Chrome for Testing publishes no checksum and no signature,
//     so the hash proves only that every later download is the bytes first
//     pinned; Google's stored MD5 for the object matched that download.
//   - ChromeMacArm64SHA256 is the same for chrome-mac-arm64.zip at the same
//     version, taken at pin time (2026-11-23) for the console recipe's
//     screenshots on a Mac (cmd/consoleshots, geekdojo/geekdojo-brain#989):
//     the linux64 build aborts under Apple silicon's amd64 emulation. Google's
//     stored MD5 for the object matched that download.
//   - The password deny list (geekdojo/geekdojo-brain#1145) is SecLists'
//     Pwdb_top-10000000.txt at DenylistRelease's commit, whose data is
//     ignis-sec/Pwdb-Public's breach compilation (DenylistOriginRelease, the
//     repository's last commit). Neither publishes a signature or a
//     checksum, so DenylistSourceSHA256 and the two LICENSE hashes are the
//     sha256 of the files raw.githubusercontent.com served for those
//     commits on 2026-11-23, and prove only that every later download is
//     those bytes. scripts/fetch-denylist.sh downloads them, cuts the list
//     to the realm's minimum length, and the release ships the cut and both
//     MIT notices.
//   - The FreeRADIUS image is not pinned here: FreeRADIUSImage (radius.go)
//     is the freeradius entry of api/internal/mesh/mesh-images.json, the
//     one pin the product runs and the OS bakes (geekdojo/geekdojo-brain#1042).
//   - WPASupplicantSHA256 is the sha256 of w1.fi's wpa_supplicant-2.12.2.tar.gz
//     (published 2026-12-07, the newest release on w1.fi/releases), copied
//     only after its .asc gave "Good signature" under Jouni Malinen's DSA key
//     EC4AA0A991A5F2464582D52D2B6EF432EFC895FA, fetched from
//     keyserver.ubuntu.com, the key that also signed 2.11. The design review
//     re-checked that signature on its own. scripts/install-radius.sh reads
//     these three constants the same way and builds eapol_test from it.
//   - TailscaleImage is addressed by digest, so docker itself verifies the
//     content it pulls; the digest is Docker Hub's multi-arch index for tag
//     v1.102.4 (2026-12-21). The private network's port-less join test
//     (TestIdentitySystemd_MeshPortlessJoin, geekdojo/geekdojo-brain#1039)
//     runs its clients from it, and capability row T-PORT80 pins it.
//
// A bump changes a release and its hash together and re-runs the same
// verification for the new release (docs/testing-identity.md).
const (
	KeycloakRelease = "keycloak/keycloak:26.8.2"
	KCDistSHA256    = "dd124787283918bc597628887168333465ee2a811a389e0003569e52be7e487f"

	JRERelease        = "adoptium/temurin25-binaries:25.0.5.1+2"
	JRELinuxX64SHA256 = "2edef9e4f81ec5ee426d023336d4cfbd7b4644e99884e7a73a6a867b70b17acf"

	PostgresMajor = "18"
	PostgresImage = "postgres:18.7@sha256:9f4fd4aa918f52ae3d6f3b687f1de90d8f867cd4d520021545a9a50c120eae3b"

	// defaultVaultwardenImage is the app AS-7 signs in through the app door
	// (geekdojo/geekdojo-brain#1027): Docker Hub's index digest for
	// vaultwarden/server 1.38.0 (F-1027-30, geekdojo/geekdojo-brain#1029,
	// docker buildx imagetools inspect). Its name follows the image
	// register's rule (.github/image-sources.tsv I14), and it is checked by
	// tileschema.ValidateImagePin before the test runs it.
	defaultVaultwardenImage = "vaultwarden/server:1.38.0@sha256:56a42f2a8c00a9cdc4ba9e4bcbbe752799d2fa602544b380aa487ca1013ff950"

	ChromeForTestingRelease = "googlechromelabs/chrome-for-testing:157.0.8103.78"
	ChromeLinux64SHA256     = "9223832977a13db3646201b1341c1f9cf08afa3ceae92540116d7b0c062364fb"
	ChromeMacArm64SHA256    = "bf3b49d0fe62a62397e98641aa736ef813c46014f03ec13d4913442e6966c7fc"

	DenylistRelease             = "danielmiessler/SecLists:12274c98fdebe98c7a7284914436a472ed469aed"
	DenylistSourcePath          = "Passwords/Common-Credentials/Pwdb_top-10000000.txt"
	DenylistSourceSHA256        = "18dc49ca32b62455a61e3398f4ab9f93eb700ff142fa0d4b9fd11a727f3b80e4"
	DenylistLicenceSHA256       = "3dbdc93d5f8829de0941744841730a09c106d0732e5ae0e98ca1d77be7ded66c"
	DenylistOriginRelease       = "ignis-sec/Pwdb-Public:9b53917431ed5cd57cd6cbec8c3a19cf9a5cd8dd"
	DenylistOriginLicenceSHA256 = "4088d581cba171b1aa6f880ad3fb5327e2d6de415621cf8b80685ac506c0cae1"

	TailscaleImage = "tailscale/tailscale:v1.102.4@sha256:2667499ed87ae29218f292556ba062918402dd5e92e93637af14867e4df12dd3"

	WPASupplicantRelease = "w1.fi/wpa_supplicant:2.12.2"
	WPASupplicantSHA256  = "69355cba5418b1beefbb0ab1dee8516ad863b19abab942b22535b6cd113012c5"
)
