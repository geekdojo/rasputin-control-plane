package tileschema

import (
	"encoding/json"
	"reflect"
	"slices"
	"strings"
	"testing"
)

// Fixtures for the runner-pool tests (geekdojo/geekdojo-brain#1227). Every
// digest is distinct, so a shared-digest refusal only fires where a case makes
// one.

func rpDigest(c string) string { return "sha256:" + strings.Repeat(c, 64) }

const (
	rpCoordinatorImage = "ghcr.io/geekdojo/runner-coordinator:1@sha256:eeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeee"
	rpWorkerImage      = "ghcr.io/geekdojo/runner-worker:1@sha256:ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff"
)

// rpBinding binds image to one digest per architecture in arches, in order.
// digits supplies each digest's repeated hex character.
func rpBinding(image, digits string, arches ...string) ImageBinding {
	b := ImageBinding{Image: image, Platforms: []PlatformDigest{}}
	for i, a := range arches {
		b.Platforms = append(b.Platforms, PlatformDigest{Arch: a, Digest: rpDigest(digits[i : i+1])})
	}
	return b
}

// rpTile is a valid available runner-pool tile for arch, bound for exactly
// that arch's architectures.
func rpTile(arch string) Tile {
	arches := tileArches[arch]
	t := okTile()
	t.ID = "runner-pool"
	t.Arch = arch
	t.Requires = []string{CapabilityRunnerPool}
	t.ComposeYAML = "services:\n  coordinator:\n    image: " + rpCoordinatorImage + "\n"
	t.RunnerPool = &RunnerPool{
		Coordinator: rpBinding(rpCoordinatorImage, "ab", arches...),
		Worker:      rpBinding(rpWorkerImage, "cd", arches...),
	}
	return t
}

func rpPreviewTile() Tile {
	t := rpTile("both")
	t.Status = StatusPreview
	t.ComposeYAML = ""
	return t
}

func rpFacts() SafetyFacts { return SafetyFacts{Images: []string{rpCoordinatorImage}} }

// binding returns the coordinator or the worker binding of t.
func binding(t *Tile, which string) *ImageBinding {
	if which == "coordinator" {
		return &t.RunnerPool.Coordinator
	}
	return &t.RunnerPool.Worker
}

func wantErr(t *testing.T, err error, subs ...string) {
	t.Helper()
	if err == nil {
		t.Fatalf("accepted; want a refusal containing %q", subs)
	}
	for _, s := range subs {
		if !strings.Contains(err.Error(), s) {
			t.Errorf("refusal %q does not contain %q", err, s)
		}
	}
}

// TC-1227-01: valid runner-pool tiles pass both validators.
func TestRunnerPoolValidTilesPass(t *testing.T) {
	for _, arch := range []string{"both", "arm64"} {
		tile := rpTile(arch)
		if err := ValidateTile(tile); err != nil {
			t.Errorf("arch %s: ValidateTile refused a valid runner-pool tile: %v", arch, err)
		}
		if err := ValidateTileSafety(tile, rpFacts()); err != nil {
			t.Errorf("arch %s: ValidateTileSafety refused a valid runner-pool tile: %v", arch, err)
		}
	}
	if err := ValidateTile(rpPreviewTile()); err != nil {
		t.Errorf("ValidateTile refused a valid preview runner-pool tile: %v", err)
	}
}

// TC-1227-02: a block without the capability is refused.
func TestRunnerPoolBlockWithoutCapabilityIsRefused(t *testing.T) {
	tile := rpTile("both")
	tile.Requires = nil
	wantErr(t, ValidateTile(tile), "runnerPool", `"tile.runner-pool"`, "requires does not list")
}

// TC-1227-03: the capability without the block is refused, whether the block
// is nil in Go or decoded from `"runnerPool": null`.
func TestRunnerPoolCapabilityWithoutBlockIsRefused(t *testing.T) {
	inGo := rpTile("both")
	inGo.RunnerPool = nil

	noBlock := rpTile("both")
	noBlock.RunnerPool = nil
	raw, err := json.Marshal(noBlock)
	if err != nil {
		t.Fatal(err)
	}
	withNull := strings.Replace(string(raw), "{", `{"runnerPool":null,`, 1)
	var decoded Tile
	if err := json.Unmarshal([]byte(withNull), &decoded); err != nil {
		t.Fatalf("decode %s: %v", withNull, err)
	}
	decoded.ComposeYAML = noBlock.ComposeYAML
	if decoded.RunnerPool != nil {
		t.Fatalf(`"runnerPool": null decoded to %+v, want nil`, decoded.RunnerPool)
	}

	for name, tile := range map[string]Tile{"nil in Go": inGo, "null in JSON": decoded} {
		t.Run(name, func(t *testing.T) {
			wantErr(t, ValidateTile(tile), "the runnerPool block is missing")
		})
	}
}

// TC-1227-04: an image without a sha256 digest is refused, for each binding.
func TestRunnerPoolImageMustBeDigestPinned(t *testing.T) {
	hex64 := strings.Repeat("a", 64)
	cases := []struct {
		why   string
		image string
		zero  bool
	}{
		{why: "empty", image: ""},
		{why: "tag only", image: "ghcr.io/x/coordinator:1"},
		{why: "md5", image: "ghcr.io/x/coordinator@md5:" + hex64},
		{why: "63 hex", image: "ghcr.io/x/coordinator@sha256:" + hex64[:63]},
		{why: "non-hex G", image: "ghcr.io/x/coordinator@sha256:" + hex64[:63] + "G"},
		{why: "no name", image: "@sha256:" + hex64},
		{why: "zero binding", zero: true},
	}
	for _, which := range []string{"coordinator", "worker"} {
		for _, c := range cases {
			t.Run(which+"/"+c.why, func(t *testing.T) {
				tile := rpTile("both")
				b := binding(&tile, which)
				if c.zero {
					*b = ImageBinding{}
				} else {
					b.Image = c.image
				}
				wantErr(t, ValidateTile(tile), "runnerPool."+which+".image")
			})
		}
	}
}

// TC-1227-05: a malformed per-architecture digest is refused, naming its
// binding and index.
func TestRunnerPoolPlatformDigestMustBeSHA256(t *testing.T) {
	hex64 := strings.Repeat("a", 64)
	for _, which := range []string{"coordinator", "worker"} {
		for why, digest := range map[string]string{
			"empty":   "",
			"md5":     "md5:" + hex64,
			"63 hex":  "sha256:" + hex64[:63],
			"non-hex": "sha256:" + hex64[:63] + "z",
		} {
			t.Run(which+"/"+why, func(t *testing.T) {
				tile := rpTile("both")
				binding(&tile, which).Platforms[1].Digest = digest
				wantErr(t, ValidateTile(tile), "runnerPool."+which+".platforms[1].digest")
			})
		}
	}
}

// TC-1227-06: an architecture outside arm64|amd64 is refused.
func TestRunnerPoolArchMustBeConcrete(t *testing.T) {
	for _, which := range []string{"coordinator", "worker"} {
		for _, arch := range []string{"both", "", "riscv64"} {
			t.Run(which+"/"+arch, func(t *testing.T) {
				tile := rpTile("both")
				binding(&tile, which).Platforms[0].Arch = arch
				wantErr(t, ValidateTile(tile),
					"runnerPool."+which+".platforms[0].arch", `"`+arch+`"`, "arm64|amd64")
			})
		}
	}
}

// TC-1227-07: an architecture listed twice is refused, even with distinct
// digests.
func TestRunnerPoolDuplicateArchIsRefused(t *testing.T) {
	for _, which := range []string{"coordinator", "worker"} {
		t.Run(which, func(t *testing.T) {
			tile := rpTile("arm64")
			b := binding(&tile, which)
			b.Platforms = append(b.Platforms, PlatformDigest{Arch: "arm64", Digest: rpDigest("9")})
			wantErr(t, ValidateTile(tile), "runnerPool."+which+".platforms[1].arch", `"arm64" is listed twice`)
		})
	}
}

// TC-1227-08: the architectures bound must equal the tile's arch.
func TestRunnerPoolArchSetMustEqualTileArch(t *testing.T) {
	cases := []struct {
		why, tileArch string
		bound         []string
		found, want   string
	}{
		{"both with arm64 only", "both", []string{"arm64"}, "[arm64]", "[amd64 arm64]"},
		{"amd64 with both", "amd64", []string{"arm64", "amd64"}, "[amd64 arm64]", "[amd64]"},
		{"arm64 with amd64 only", "arm64", []string{"amd64"}, "[amd64]", "[arm64]"},
		{"empty platforms", "both", nil, "[]", "[amd64 arm64]"},
	}
	for _, which := range []string{"coordinator", "worker"} {
		for _, c := range cases {
			t.Run(which+"/"+c.why, func(t *testing.T) {
				tile := rpTile(c.tileArch)
				b := binding(&tile, which)
				*b = rpBinding(b.Image, "12", c.bound...)
				wantErr(t, ValidateTile(tile),
					"runnerPool."+which+".platforms covers "+c.found, `arch "`+c.tileArch+`" needs `+c.want)
			})
		}
	}
}

// TC-1227-09: two architectures may not share one digest.
func TestRunnerPoolSharedDigestIsRefused(t *testing.T) {
	for _, which := range []string{"coordinator", "worker"} {
		t.Run(which, func(t *testing.T) {
			tile := rpTile("both")
			b := binding(&tile, which)
			b.Platforms[1].Digest = b.Platforms[0].Digest
			wantErr(t, ValidateTile(tile),
				"runnerPool."+which+".platforms[1].digest", b.Platforms[0].Digest, "also the "+b.Platforms[0].Arch+" digest")
		})
	}
}

// TC-1227-10: the compose must run exactly the bound coordinator image.
func TestRunnerPoolComposeMustRunTheBoundCoordinator(t *testing.T) {
	other := "ghcr.io/x/other@" + rpDigest("7")
	sameNameOtherDigest := "ghcr.io/geekdojo/runner-coordinator:1@" + rpDigest("8")
	tile := rpTile("both")
	if err := ValidateTile(tile); err != nil {
		t.Fatalf("ValidateTile must pass without facts: %v", err)
	}
	for why, images := range map[string][]string{
		"another digest":          {sameNameOtherDigest},
		"a second image":          {rpCoordinatorImage, other},
		"the worker beside it":    {rpCoordinatorImage, rpWorkerImage},
		"none of the bound image": {other},
	} {
		t.Run(why, func(t *testing.T) {
			wantErr(t, ValidateTileSafety(tile, SafetyFacts{Images: images}),
				"runnerPool.coordinator.image", "the compose runs ["+strings.Join(images, ", ")+"]")
		})
	}
}

// TC-1227-11: a stack that is elevated, or reaches the container runtime
// socket, is refused for a runner pool, and the same facts still pass on a
// tile with no runner-pool block.
func TestRunnerPoolStackMustBeRoutineWithNoSocket(t *testing.T) {
	elevated := rpFacts()
	elevated.HostNetwork = true
	socket := rpFacts()
	socket.BindMounts = []string{"/var/run/docker.sock"}

	for why, f := range map[string]SafetyFacts{"elevated": elevated, "docker socket": socket} {
		t.Run(why, func(t *testing.T) {
			declared := DerivePrivilege(f)
			pool := rpTile("both")
			pool.Privilege = &declared
			pool.Requires = []string{CapabilityRunnerPool, CapabilityPrivilegeTiers}
			wantErr(t, ValidateTileSafety(pool, f), "a runner pool's stack must be routine with no container runtime socket")

			control := pool
			control.RunnerPool = nil
			control.Requires = []string{CapabilityPrivilegeTiers}
			if err := ValidateTileSafety(control, f); err != nil {
				t.Errorf("the same facts on a tile with no runner-pool block were refused: %v", err)
			}
		})
	}
}

// TC-1227-12: a reader without tile.runner-pool refuses the tile through the
// must-understand loop, available and preview alike.
func TestRunnerPoolTileIsRefusedByAReaderWithoutTheCapability(t *testing.T) {
	if !KnownCapabilities[CapabilityRunnerPool] {
		t.Fatalf("%q is not in KnownCapabilities", CapabilityRunnerPool)
	}
	delete(KnownCapabilities, CapabilityRunnerPool)
	t.Cleanup(func() { KnownCapabilities[CapabilityRunnerPool] = true })

	for name, tile := range map[string]Tile{"available": rpTile("both"), "preview": rpPreviewTile()} {
		t.Run(name, func(t *testing.T) {
			wantErr(t, ValidateTile(tile), `requires unknown capability "tile.runner-pool"`)
		})
	}
}

// TC-1227-13: tile.runner-pool is recorded at 1.10 and the surface holds its
// capability line and every runnerPool field. The version is
// TestContractVersion; the golden match is TestContractSurface.
func TestRunnerPoolIsRecordedAtOneTen(t *testing.T) {
	if minor, ok := CapabilityMinor(CapabilityRunnerPool); !ok || minor != 10 {
		t.Fatalf("CapabilityMinor(%q) = %d, %v; want 10, true", CapabilityRunnerPool, minor, ok)
	}
	surface := contractSurface()
	want := []string{"capability tile.runner-pool 1.10", "tiles[].tile.runnerPool *tileschema.RunnerPool"}
	for _, which := range []string{"coordinator", "worker"} {
		p := "tiles[].tile.runnerPool." + which
		want = append(want,
			p+" tileschema.ImageBinding",
			p+".image string",
			p+".platforms []tileschema.PlatformDigest",
			p+".platforms[].arch string",
			p+".platforms[].digest string")
	}
	for _, line := range want {
		if !slices.Contains(surface, line) {
			t.Errorf("the surface lacks %q", line)
		}
	}
}

// TC-1227-15: the refusal an operator reads is a sentence naming the field,
// and it costs only the runner-pool tile.
func TestRunnerPoolRefusalReasonIsASentence(t *testing.T) {
	pool := BundleTile{
		Tile:    rpTile("both"),
		Compose: rpTile("both").ComposeYAML,
		Safety:  SafetyFacts{Images: []string{rpCoordinatorImage, "ghcr.io/x/other@" + rpDigest("7")}},
	}
	b := okBundle()
	b.Tiles = []BundleTile{okBundleTile(), pool}

	got, rejected, err := ParseFetchedBundle(mustJSON(t, b))
	if err != nil {
		t.Fatalf("one bad runner-pool tile must not cost the bundle: %v", err)
	}
	if len(got.Tiles) != 1 || got.Tiles[0].Tile.ID != okBundleTile().Tile.ID {
		t.Fatalf("want only the ordinary tile kept, got %+v", got.Tiles)
	}
	if len(rejected) != 1 || rejected[0].ID != "runner-pool" {
		t.Fatalf("want one rejection for runner-pool, got %+v", rejected)
	}
	reason := rejected[0].Reason
	if !strings.HasPrefix(reason, "The compose runs") || !strings.HasSuffix(reason, ".") ||
		!strings.Contains(reason, "runnerPool.coordinator.image") {
		t.Errorf("Reason %q is not a sentence naming runnerPool.coordinator.image", reason)
	}
}

// TC-1227-18: a tile with no block publishes no runnerPool key, and a block
// round-trips unchanged.
func TestRunnerPoolWireShape(t *testing.T) {
	raw, err := json.Marshal(okTile())
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(raw), "runnerPool") {
		t.Errorf("a tile with no runner pool marshals a runnerPool key: %s", raw)
	}

	in := rpTile("both")
	raw, err = json.Marshal(in)
	if err != nil {
		t.Fatal(err)
	}
	var out Tile
	if err := json.Unmarshal(raw, &out); err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(out.RunnerPool, in.RunnerPool) {
		t.Errorf("round trip changed the binding:\n got %+v\nwant %+v", out.RunnerPool, in.RunnerPool)
	}
}
