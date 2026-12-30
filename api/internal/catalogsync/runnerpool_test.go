package catalogsync

import (
	"reflect"
	"strings"
	"testing"

	"github.com/geekdojo/rasputin-control-plane/tileschema"
)

// TC-1227-16 (geekdojo/geekdojo-brain#1227): the api reads a runner-pool tile's
// binding through the store, field for field, and an ordinary tile beside it
// carries none.
func TestApply_ServesTheRunnerPoolBinding(t *testing.T) {
	digest := func(c string) string { return "sha256:" + strings.Repeat(c, 64) }
	coordinator := "ghcr.io/geekdojo/runner-coordinator:1@" + digest("e")
	want := &tileschema.RunnerPool{
		Coordinator: tileschema.ImageBinding{Image: coordinator, Platforms: []tileschema.PlatformDigest{
			{Arch: "arm64", Digest: digest("a")}, {Arch: "amd64", Digest: digest("b")},
		}},
		Worker: tileschema.ImageBinding{Image: "ghcr.io/geekdojo/runner-worker:1@" + digest("f"), Platforms: []tileschema.PlatformDigest{
			{Arch: "arm64", Digest: digest("c")}, {Arch: "amd64", Digest: digest("d")},
		}},
	}
	pool := okTileNamed("runner-pool")
	pool.Tile.Status = tileschema.StatusAvailable
	pool.Tile.Requires = []string{tileschema.CapabilityRunnerPool}
	pool.Tile.RunnerPool = want
	pool.Compose = "services:\n  coordinator:\n    image: " + coordinator + "\n"
	pool.Safety = tileschema.SafetyFacts{Images: []string{coordinator}}

	s, dir := newStore(t, &fakeVerifier{}, bundle(1, "floor"))
	bp, sp := write(t, dir, withTiles(2, okTileNamed("ordinary"), pool))
	if err := s.Apply(bp, sp); err != nil {
		t.Fatalf("Apply: %v", err)
	}
	if rej := s.Rejected(); len(rej) != 0 {
		t.Fatalf("a valid runner-pool bundle had refusals: %+v", rej)
	}

	got, ok := s.Get("runner-pool")
	if !ok {
		t.Fatal("the runner-pool tile is not served after Apply")
	}
	if !reflect.DeepEqual(got.RunnerPool, want) {
		t.Errorf("Get returned RunnerPool %+v, want the published binding %+v", got.RunnerPool, want)
	}
	other, ok := s.Get("ordinary")
	if !ok {
		t.Fatal("the ordinary tile is not served after Apply")
	}
	if other.RunnerPool != nil {
		t.Errorf("the ordinary tile carries a RunnerPool %+v, want nil", other.RunnerPool)
	}
}
