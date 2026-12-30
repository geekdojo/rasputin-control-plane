package tileschema

import (
	"fmt"
	"slices"
	"strings"
)

// CapabilityRunnerPool is the must-understand capability a runner-pool tile
// lists in Requires (geekdojo/geekdojo-brain#1227), known since contract 1.10.
//
// A runner-pool tile carries a RunnerPool block: the coordinator image its
// compose runs, and the worker image the coordinator asks the cluster to start,
// each pinned to an index digest and one manifest digest per architecture. A
// control plane that predates the block would ignore it and load the tile as an
// ordinary app, with nothing tying the images it later runs to the signed
// catalog. Listing the capability makes that reader refuse the tile instead,
// through the must-understand loop in ValidateTile, and only that tile.
const CapabilityRunnerPool = "tile.runner-pool"

// RunnerPool binds a runner-pool tile to the two images it may run. It is
// AUTHORED in tile.json and covered by the catalog signature like the rest of
// the tile. A POINTER on Tile, like SSO, so a tile without it emits nothing and
// `"runnerPool": null` reads as absent.
type RunnerPool struct {
	// Coordinator is the image the tile's compose runs, and the only one.
	Coordinator ImageBinding `json:"coordinator"`
	// Worker is the image the coordinator has the cluster start for each job.
	// It never appears in the compose.
	Worker ImageBinding `json:"worker"`
}

// ImageBinding is one image pinned for every architecture the tile runs on.
type ImageBinding struct {
	// Image is the digest-pinned multi-arch reference, name[:tag]@sha256:<index
	// digest>: the one string a compose `image:` line can carry.
	Image string `json:"image"`
	// Platforms holds one manifest digest per architecture. A slice rather than
	// a map, because encoding/json keeps the last of two duplicate keys without
	// saying so, and a duplicated architecture must be refused, not resolved.
	Platforms []PlatformDigest `json:"platforms"`
}

// PlatformDigest is the per-architecture manifest digest inside an image index.
type PlatformDigest struct {
	// Arch is arm64 or amd64; never both.
	Arch string `json:"arch"`
	// Digest is sha256:<64 lowercase hex>.
	Digest string `json:"digest"`
}

// runnerPoolArches is the closed vocabulary of PlatformDigest.Arch, and
// tileArches maps a tile's Arch to the set its bindings must cover.
var (
	runnerPoolArches = []string{"amd64", "arm64"}
	tileArches       = map[string][]string{
		"both":  {"amd64", "arm64"},
		"arm64": {"arm64"},
		"amd64": {"amd64"},
	}
)

// validateRunnerPool checks the AUTHORED block, so it runs for preview tiles
// too. Both halves of must-understand hold, as for tile.secrets: a block needs
// the capability, and the capability needs the block.
func validateRunnerPool(t Tile) error {
	listed := requires(t, CapabilityRunnerPool)
	if t.RunnerPool == nil {
		if listed {
			return fmt.Errorf("requires lists %q but the runnerPool block is missing: add the runnerPool block, or remove %q from requires", CapabilityRunnerPool, CapabilityRunnerPool)
		}
		return nil
	}
	if !listed {
		return fmt.Errorf("the tile has a runnerPool block but requires does not list %q: add it, so a control plane that cannot act on the block refuses this tile", CapabilityRunnerPool)
	}
	if err := validateImageBinding("runnerPool.coordinator", t.RunnerPool.Coordinator, t.Arch); err != nil {
		return err
	}
	return validateImageBinding("runnerPool.worker", t.RunnerPool.Worker, t.Arch)
}

// validateImageBinding checks one binding: a pinned index reference, and one
// well-formed, distinct digest for exactly the architectures the tile runs on.
// tileArch has already passed ValidArch.
func validateImageBinding(path string, b ImageBinding, tileArch string) error {
	if err := validateImagePin(b.Image); err != nil {
		return fmt.Errorf("%s.image %q: %w", path, b.Image, err)
	}
	archOf := make(map[string]string, len(b.Platforms)) // digest -> arch
	var found []string
	for i, p := range b.Platforms {
		field := fmt.Sprintf("%s.platforms[%d]", path, i)
		if !slices.Contains(runnerPoolArches, p.Arch) {
			return fmt.Errorf("%s.arch %q is not one of arm64|amd64", field, p.Arch)
		}
		if slices.Contains(found, p.Arch) {
			return fmt.Errorf("%s.arch %q is listed twice in %s.platforms: bind one digest per architecture", field, p.Arch, path)
		}
		found = append(found, p.Arch)
		if err := validateDigest(p.Digest); err != nil {
			return fmt.Errorf("%s.digest %q: %w", field, p.Digest, err)
		}
		if other, ok := archOf[p.Digest]; ok {
			return fmt.Errorf("%s.digest %q is also the %s digest: a manifest records one architecture, so each architecture needs its own digest", field, p.Digest, other)
		}
		archOf[p.Digest] = p.Arch
	}
	slices.Sort(found)
	want := tileArches[tileArch]
	if !slices.Equal(found, want) {
		return fmt.Errorf("%s.platforms covers [%s], but the tile's arch %q needs [%s]: bind one digest for each architecture the tile runs on, and no other",
			path, strings.Join(found, " "), tileArch, strings.Join(want, " "))
	}
	return nil
}

// validateRunnerPoolSafety checks the block against the facts the publisher
// derived from the compose, so it runs only for available tiles. The compose
// must run exactly the bound coordinator image, and the stack must be routine
// with no container runtime socket: a stack that can reach the runtime could
// start images the binding never named.
func validateRunnerPoolSafety(t Tile, f SafetyFacts) error {
	if t.RunnerPool == nil {
		return nil
	}
	bound := t.RunnerPool.Coordinator.Image
	if len(f.Images) != 1 || f.Images[0] != bound {
		return fmt.Errorf("the compose runs [%s], but runnerPool.coordinator.image is %q: a runner pool's compose must run exactly its bound coordinator image",
			strings.Join(f.Images, ", "), bound)
	}
	if p := DerivePrivilege(f); p.Tier != TierRoutine || p.DockerSocket {
		return fmt.Errorf("the compose takes %q privilege (%s): a runner pool's stack must be routine with no container runtime socket, because one that reaches further could start images runnerPool never named",
			p.Tier, strings.Join(p.Grants, ", "))
	}
	return nil
}
