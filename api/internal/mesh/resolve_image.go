package mesh

import (
	"context"
	"fmt"
	"log/slog"
	"strings"
	"time"
)

// ResolveImage settles WHICH image a container runs for the digest-pinned
// reference ref, and makes it present. It returns the reference `docker run`
// is given and that image's content ID. The mesh supervisor and the RADIUS
// server both resolve their pinned images through it.
//
// TWO PATHS REACH THE SAME IMAGE, VERIFIED DIFFERENTLY.
//
//   - PULLED. The reference is digest-pinned, so the daemon verifies the
//     manifest digest itself and nothing further is needed. This is the dev
//     box, and any node whose baked tarball did not load.
//
//   - LOADED FROM THE OS-BAKED TARBALL. This is a Rasputin appliance on a
//     first boot with no internet. Here the digest cannot be checked and the
//     REFERENCE CANNOT EVEN BE RESOLVED: `docker save` of a digest-pinned
//     reference writes a tarball whose RepoTags is null, and `docker load`
//     records no RepoDigest in the classic image store because there was no
//     registry pull to record one from. So the loaded image has no name at
//     all -- `docker image inspect <repo>@sha256:...` fails on a node that is
//     holding exactly the right bytes.
//
//     What survives `docker save`/`docker load` is the image ID, the digest of
//     the image config, and the OS build writes it beside the tarball at pull
//     time, when the digest pin still held. So on such a node the image is
//     both FOUND and PINNED by that ID: running it by ID is a stronger pin
//     than any name, because a name is a local label anyone with the daemon
//     can move and an ID is the content.
//
// Every record goes through log and carries image (ref) and id; source is
// baked, local or pull. A failure is returned, not logged: the caller owns it.
func ResolveImage(ctx context.Context, run CmdRunner, dockerBin, ref string, pullTimeout time.Duration, log *slog.Logger) (runRef, imageID string, err error) {
	path := bakedImageIDsPath()
	if id, ok := readBakedImageID(path, ref); ok {
		if got, err := imageIDOf(ctx, run, dockerBin, id); err == nil {
			log.InfoContext(ctx, "running the OS-baked image",
				"image", ref, "id", got, "source", "baked", "record", path)
			return id, got, nil
		}
		// A record with no image behind it is the normal state on a node whose
		// tarball did not load -- rasputin-mesh-images.service is ordering-only
		// and a failed load does not block the api. Fall through to the pull,
		// which is still digest-verified; say so, because "it silently went to
		// the network" is exactly the failure the baked image exists to avoid
		// and it should be visible in a boot log.
		log.WarnContext(ctx, "the recorded OS-baked image is not loaded; falling back to a pull",
			"image", ref, "id", id, "record", path)
	}

	if got, err := imageIDOf(ctx, run, dockerBin, ref); err == nil {
		log.DebugContext(ctx, "running the local image", "image", ref, "id", got, "source", "local")
		return ref, got, nil
	}
	// The ID is not known until the pull lands; the record after it carries it.
	log.InfoContext(ctx, "pulling image", "image", ref, "id", "", "source", "pull")
	pullCtx, cancel := context.WithTimeout(ctx, pullTimeout)
	defer cancel()
	if _, err := run(pullCtx, dockerBin, "pull", ref); err != nil {
		return "", "", fmt.Errorf("docker pull %s: %w", ref, err)
	}
	got, err := imageIDOf(ctx, run, dockerBin, ref)
	if err != nil {
		return "", "", fmt.Errorf("docker image inspect %s after its pull: %w", ref, err)
	}
	log.InfoContext(ctx, "running the pulled image", "image", ref, "id", got, "source", "pull")
	return ref, got, nil
}

// imageIDOf resolves ref to the content ID of the local image it names.
func imageIDOf(ctx context.Context, run CmdRunner, dockerBin, ref string) (string, error) {
	out, err := run(ctx, dockerBin, "image", "inspect", "--format", "{{.Id}}", ref)
	if err != nil {
		return "", err
	}
	id := strings.TrimSpace(string(out))
	if !strings.HasPrefix(id, "sha256:") {
		return "", fmt.Errorf("docker image inspect %s gave no image ID", ref)
	}
	return id, nil
}
