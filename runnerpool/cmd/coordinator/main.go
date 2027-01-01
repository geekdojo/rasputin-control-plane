// Command coordinator is the runner pool coordinator. It loads the worker
// image policy baked into its image, then connects to its scale sets through
// the app relay and runs one message session per set under the pool's one
// running-job limit (geekdojo/geekdojo-brain#1224, #1225). With no relay
// mounted it waits in "setup required". Until #1230's adapter lands, the pool
// operations are demand.Unavailable: it listens, advertises 0 and launches
// nothing.
//
// It reads /etc/rasputin-runner-pool/worker-images.json. A missing or
// unreadable policy, or one workerimage.Parse refuses, is FATAL and the
// process exits 1: a coordinator that cannot say which worker it admits does
// not start.
package main

import (
	"context"
	"errors"
	"io/fs"
	"log/slog"
	"os"
	"os/signal"
	"path"
	"runtime/debug"
	"syscall"

	"github.com/geekdojo/rasputin-control-plane/logkit"
	"github.com/geekdojo/rasputin-control-plane/runnerpool/internal/ghclient"
	"github.com/geekdojo/rasputin-control-plane/runnerpool/internal/workerimage"
)

const (
	// policyDir is where the image bakes the policy.
	policyDir = "/etc/rasputin-runner-pool"
	// policyName is the policy's name inside policyDir.
	policyName = "worker-images.json"
)

// main is the composition root: it builds the logger, the signal context,
// the policy file system, the build information and the production deps
// (wiring.go), and hands them to run.
func main() {
	log := logkit.New(os.Stderr, logkit.RedactSecrets())
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGTERM, os.Interrupt)
	// ReadBuildInfo returns nil when the binary carries no build information,
	// and run reports that as version "unknown"; there is nothing else to do.
	bi, _ := debug.ReadBuildInfo()
	code := run(ctx, log, os.DirFS(policyDir), bi, productionDeps())
	stop()
	os.Exit(code)
}

// run loads the worker image policy from fsys, reports it, and serves over d
// until ctx ends. It returns the process exit code.
func run(ctx context.Context, log *slog.Logger, fsys fs.FS, bi *debug.BuildInfo, d deps) int {
	where := path.Join(policyDir, policyName)
	p, err := workerimage.Load(fsys, policyName)
	if err != nil {
		msg := "worker image policy unavailable"
		if errors.Is(err, workerimage.ErrInvalid) {
			msg = "worker image policy refused"
		}
		log.Log(ctx, logkit.LevelFatal, msg, "path", where, "error", err)
		return 1
	}
	id := ghclient.SystemInfo(bi)
	log.Info("worker image policy loaded",
		"path", where,
		"current_arm64", p.Current("arm64"),
		"current_amd64", p.Current("amd64"),
		"retired", len(p.Retired()),
		"scaleset_client", ghclient.ClientVersion(bi),
		"version", id.Version,
		"revision", id.CommitSHA,
	)
	return serve(ctx, log, bi, d)
}
