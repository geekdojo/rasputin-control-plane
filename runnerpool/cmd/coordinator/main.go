// Command coordinator is the runner pool coordinator. In this release it loads
// the worker image policy baked into its image and then waits in "setup
// required": there is no GitHub App binding yet, so no runner can register.
// The scale set and JIT paths arrive with geekdojo/geekdojo-brain#1224 and
// #1225.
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
// the policy file system and the build information, and hands them to run.
func main() {
	log := logkit.New(os.Stderr, logkit.RedactSecrets())
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGTERM, os.Interrupt)
	// ReadBuildInfo returns nil when the binary carries no build information,
	// and run reports that as version "unknown"; there is nothing else to do.
	bi, _ := debug.ReadBuildInfo()
	code := run(ctx, log, os.DirFS(policyDir), bi)
	stop()
	os.Exit(code)
}

// run loads the worker image policy from fsys, reports it and waits for ctx
// to end. It returns the process exit code.
func run(ctx context.Context, log *slog.Logger, fsys fs.FS, bi *debug.BuildInfo) int {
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
	log.Info("setup required: no GitHub App binding, so no runner can register")
	<-ctx.Done()
	log.Info("coordinator stopping")
	return 0
}
