// The control plane's tile reader as published at tileschema v1.9.0, the
// contract the oldest supported release (2026.12.1) reads. Run only by
// TestReaderAtV1_9_0RefusesOnlyTheRunnerPoolTile (tileschema/oldreader_test.go).
// It sits under testdata so ./... and the stdlib-only guard never see it.
module oldreader.invalid/oldreader

go 1.27

require github.com/geekdojo/rasputin-control-plane/tileschema v1.9.0
