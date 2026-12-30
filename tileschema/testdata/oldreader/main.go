// Command oldreader reads a catalog bundle on stdin with tileschema v1.9.0's
// ParseFetchedBundle and prints what that reader kept and refused, as JSON:
//
//	{"kept": [<tile id>...], "rejected": [{"id": ..., "reason": ...}], "err": "<envelope error or empty>"}
//
// It exists so a test can run the real published reader rather than a copy of
// its rules. See tileschema/oldreader_test.go.
package main

import (
	"encoding/json"
	"fmt"
	"io"
	"os"

	"github.com/geekdojo/rasputin-control-plane/tileschema"
)

type result struct {
	Kept     []string                   `json:"kept"`
	Rejected []tileschema.TileRejection `json:"rejected"`
	Err      string                     `json:"err"`
}

func main() {
	raw, err := io.ReadAll(os.Stdin)
	if err != nil {
		fmt.Fprintf(os.Stderr, "oldreader: read the bundle from stdin: %v\n", err)
		os.Exit(1)
	}
	b, rejected, err := tileschema.ParseFetchedBundle(raw)
	out := result{Kept: []string{}, Rejected: rejected}
	if err != nil {
		out.Err = err.Error()
	}
	for _, bt := range b.Tiles {
		out.Kept = append(out.Kept, bt.Tile.ID)
	}
	if err := json.NewEncoder(os.Stdout).Encode(out); err != nil {
		fmt.Fprintf(os.Stderr, "oldreader: write the result: %v\n", err)
		os.Exit(1)
	}
}
