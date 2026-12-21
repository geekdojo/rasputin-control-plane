package radius

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"io/fs"
	"path"
	"sort"
	"strings"
)

// genPlaceholder stands for the generation directory in the hash input: the
// directory is named after the hash, so the hash cannot include it.
const genPlaceholder = "@GEN@"

// mountPrefix is how the config mount's argument starts (RunArgs).
const mountPrefix = "type=bind,source="

// templatesSum is the sha256 of the embedded templates, names and bytes.
var templatesSum = sumTemplates(templateFS)

// SpecHash is the container's label: sha256 over the image ID, the facts'
// canonical JSON, the templates' sum and the docker run arguments with the
// generation path replaced by @GEN@. The arguments carry no label: WithLabel
// adds it after hashing. A change to a limit, a hardening flag, the bridge
// address, a fact, a template or the image recreates the container; the
// Wi-Fi names and the per-generation status secret do not.
func SpecHash(imageID string, f Facts, args []string) string {
	return specHash(imageID, f, templatesSum, args)
}

func specHash(imageID string, f Facts, tmplSum string, args []string) string {
	factsJSON, err := json.Marshal(f)
	if err != nil {
		// Facts holds only plain values and netip.Addr, which always
		// marshal; a failure is a programming error in this package.
		panic("radius: marshal facts: " + err.Error())
	}
	h := sha256.New()
	for _, part := range [][]byte{[]byte(imageID), factsJSON, []byte(tmplSum)} {
		h.Write(part)
		h.Write([]byte{0})
	}
	for _, a := range args {
		h.Write([]byte(withoutGenPath(a)))
		h.Write([]byte{0})
	}
	return hex.EncodeToString(h.Sum(nil))
}

// withoutGenPath is a with the config mount's source replaced by @GEN@.
func withoutGenPath(a string) string {
	rest, ok := strings.CutPrefix(a, mountPrefix)
	if !ok {
		return a
	}
	_, tail, _ := strings.Cut(rest, ",")
	return mountPrefix + genPlaceholder + "," + tail
}

// sumTemplates hashes every file in fsys, in name order.
func sumTemplates(fsys fs.FS) string {
	var names []string
	if err := fs.WalkDir(fsys, ".", func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if !d.IsDir() {
			names = append(names, p)
		}
		return nil
	}); err != nil {
		panic("radius: walk templates: " + err.Error())
	}
	sort.Strings(names)
	h := sha256.New()
	for _, n := range names {
		b, err := fs.ReadFile(fsys, n)
		if err != nil {
			panic("radius: read template " + n + ": " + err.Error())
		}
		h.Write([]byte(path.Base(n)))
		h.Write([]byte{0})
		h.Write(b)
		h.Write([]byte{0})
	}
	return hex.EncodeToString(h.Sum(nil))
}
