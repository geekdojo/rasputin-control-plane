package docker

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"sort"

	"github.com/geekdojo/rasputin-control-plane/agent/internal/atrest"
	"github.com/geekdojo/rasputin-control-plane/proto"
	"github.com/geekdojo/rasputin-control-plane/tileschema"
)

// Platform values beside the compose (geekdojo/geekdojo-brain#1026).
//
// An app that signs people in with the cluster's account is deployed with its
// platform values (proto.AppPlatformEnv) merged into the env `config --hash`
// and `up` run with, as secret values are. Two things then need more than
// that env:
//
//   - A changed CA. Compose leaves a config's content out of `config --hash`
//     (measured, Compose v5.7.0), so a new CA alone would not recreate the
//     container that mounts it. The platform override labels each service
//     that mounts a config filled from tileschema.PlatformCAPEMKey with the
//     CA's fingerprint, which is in the hash, so `up` recreates exactly those
//     services and Status still reads them current.
//   - A start after a stop. `compose start` re-copies a config's content from
//     the process environment, and fails when it is unset. A backup's stop
//     and start, or the watchdog's start after an agent restart, run with no
//     command in hand, so the deploy records the platform values beside the
//     compose and StartApp reads them back. They are public values; secret
//     values are never in the record, and `start` keeps the container's own
//     environment without them.

// platformOverrideFile is the CA label override in the app's state directory.
const platformOverrideFile = "platform.override.json"

// platformRecordFile is the app's recorded platform values.
const platformRecordFile = "platform-env.json"

// platformCALabel is the label carrying the CA's fingerprint.
const platformCALabel = "com.geekdojo.rasputin.platform-ca"

func (c *ComposeBackend) platformOverridePath(appID string) string {
	return filepath.Join(c.appDir(appID), platformOverrideFile)
}

func (c *ComposeBackend) platformRecordPath(appID string) string {
	return filepath.Join(c.appDir(appID), platformRecordFile)
}

type platformOverrideService struct {
	Labels map[string]string `json:"labels"`
}

type platformOverrideDoc struct {
	Services map[string]platformOverrideService `json:"services"`
}

// platformOverride is the override labelling every service of model
// (composeModel) that mounts a top-level config whose `environment` is
// tileschema.PlatformCAPEMKey with fingerprint. It returns nil when no service
// mounts one.
func platformOverride(model any, fingerprint string) ([]byte, error) {
	top, _ := model.(map[string]any)
	configs, _ := top["configs"].(map[string]any)
	caConfigs := map[string]bool{}
	for name, v := range configs {
		def, _ := v.(map[string]any)
		if env, _ := def["environment"].(string); env == tileschema.PlatformCAPEMKey {
			caConfigs[name] = true
		}
	}
	if len(caConfigs) == 0 {
		return nil, nil
	}
	services, _ := top["services"].(map[string]any)
	var mounting []string
	for name, v := range services {
		svc, _ := v.(map[string]any)
		refs, _ := svc["configs"].([]any)
		for _, r := range refs {
			src := ""
			switch t := r.(type) {
			case string:
				src = t
			case map[string]any:
				src, _ = t["source"].(string)
			}
			if caConfigs[src] {
				mounting = append(mounting, name)
				break
			}
		}
	}
	if len(mounting) == 0 {
		return nil, nil
	}
	sort.Strings(mounting)
	doc := platformOverrideDoc{Services: make(map[string]platformOverrideService, len(mounting))}
	for _, name := range mounting {
		doc.Services[name] = platformOverrideService{Labels: map[string]string{platformCALabel: fingerprint}}
	}
	b, err := json.Marshal(doc)
	if err != nil {
		return nil, fmt.Errorf("encode the platform override: %w", err)
	}
	return b, nil
}

// platformValues is the platform part of a deploy's merged env: the keys
// tileschema.PlatformEnvKeys names, and nothing else. nil when there are none.
func platformValues(env proto.AppSecretEnv) proto.AppSecretEnv {
	keys := tileschema.PlatformEnvKeys()
	var out proto.AppSecretEnv
	for k, v := range env {
		if slices.Contains(keys, k) {
			if out == nil {
				out = proto.AppSecretEnv{}
			}
			out[k] = v
		}
	}
	return out
}

// writeOrRemove writes b to path owner-only, or removes path when b is nil.
// An absent file is success.
func writeOrRemove(path string, b []byte) error {
	if b == nil {
		if err := os.Remove(path); err != nil && !errors.Is(err, os.ErrNotExist) {
			return err
		}
		return nil
	}
	return atrest.WriteSecretFile(path, b)
}

// writePlatformFiles writes or removes appID's platform override and its
// platform record, for a deploy whose merged env is env and whose compose's
// normalized model is model.
func (c *ComposeBackend) writePlatformFiles(appID string, model any, env proto.AppSecretEnv) error {
	values := platformValues(env)
	// Only a deploy carrying the CA has one to label; the handler checked it
	// is a certificate bundle, so its fingerprint is never "".
	var override []byte
	if pem, ok := values[tileschema.PlatformCAPEMKey]; ok {
		b, err := platformOverride(model, proto.TrustFingerprint([]byte(pem)))
		if err != nil {
			return err
		}
		override = b
	}
	if err := writeOrRemove(c.platformOverridePath(appID), override); err != nil {
		return fmt.Errorf("platform override: %w", err)
	}
	var record []byte
	if values != nil {
		var err error
		if record, err = json.Marshal(map[string]string(values)); err != nil {
			return fmt.Errorf("encode the platform record: %w", err)
		}
	}
	if err := writeOrRemove(c.platformRecordPath(appID), record); err != nil {
		return fmt.Errorf("platform record: %w", err)
	}
	return nil
}

// readPlatformRecord is appID's recorded platform values: nil with no error
// when the app has no record, as every app without sign-in and every app an
// older agent deployed.
func (c *ComposeBackend) readPlatformRecord(appID string) (proto.AppSecretEnv, error) {
	b, err := os.ReadFile(c.platformRecordPath(appID))
	switch {
	case errors.Is(err, os.ErrNotExist):
		return nil, nil
	case err != nil:
		return nil, err
	}
	var m map[string]string
	if err := json.Unmarshal(b, &m); err != nil {
		return nil, fmt.Errorf("%s does not decode: %w", platformRecordFile, err)
	}
	return proto.AppSecretEnv(m), nil
}
