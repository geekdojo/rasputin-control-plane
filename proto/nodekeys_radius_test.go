package proto

import (
	"slices"
	"testing"
)

// TC-1043-24: radius is a purpose this release knows, but not one the agent
// generates, and a node's report that names it is refused whole.
func TestNodeKeyRadius_TC1043_24(t *testing.T) {
	if !ValidNodeKeyPurpose(NodeKeyRadius) || NodeKeyRadius != "radius" {
		t.Errorf("ValidNodeKeyPurpose(%q) = false, want true", NodeKeyRadius)
	}
	if got := NodeKeyPurposes(); !slices.Equal(got, []NodeKeyPurpose{NodeKeyAgent, NodeKeyCollector}) {
		t.Errorf("NodeKeyPurposes() = %v, want agent and collector only", got)
	}
	good := testSPKIHash(t)
	for name, meta := range map[string]map[string]any{
		"radius alone":         {MetadataNodeKeys: map[string]any{"radius": good}},
		"radius beside agent":  {MetadataNodeKeys: map[string]any{"agent": good, "radius": testSPKIHash(t)}},
		"radius in typed form": {MetadataNodeKeys: NodeKeys{NodeKeyCollector: good, NodeKeyRadius: testSPKIHash(t)}},
	} {
		t.Run(name, func(t *testing.T) {
			keys, ok, err := DecodeNodeKeys(meta)
			if err == nil || ok || keys != nil {
				t.Errorf("DecodeNodeKeys = (%v, %v, %v), want nothing and an error", keys, ok, err)
			}
		})
	}
}
