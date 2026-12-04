package config

import (
	"encoding/json"
	"testing"

	"github.com/divinelabio/aegis/internal/sections"
)

func TestCanonicalTrafficControlSectionConfigPreservesACLPolicies(t *testing.T) {
	input := sections.SectionConfig{
		Enabled:         true,
		ProtectionLevel: 3,
		Settings: map[string]interface{}{
			"acl_policies": map[string]interface{}{
				"enabled": true,
				"policies": []interface{}{
					map[string]interface{}{
						"id":    "policy-1",
						"hosts": []interface{}{"*"},
						"block": map[string]interface{}{
							"urls": []interface{}{"/admin*"},
						},
					},
				},
			},
		},
	}

	canonical, err := CanonicalTrafficControlSectionConfig(input)
	if err != nil {
		t.Fatalf("CanonicalTrafficControlSectionConfig() error = %v", err)
	}
	if _, ok := canonical.Settings["acl_policies"]; !ok {
		t.Fatalf("canonical settings dropped acl_policies: %#v", canonical.Settings)
	}

	// The durable document is JSON, so verify the subsection survives a
	// marshal/unmarshal round trip without schema changes.
	encoded, err := json.Marshal(canonical.Settings)
	if err != nil {
		t.Fatalf("marshal canonical settings: %v", err)
	}
	var decoded map[string]interface{}
	if err := json.Unmarshal(encoded, &decoded); err != nil {
		t.Fatalf("unmarshal canonical settings: %v", err)
	}
	acl, ok := decoded["acl_policies"].(map[string]interface{})
	if !ok {
		t.Fatalf("acl_policies missing after JSON round trip: %s", string(encoded))
	}
	if enabled, _ := acl["enabled"].(bool); !enabled {
		t.Fatalf("acl_policies.enabled = %v, want true", acl["enabled"])
	}
}
