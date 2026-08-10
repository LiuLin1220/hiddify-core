package hcore

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"testing"

	"github.com/hiddify/hiddify-core/v2/config"
	"github.com/hiddify/hiddify-core/v2/db"
	"github.com/hiddify/hiddify-core/v2/hcommon"
)

func TestChangeHiddifySettingsRejectsInvalidRulesWithoutReplacingRuntimeState(t *testing.T) {
	previousOptions := static.HiddifyOptions
	previousLogLevel := static.logLevel
	previousDebug := static.debug
	t.Cleanup(func() {
		static.HiddifyOptions = previousOptions
		static.logLevel = previousLogLevel
		static.debug = previousDebug
	})

	current := config.DefaultHiddifyOptions()
	current.Region = "kept"
	static.HiddifyOptions = current
	static.logLevel = LogLevel_WARNING
	static.debug = false

	request := &ChangeHiddifySettingsRequest{HiddifySettingsJson: `{
		"region":"cn",
		"log-level":"debug",
		"route-rule":{"rules":[{
			"enabled":true,
			"name":"mixed",
			"outbound":"proxy",
			"domain":["example.com"],
			"ip_cidr":["203.0.113.0/24"]
		}]}
	}`}
	if _, err := ChangeHiddifySettings(request, false); err == nil {
		t.Fatal("expected invalid mixed rule to fail")
	}
	if static.HiddifyOptions != current || static.HiddifyOptions.Region != "kept" {
		t.Fatalf("runtime options changed after failure: %#v", static.HiddifyOptions)
	}
	if static.logLevel != LogLevel_WARNING || static.debug {
		t.Fatalf("runtime log state changed after failure: level=%v debug=%v", static.logLevel, static.debug)
	}
}

func TestChangeHiddifySettingsValidatesBeforePersistence(t *testing.T) {
	previousOptions := static.HiddifyOptions
	previousLogLevel := static.logLevel
	previousDebug := static.debug
	t.Cleanup(func() {
		static.HiddifyOptions = previousOptions
		static.logLevel = previousLogLevel
		static.debug = previousDebug
	})

	originalWorkingDirectory, err := os.Getwd()
	if err != nil {
		t.Fatal(err)
	}
	temporaryWorkingDirectory := t.TempDir()
	if err := os.Chdir(temporaryWorkingDirectory); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := os.Chdir(originalWorkingDirectory); err != nil {
			t.Errorf("restore working directory: %v", err)
		}
	})

	current := config.DefaultHiddifyOptions()
	current.Region = "kept"
	static.HiddifyOptions = current
	request := &ChangeHiddifySettingsRequest{HiddifySettingsJson: `{"route-rule":{"rules":[{"enabled":true,"name":"catch-all"}]}}`}
	if _, err := ChangeHiddifySettings(request, true); err == nil {
		t.Fatal("expected invalid catch-all rule to fail")
	}
	if static.HiddifyOptions != current {
		t.Fatal("runtime options were replaced after validation failure")
	}
	if _, err := os.Stat(filepath.Join(temporaryWorkingDirectory, "data")); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("settings database was touched before validation: %v", err)
	}
}

func TestChangeHiddifySettingsValidationFailureKeepsPersistedSettings(t *testing.T) {
	previousOptions := static.HiddifyOptions
	previousLogLevel := static.logLevel
	previousDebug := static.debug
	t.Cleanup(func() {
		static.HiddifyOptions = previousOptions
		static.logLevel = previousLogLevel
		static.debug = previousDebug
	})

	originalWorkingDirectory, err := os.Getwd()
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Chdir(t.TempDir()); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := os.Chdir(originalWorkingDirectory); err != nil {
			t.Errorf("restore working directory: %v", err)
		}
	})

	settings := db.GetTable[hcommon.AppSettings]()
	const persistedValue = `{"region":"other"}`
	if err := settings.UpdateInsert(&hcommon.AppSettings{
		Id:    "HiddifySettingsJson",
		Value: persistedValue,
	}); err != nil {
		t.Fatalf("seed persisted settings: %v", err)
	}

	current := config.DefaultHiddifyOptions()
	current.Region = "kept"
	static.HiddifyOptions = current
	badPayload := `{"route-rule":{"rules":[{"enabled":true,"name":"catch-all"}]}}`
	if _, err := ChangeHiddifySettings(&ChangeHiddifySettingsRequest{HiddifySettingsJson: badPayload}, true); err == nil {
		t.Fatal("expected invalid catch-all rule to fail")
	}
	if static.HiddifyOptions != current {
		t.Fatal("runtime options were replaced after validation failure")
	}
	persisted, err := settings.Get("HiddifySettingsJson")
	if err != nil {
		t.Fatalf("read persisted settings: %v", err)
	}
	if persisted.Value != persistedValue {
		t.Fatalf("persisted settings = %#v, want %q", persisted.Value, persistedValue)
	}
}

func TestChangeHiddifySettingsAppliesValidAppRouteRuleAfterValidation(t *testing.T) {
	previousOptions := static.HiddifyOptions
	previousLogLevel := static.logLevel
	previousDebug := static.debug
	t.Cleanup(func() {
		static.HiddifyOptions = previousOptions
		static.logLevel = previousLogLevel
		static.debug = previousDebug
	})

	fixture, err := os.ReadFile(filepath.Join("..", "config", "testdata", "google_via_proxy_route_rule_proto3.json"))
	if err != nil {
		t.Fatal(err)
	}
	payload := fmt.Sprintf(`{"region":"cn","log-level":"debug","route-rule":%s}`, fixture)
	if _, err := ChangeHiddifySettings(&ChangeHiddifySettingsRequest{HiddifySettingsJson: payload}, false); err != nil {
		t.Fatalf("apply valid App settings: %v", err)
	}
	if static.HiddifyOptions.Region != "cn" || len(static.HiddifyOptions.Rules) != 1 {
		t.Fatalf("runtime options = %#v", static.HiddifyOptions)
	}
	if got := static.HiddifyOptions.Rules[0].Domains; len(got) != 4 || got[0] != "www.gstatic.com" {
		t.Fatalf("runtime route rule domains = %#v", got)
	}
	if static.logLevel != LogLevel_DEBUG || !static.debug {
		t.Fatalf("runtime log state = level=%v debug=%v", static.logLevel, static.debug)
	}
}

func TestChangeHiddifySettingsRejectsMalformedWarpBeforeReplacingRuntimeState(t *testing.T) {
	previousOptions := static.HiddifyOptions
	previousLogLevel := static.logLevel
	previousDebug := static.debug
	t.Cleanup(func() {
		static.HiddifyOptions = previousOptions
		static.logLevel = previousLogLevel
		static.debug = previousDebug
	})

	current := config.DefaultHiddifyOptions()
	current.Region = "kept"
	static.HiddifyOptions = current
	encoded, err := json.Marshal(map[string]any{
		"region": "cn",
		"warp": map[string]any{
			"wireguard-config": "not-json",
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := ChangeHiddifySettings(&ChangeHiddifySettingsRequest{HiddifySettingsJson: string(encoded)}, false); err == nil {
		t.Fatal("expected malformed WARP JSON to fail")
	}
	if static.HiddifyOptions != current {
		t.Fatal("runtime options were replaced after malformed WARP JSON")
	}
}
