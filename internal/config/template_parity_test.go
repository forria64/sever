package config

import (
	"reflect"
	"strings"
	"testing"

	"github.com/BurntSushi/toml"
)

// TestEmbeddedTemplateCoversConfigFields pins template-to-struct parity:
// every tagged Config field has a table entry in the embedded template.
func TestEmbeddedTemplateCoversConfigFields(t *testing.T) {
	var decoded map[string]any
	if _, err := toml.Decode(defaultConfigTOML, &decoded); err != nil {
		t.Fatalf("decode embedded template: %v", err)
	}
	checkTemplateStruct(t, reflect.TypeOf(Config{}), decoded)
}

func TestEmbeddedThemeTemplateCoversThemeFileFields(t *testing.T) {
	var decoded map[string]any
	if _, err := toml.Decode(defaultThemeTOML, &decoded); err != nil {
		t.Fatalf("decode embedded theme template: %v", err)
	}
	checkTemplateStruct(t, reflect.TypeOf(ThemeFile{}), decoded)
}

func checkTemplateStruct(t *testing.T, typ reflect.Type, values map[string]any) {
	t.Helper()
	for i := 0; i < typ.NumField(); i++ {
		field := typ.Field(i)
		tag := field.Tag.Get("toml")
		if tag == "" || tag == "-" {
			continue
		}
		key := strings.Split(tag, ",")[0]
		value, ok := values[key]
		if !ok {
			t.Errorf("embedded template missing config key %q", key)
			continue
		}
		if field.Type.Kind() == reflect.Struct {
			if field.Type == reflect.TypeOf(ThemeStyle{}) {
				continue
			}
			nested, ok := value.(map[string]any)
			if !ok {
				t.Errorf("embedded template key %q is not a table", key)
				continue
			}
			checkTemplateStruct(t, field.Type, nested)
		}
	}
}
