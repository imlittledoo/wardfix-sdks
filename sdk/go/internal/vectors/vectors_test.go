package vectors

import (
	"encoding/json"
	"os"
	"reflect"
	"testing"

	"github.com/imlittledoo/wardfix-sdks/sdk/go/internal/core"
)

// Every case of sdk/conformance/vectors.json, through the same functions the client uses.
func TestVectors(t *testing.T) {
	raw, err := os.ReadFile("../../../conformance/vectors.json")
	if err != nil {
		t.Fatal("vectors.json not found:", err)
	}
	doc, err := core.ParseObject(raw)
	if err != nil {
		t.Fatal(err)
	}
	groups := doc["groups"].(map[string]any)
	count := 0
	for group, cases := range groups {
		for _, item := range cases.([]any) {
			c := item.(map[string]any)
			got, _ := json.Marshal(Answer(group, c["in"].(map[string]any)))
			back, err := core.ParseJSON(got)
			if err != nil {
				t.Fatalf("%v: %v", c["id"], err)
			}
			if !reflect.DeepEqual(back, c["expect"]) {
				t.Errorf("%v: expected %v, got %s", c["id"], c["expect"], got)
			}
			count++
		}
	}
	if count < 280 {
		t.Fatalf("only %d vectors", count)
	}
}
