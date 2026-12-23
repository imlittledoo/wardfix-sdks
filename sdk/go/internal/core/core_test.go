package core

import (
	"strings"
	"testing"
)

func TestStrictJSON(t *testing.T) {
	m, err := ParseObject([]byte(`{"n": 5, "f": 5.0, "t": true, "s": "5", "e": 5e0, "Big": 9007199254740991}`))
	if err != nil {
		t.Fatal(err)
	}
	if n, ok := Int(m["n"], 0, 10); !ok || n != 5 {
		t.Error("5 is 5")
	}
	for _, name := range []string{"f", "t", "s", "e"} {
		if _, ok := Int(m[name], 0, 10); ok {
			t.Errorf("%s must not count as 5", name)
		}
	}
	if _, ok := m["big"]; ok {
		t.Error("field names are read with their capitals")
	}
	if n, ok := Int(m["Big"], 0, 1<<53-1); !ok || n != 1<<53-1 {
		t.Error("2^53-1")
	}
	for _, bad := range []string{`[1]`, `"x"`, `{"a":1}x`, `{"a":01}`, `{"a":"\x01"}`, "{\"a\":\"\xff\"}", `{'a':1}`, `{"a":NaN}`,
		"\ufeff{}", strings.Repeat("[", 200000)} {
		if _, err := ParseObject([]byte(bad)); err == nil {
			t.Errorf("%.20q must be refused", bad)
		}
	}
	m, _ = ParseObject([]byte(`{"s": "a\ud800b", "p": "\ud83d\ude00"}`))
	if SafeFileName(m["s"]) {
		t.Error("half a surrogate pair in a file name")
	}
	if m["p"] != "\U0001F600" {
		t.Error("a surrogate pair is one character")
	}
}

func TestVersionOrderWithLongNumbers(t *testing.T) {
	a, b := "1."+strings.Repeat("9", 32), "2.0"
	if !VersionOlder(a, b) || VersionOlder(b, a) || VersionOlder("1.0.0", "1") || VersionOlder("1", "1.0.0") {
		t.Error("version order")
	}
}
