package jsonio

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

type doc struct {
	A int    `json:"a"`
	B string `json:"b"`
}

func TestWriteJSONCompactNoNewline(t *testing.T) {
	dir := t.TempDir()
	d := doc{A: 1, B: "x<y>&z"}
	err := WriteJSON(filepath.Join(dir, "test.json"), d)
	if err != nil {
		t.Fatal(err)
	}
	b, err := os.ReadFile(filepath.Join(dir, "test.json"))
	if err != nil {
		t.Fatal(err)
	}
	if string(b) != `{"a":1,"b":"x<y>&z"}` {
		t.Errorf("unexpected content: %q", string(b))
	}
}
func TestWriteText(t *testing.T) {
	dir := t.TempDir()
	err := WriteText(filepath.Join(dir, "test.txt"), "linha1\nlinha2")
	if err != nil {
		t.Fatal(err)
	}
	b, err := os.ReadFile(filepath.Join(dir, "test.txt"))
	if err != nil {
		t.Fatal(err)
	}
	if string(b) != "linha1\nlinha2" {
		t.Errorf("unexpected content: %q", string(b))
	}
}
func TestOrderedPreservesKeyOrder(t *testing.T) {
	o := Ordered{{Key: "zeta", Value: 1}, {Key: "alpha", Value: 2}, {Key: "meio", Value: 3}}
	b, err := json.Marshal(o)
	if err != nil {
		t.Fatal(err)
	}
	if string(b) != `{"zeta":1,"alpha":2,"meio":3}` {
		t.Errorf("unexpected JSON: %q", string(b))
	}
}
func TestOrderedEmpty(t *testing.T) {
	b, err := json.Marshal(Ordered{})
	if err != nil {
		t.Fatal(err)
	}
	if string(b) != "{}" {
		t.Errorf("unexpected JSON: %q", string(b))
	}
}
func TestWriteJSValidNames(t *testing.T) {
	validNames := []string{"HUB_NEWS", "_x", "$h"}
	for _, name := range validNames {
		t.Run(name, func(t *testing.T) {
			dir := t.TempDir()
			err := WriteJS(filepath.Join(dir, "test.js"), name, map[string]int{"a": 1})
			if err != nil {
				t.Fatal(err)
			}
			b, err := os.ReadFile(filepath.Join(dir, "test.js"))
			if err != nil {
				t.Fatal(err)
			}
			if !strings.HasPrefix(string(b), "window."+name+" = ") {
				t.Errorf("unexpected content: %q", string(b))
			}
		})
	}
	invalidNames := []string{"1abc", "a-b", "", "x y"}
	for _, name := range invalidNames {
		t.Run(name, func(t *testing.T) {
			err := WriteJS(filepath.Join(t.TempDir(), "test.js"), name, map[string]int{"a": 1})
			if err == nil {
				t.Fatal("expected error for invalid name")
			}
		})
	}
}
func TestWriteJSOverwriteNoTempLeft(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "out.js")
	err := WriteJS(path, "x", map[string]int{"n": 1})
	if err != nil {
		t.Fatal(err)
	}
	err = WriteJS(path, "x", map[string]int{"n": 2})
	if err != nil {
		t.Fatal(err)
	}
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(b), `"n":2`) {
		t.Errorf("unexpected content: %q", string(b))
	}
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	for _, entry := range entries {
		if strings.HasPrefix(entry.Name(), ".tmp-") {
			t.Errorf("unexpected temporary file: %s", entry.Name())
		}
	}
}
func TestReadJSNoObject(t *testing.T) {
	dir := t.TempDir()
	err := os.WriteFile(filepath.Join(dir, "test.js"), []byte("window.X = not json;"), 0644)
	if err != nil {
		t.Fatal(err)
	}
	var v map[string]any
	err = ReadJS(filepath.Join(dir, "test.js"), &v)
	if err == nil {
		t.Fatal("expected error for missing JSON object")
	}
}
