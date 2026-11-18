package config

import (
	"encoding/json"
	"os"
	"path/filepath"
	"reflect"
	"testing"
)

func TestOrderedMapUnmarshal(t *testing.T) {
	testCases := []struct {
		input    string
		expected OrderedMap
		err      bool
	}{
		{
			input: `{"a":"x","_comment":"ignore","b":"y","n":5}`,
			expected: OrderedMap{
				{Key: "a", Value: "x"},
				{Key: "b", Value: "y"},
			},
			err: false,
		},
		{
			input:    `["x"]`,
			expected: nil,
			err:      true,
		},
	}

	for _, tc := range testCases {
		var om OrderedMap
		err := json.Unmarshal([]byte(tc.input), &om)
		if tc.err && err == nil {
			t.Errorf("Expected error for input %s, got none", tc.input)
		} else if !tc.err && err != nil {
			t.Errorf("Expected no error for input %s, got %v", tc.input, err)
		} else if !tc.err && !reflect.DeepEqual(om, tc.expected) {
			t.Errorf("Expected %v, got %v", tc.expected, om)
		}
	}
}

func TestDisabled(t *testing.T) {
	testCases := []struct {
		source   Source
		expected bool
	}{
		{Source{Enabled: nil}, false},
		{Source{Enabled: boolPtr(true)}, false},
		{Source{Enabled: boolPtr(false)}, true},
	}

	for _, tc := range testCases {
		if tc.source.Disabled() != tc.expected {
			t.Errorf("Expected Disabled() to return %v, got %v for source %+v", tc.expected, tc.source.Disabled(), tc.source)
		}
	}
}

func TestLoadSources(t *testing.T) {
	tt := []struct {
		name     string
		json     string
		expected func(*Sources) bool
		err      bool
	}{
		{
			name: "Valid file",
			json: `{
				"sources": [
					{"name": "source1"}
				],
				"tags": {"tag1": "re1", "tag2": "re2"},
				"feed": {"siteUrl": "https://x/", "items": 10}
			}`,
			expected: func(s *Sources) bool {
				return len(s.Sources) == 1 && s.Tags[0].Key == "tag1" && s.Tags[1].Key == "tag2" &&
					s.Feed != nil && s.Feed.SiteURL == "https://x/" && s.Feed.Items == 10
			},
			err: false,
		},
		{
			name: "Empty sources",
			json: `{ "sources": [] }`,
			expected: func(s *Sources) bool {
				return true
			},
			err: true,
		},
		{
			name: "Invalid JSON",
			json: `{`,
			expected: func(s *Sources) bool {
				return true
			},
			err: true,
		},
		{
			name: "Non-existent file",
			json: `{
				"sources": [
					{"name": "source1"}
				]
			}`,
			expected: func(s *Sources) bool {
				return true
			},
			err: true,
		},
		{
			name: "BOM UTF-8",
			json: "\xEF\xBB\xBF" + `{
				"sources": [
					{"name": "source1"}
				],
				"tags": {"tag1": "re1", "tag2": "re2"},
				"feed": {"siteUrl": "https://x/", "items": 10}
			}`,
			expected: func(s *Sources) bool {
				return len(s.Sources) == 1 && s.Tags[0].Key == "tag1" && s.Tags[1].Key == "tag2" &&
					s.Feed != nil && s.Feed.SiteURL == "https://x/" && s.Feed.Items == 10
			},
			err: false,
		},
	}

	for _, tc := range tt {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			filePath := filepath.Join(dir, "sources.json")
			if tc.name != "Non-existent file" { // este caso carrega um caminho que não existe
				if err := os.WriteFile(filePath, []byte(tc.json), 0644); err != nil {
					t.Fatalf("Failed to write file: %v", err)
				}
			}

			s, err := LoadSources(filePath)
			if tc.err {
				if err == nil {
					t.Errorf("Expected error for %s, got none", tc.name)
				}
			} else if err != nil {
				t.Errorf("Expected no error for %s, got %v", tc.name, err)
			} else if !tc.expected(s) {
				t.Errorf("%s: predicado falhou, got %+v", tc.name, s)
			}
		})
	}
}

func boolPtr(b bool) *bool { return &b }
