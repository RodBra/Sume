package rx

import (
	"testing"
)

func TestCompileEmpty(t *testing.T) {
	r, err := Compile("", false)
	if r != nil {
		t.Errorf("expected nil regex, got %v", r)
	}
	if err != nil {
		t.Errorf("expected nil error, got %v", err)
	}
}

func TestCompileInvalid(t *testing.T) {
	r, err := Compile("(", false)
	if r != nil {
		t.Errorf("expected nil regex, got %v", r)
	}
	if err == nil {
		t.Errorf("expected non-nil error, got nil")
	}
}

func TestIgnoreCase(t *testing.T) {
	tests := []struct {
		name       string
		pattern    string
		ignoreCase bool
		input      string
		want       bool
	}{
		{"case sensitive no match", "abc", false, "ABC", false},
		{"case sensitive match", "abc", false, "abc", true},
		{"case insensitive match upper", "abc", true, "ABC", true},
		{"case insensitive match lower", "abc", true, "abc", true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			r, err := Compile(tt.pattern, tt.ignoreCase)
			if err != nil {
				t.Fatalf("Compile() error = %v", err)
			}
			got := r.IsMatch(tt.input)
			if got != tt.want {
				t.Errorf("IsMatch() = %v, want %v", got, tt.want)
			}
		})
	}
}

func TestNilReceiver(t *testing.T) {
	var r *Regex
	if r.IsMatch("x") {
		t.Errorf("expected false, got true")
	}
	if r.Count("x") != 0 {
		t.Errorf("expected 0, got %d", r.Count("x"))
	}
	if r.First("x") != nil {
		t.Errorf("expected nil, got %v", r.First("x"))
	}
	if r.All("x") != nil {
		t.Errorf("expected nil, got %v", r.All("x"))
	}
}

func TestIsMatch(t *testing.T) {
	r, err := Compile("\\d+", false)
	if err != nil {
		t.Fatalf("Compile() error = %v", err)
	}
	if !r.IsMatch("ab12") {
		t.Errorf("expected true, got false")
	}
	if r.IsMatch("abc") {
		t.Errorf("expected false, got true")
	}
}

func TestCount(t *testing.T) {
	r, err := Compile("a", false)
	if err != nil {
		t.Fatalf("Compile() error = %v", err)
	}
	if r.Count("banana") != 3 {
		t.Errorf("expected 3, got %d", r.Count("banana"))
	}
	if r.Count("xyz") != 0 {
		t.Errorf("expected 0, got %d", r.Count("xyz"))
	}
}

func TestFirstGroups(t *testing.T) {
	r, err := Compile("(\\d+)-(\\d+)", false)
	if err != nil {
		t.Fatalf("Compile() error = %v", err)
	}
	match := r.First("10-20")
	if match == nil {
		t.Fatalf("expected non-nil match, got nil")
	}
	if match.Value != "10-20" {
		t.Errorf("expected Value==\"10-20\", got %v", match.Value)
	}
	if len(match.Groups) != 3 {
		t.Fatalf("expected 3 groups, got %d", len(match.Groups))
	}
	if match.Groups[0] != "10-20" {
		t.Errorf("expected Groups[0]==\"10-20\", got %v", match.Groups[0])
	}
	if match.Groups[1] != "10" {
		t.Errorf("expected Groups[1]==\"10\", got %v", match.Groups[1])
	}
	if match.Groups[2] != "20" {
		t.Errorf("expected Groups[2]==\"20\", got %v", match.Groups[2])
	}
}

func TestRuneIndex(t *testing.T) {
	r, err := Compile("mundo", false)
	if err != nil {
		t.Fatalf("Compile() error = %v", err)
	}
	match := r.First("café mundo")
	if match == nil {
		t.Fatalf("expected non-nil match, got nil")
	}
	if match.Index != 5 {
		t.Errorf("expected Index==5 (rune index), got %d", match.Index)
	}
	if match.Length != 5 {
		t.Errorf("expected Length==5, got %d", match.Length)
	}
}

func TestAllOrder(t *testing.T) {
	r, err := Compile("\\d+", false)
	if err != nil {
		t.Fatalf("Compile() error = %v", err)
	}
	matches := r.All("a1b22c333")
	if len(matches) != 3 {
		t.Fatalf("expected 3 matches, got %d", len(matches))
	}
	if matches[0].Value != "1" {
		t.Errorf("expected matches[0].Value==\"1\", got %v", matches[0].Value)
	}
	if matches[1].Value != "22" {
		t.Errorf("expected matches[1].Value==\"22\", got %v", matches[1].Value)
	}
	if matches[2].Value != "333" {
		t.Errorf("expected matches[2].Value==\"333\", got %v", matches[2].Value)
	}
}

func TestLookbehind(t *testing.T) {
	// Lookbehind não existe no RE2 do Go; passar aqui prova que o regexp2 está em uso.
	r, err := Compile("(?<=R\\$\\s?)\\d+", false)
	if err != nil {
		t.Fatalf("Compile() error = %v", err)
	}
	match := r.First("preço R$ 50")
	if match == nil {
		t.Fatalf("expected non-nil match, got nil")
	}
	if match.Value != "50" {
		t.Errorf("expected Value==\"50\", got %v", match.Value)
	}
}

func TestEscape(t *testing.T) {
	// Regra do .NET: espaço vira "\ " e o ponto é escapado.
	if result := Escape("a b"); result != "a\\ b" {
		t.Errorf("expected \"a\\ b\", got %v", result)
	}
	if result := Escape("a.b"); result != "a\\.b" {
		t.Errorf("expected \"a\\.b\", got %v", result)
	}
}

func TestMustCompilePanics(t *testing.T) {
	defer func() {
		if r := recover(); r == nil {
			t.Errorf("expected panic, got none")
		}
	}()
	MustCompile("(", false)
}
