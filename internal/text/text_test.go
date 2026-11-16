package text

import "testing"

// Get-SafeMd do PowerShell: prefixa \ em [ ] * _ ` < > | para o digest .md não interpretar conteúdo de terceiros.
func TestSafeMD(t *testing.T) {
	in := "[link](https://x) *b* _i_ `c` <img> a|b"
	want := `\[link\](https://x) \*b\* \_i\_ ` + "\\`c\\`" + ` \<img\> a\|b`
	if got := SafeMD(in); got != want {
		t.Errorf("SafeMD:\n got %s\nwant %s", got, want)
	}
}
