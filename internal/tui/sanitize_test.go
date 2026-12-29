package tui

import "testing"

func TestSanitizeTextRemovesControlSequences(t *testing.T) {
	tests := []struct {
		name string
		in   string
		want string
	}{
		{"plain", "example.com", "example.com"},
		{"newlines and tabs", "alpha\nbeta\tgamma", "alpha beta gamma"},
		{"csi color", "a\x1b[31mred\x1b[0mb", "aredb"},
		{"osc link", "x\x1b]8;;https://example.com\x07link\x1b]8;;\x07y", "xlinky"},
		{"controls", "bad\x00\x07\x7f", "bad"},
		{"c1 csi", "before\u009b31mtext", "beforetext"},
		{"c1 dcs", "before\u0090payload\u009cAfter", "beforeAfter"},
		{"c1 apc", "before\u009fpayload\u009cAfter", "beforeAfter"},
		{"c1 sos and pm", "a\u0098secret\u009cb\u009esecret\u009cc", "abc"},
		{"unterminated csi", "tail\x1b[31", "tail"},
		{"unicode preserved", "héllo 世界", "héllo 世界"},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			if got := sanitizeText(test.in); got != test.want {
				t.Fatalf("sanitizeText(%q) = %q, want %q", test.in, got, test.want)
			}
		})
	}
}
