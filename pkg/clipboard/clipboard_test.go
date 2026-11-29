package clipboard

import (
	"strings"
	"testing"
)

func TestHashTextAndEncodeOSC52(t *testing.T) {
	h1 := HashText("secret123")
	h2 := HashText("secret123")
	h3 := HashText("other")
	if h1 == "" || h1 != h2 || h1 == h3 {
		t.Fatalf("unexpected HashText results: %q %q %q", h1, h2, h3)
	}

	plain := EncodeOSC52("hello", false)
	if plain != "\x1b]52;c;aGVsbG8=\x07" {
		t.Fatalf("unexpected OSC 52 sequence: %q", plain)
	}
	tmux := EncodeOSC52("hello", true)
	if !strings.HasPrefix(tmux, "\x1bPtmux;") || !strings.Contains(tmux, "aGVsbG8=") {
		t.Fatalf("unexpected tmux OSC 52 sequence: %q", tmux)
	}
}
