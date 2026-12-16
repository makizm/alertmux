package httpapi

import (
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"
)

func TestStaticLiveModeReadsEdits(t *testing.T) {
	dir := t.TempDir()
	write := func(s string) {
		if err := os.WriteFile(filepath.Join(dir, "index.html"), []byte(s), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	get := func(sf *staticFiles, p string) *httptest.ResponseRecorder {
		w := httptest.NewRecorder()
		sf.serve(w, httptest.NewRequest("GET", p, nil))
		return w
	}
	write("one")
	live := newStaticFiles(os.DirFS(dir), true)
	cached := newStaticFiles(os.DirFS(dir), false)
	write("two")

	if w := get(live, "/"); w.Code != 200 || w.Body.String() != "two" {
		t.Fatalf("live: %d %q, want the edited file", w.Code, w.Body.String())
	}
	if w := get(cached, "/"); w.Body.String() != "one" {
		t.Fatalf("embedded mode: got %q, want the file as loaded at start", w.Body.String())
	}
	for _, p := range []string{"/../secret", "/missing.js"} {
		if w := get(live, p); w.Code != 404 {
			t.Fatalf("%s: got %d, want 404", p, w.Code)
		}
	}
}
