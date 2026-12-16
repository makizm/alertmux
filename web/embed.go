// Package web holds the admin UI (plain HTML/CSS/JS), embedded into the binary.
package web

import (
	"embed"
	"io/fs"
)

//go:embed public
var files embed.FS

// Public is the admin UI file tree, rooted at the public directory.
var Public = func() fs.FS {
	sub, err := fs.Sub(files, "public")
	if err != nil {
		panic(err)
	}
	return sub
}()
