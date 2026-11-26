// Package web holds the static files the gateway serves: the JavaScript
// SDK (/sdk/), the admin dashboard (/admin/) and, in platform mode, the
// developer console (/).
package web

import (
	"embed"
	"io/fs"
	"net/http"
)

//go:embed sdk admin console
var files embed.FS

func sub(dir, prefix string) http.Handler {
	f, _ := fs.Sub(files, dir)
	h := http.StripPrefix(prefix, http.FileServer(http.FS(f)))
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cache-Control", "public, max-age=300")
		if dir == "sdk" {
			// The SDK is imported cross-origin by apps' pages.
			w.Header().Set("Access-Control-Allow-Origin", "*")
			w.Header().Set("Cross-Origin-Resource-Policy", "cross-origin")
		} else {
			w.Header().Set("X-Frame-Options", "DENY")
			w.Header().Set("Content-Security-Policy", "default-src 'self'; script-src 'self' 'unsafe-inline'; style-src 'self' 'unsafe-inline'; img-src 'self' data: blob:; connect-src 'self'; frame-ancestors 'none'")
			w.Header().Set("Referrer-Policy", "no-referrer")
		}
		h.ServeHTTP(w, r)
	})
}

// SDK serves the JavaScript client at /sdk/.
func SDK() http.Handler { return sub("sdk", "/sdk/") }

// Admin serves the dashboard at /admin/.
func Admin() http.Handler { return sub("admin", "/admin/") }

// Console serves the developer console at /.
func Console() http.Handler { return sub("console", "/") }
