package gate

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"mime"
	"net/http"
	"strconv"
	"strings"
	"time"
	"unicode"

	"oceangate/internal/ob"
)

// Files live in buckets, two keys per file:
//
//	<prefix>file/<bucket>/<path>   the bytes, with their Content-Type
//	<prefix>fmeta/<bucket>/<path>  {"path","size","content_type","owner","updated_at"}
//
// A file is owned by the user whose id is its first path segment, so with
// an "owner" rule user 01J... may write avatars/01J.../me.png and nothing
// else.

type fileMeta struct {
	Path        string    `json:"path"`
	Size        int       `json:"size"`
	ContentType string    `json:"content_type"`
	Owner       string    `json:"owner,omitempty"` // who uploaded it
	UpdatedAt   time.Time `json:"updated_at"`
	Version     string    `json:"version,omitempty"`
}

func (s *Server) fileKey(b, p string) string  { return s.cfg.Prefix + "file/" + b + "/" + p }
func (s *Server) fmetaPrefix(b string) string { return s.cfg.Prefix + "fmeta/" + b + "/" }
func (s *Server) fmetaKey(b, p string) string { return s.fmetaPrefix(b) + p }
func pathOwner(p string) string               { o, _, _ := strings.Cut(p, "/"); return o }

func checkPath(p string) error {
	if p == "" || len(p) > 1024 {
		return errors.New("file paths are 1-1024 bytes")
	}
	for _, seg := range strings.Split(p, "/") {
		if seg == "" || seg == "." || seg == ".." {
			return errors.New("file paths may not have empty, . or .. segments")
		}
	}
	for _, r := range p {
		if unicode.IsControl(r) {
			return errors.New("file paths may not contain control characters")
		}
	}
	return nil
}

func (s *Server) bucketReq(w http.ResponseWriter, r *http.Request) (string, Rule, bool) {
	b := r.PathValue("bucket")
	if !nameRE.MatchString(b) {
		writeError(w, http.StatusBadRequest, "bad_name", "bucket names are 1-64 letters, digits, _ or -")
		return "", Rule{}, false
	}
	return b, s.rules.bucket(b), true
}

func (s *Server) handlePutFile(w http.ResponseWriter, r *http.Request) {
	p := requireKey(w, r)
	if p == nil {
		return
	}
	b, rule, ok := s.bucketReq(w, r)
	if !ok {
		return
	}
	path := r.PathValue("path")
	if err := checkPath(path); err != nil {
		writeError(w, http.StatusBadRequest, "bad_path", err.Error())
		return
	}
	owner := pathOwner(path)
	ctx := r.Context()
	prev, err := s.db.Get(ctx, s.fmetaKey(b, path))
	exists := err == nil
	if err != nil && !errors.Is(err, ob.ErrNotFound) {
		s.dbError(w, r, err)
		return
	}
	if exists && r.Method == http.MethodPost {
		writeError(w, http.StatusConflict, "exists", "a file already exists at this path (use PUT to replace it)")
		return
	}
	level := rule.Create
	if exists {
		level = rule.Update
	}
	permitted := allow(level, p, owner)
	if !exists && level != Owner {
		permitted = allowCreate(level, p)
	}
	if !permitted {
		if level == Owner && p.uid != "" {
			writeError(w, http.StatusForbidden, "forbidden", fmt.Sprintf("in bucket %q you may only write under %s/", b, p.uid))
		} else {
			denied(w, p, level)
		}
		return
	}
	if r.ContentLength > s.cfg.MaxFileSize {
		writeError(w, http.StatusRequestEntityTooLarge, "too_large", fmt.Sprintf("files are limited to %d bytes", s.cfg.MaxFileSize))
		return
	}
	body, err := io.ReadAll(http.MaxBytesReader(w, r.Body, s.cfg.MaxFileSize))
	if err != nil {
		var mbe *http.MaxBytesError
		if errors.As(err, &mbe) {
			writeError(w, http.StatusRequestEntityTooLarge, "too_large", fmt.Sprintf("files are limited to %d bytes", s.cfg.MaxFileSize))
		} else {
			writeError(w, http.StatusBadRequest, "bad_body", "could not read the upload")
		}
		return
	}
	ct := r.Header.Get("Content-Type")
	if ct == "" || strings.HasPrefix(ct, "application/x-www-form-urlencoded") {
		ct = http.DetectContentType(body)
	}
	m := fileMeta{Path: path, Size: len(body), ContentType: ct, Owner: p.uid, UpdatedAt: time.Now().UTC()}
	mb, _ := json.Marshal(m)
	// The metadata write is conditional on what we checked permissions
	// against, so a concurrent create or replace can't slip in between.
	cond := ob.Cond{IfAbsent: true}
	if exists {
		cond = ob.Cond{IfVersion: prev.Version}
	}
	if _, err := s.db.Put(ctx, s.fmetaKey(b, path), mb, "application/json", 0, cond); err != nil {
		if errors.Is(err, ob.ErrConflict) {
			writeError(w, http.StatusConflict, "conflict", "the file was changed concurrently; retry")
			return
		}
		s.dbError(w, r, err)
		return
	}
	v, err := s.db.Put(ctx, s.fileKey(b, path), body, ct, 0, ob.Cond{})
	if err != nil {
		if !exists {
			// Don't leave metadata pointing at bytes that were never stored.
			s.db.Delete(context.WithoutCancel(ctx), s.fmetaKey(b, path), ob.Cond{})
		}
		s.dbError(w, r, err)
		return
	}
	m.Version = strconv.FormatUint(v, 10)
	code := http.StatusOK
	if !exists {
		code = http.StatusCreated
	}
	writeJSON(w, code, m)
}

func (s *Server) handleGetFile(w http.ResponseWriter, r *http.Request) {
	b, rule, ok := s.bucketReq(w, r)
	if !ok {
		return
	}
	path := r.PathValue("path")
	if err := checkPath(path); err != nil {
		writeError(w, http.StatusBadRequest, "bad_path", err.Error())
		return
	}
	public := rule.Read == Public
	if !public {
		// Private files: a key is needed; ?access_token= works for <img src>.
		p := requireKey(w, r)
		if p == nil {
			return
		}
		if !allow(rule.Read, p, pathOwner(path)) {
			writeError(w, http.StatusNotFound, "not_found", "not found")
			return
		}
	}
	it, err := s.db.Get(r.Context(), s.fileKey(b, path))
	if err != nil {
		s.dbError(w, r, err)
		return
	}
	tag := `"` + strconv.FormatUint(it.Version, 10) + `"`
	h := w.Header()
	h.Set("ETag", tag)
	// Uploaded content must never run as a page on the gateway's origin.
	h.Set("Content-Security-Policy", "sandbox; default-src 'none'; img-src 'self' data:; media-src 'self'; style-src 'unsafe-inline'")
	if public {
		h.Set("Cache-Control", "public, max-age=60")
	} else {
		h.Set("Cache-Control", "private, no-cache")
	}
	if r.URL.Query().Has("download") {
		name := path[strings.LastIndex(path, "/")+1:]
		cd := mime.FormatMediaType("attachment", map[string]string{"filename": name})
		if cd == "" {
			cd = "attachment"
		}
		h.Set("Content-Disposition", cd)
	}
	if inm := r.Header.Get("If-None-Match"); inm == tag {
		w.WriteHeader(http.StatusNotModified)
		return
	}
	ct := it.ContentType
	if ct == "" {
		ct = "application/octet-stream"
	}
	h.Set("Content-Type", ct)
	h.Set("Content-Length", strconv.Itoa(len(it.Value)))
	w.WriteHeader(http.StatusOK)
	if r.Method != http.MethodHead {
		w.Write(it.Value)
	}
}

func (s *Server) handleDeleteFile(w http.ResponseWriter, r *http.Request) {
	p := requireKey(w, r)
	if p == nil {
		return
	}
	b, rule, ok := s.bucketReq(w, r)
	if !ok {
		return
	}
	path := r.PathValue("path")
	if err := checkPath(path); err != nil {
		writeError(w, http.StatusBadRequest, "bad_path", err.Error())
		return
	}
	if !allow(rule.Delete, p, pathOwner(path)) {
		denied(w, p, rule.Delete)
		return
	}
	ctx := r.Context()
	if _, err := s.db.Get(ctx, s.fmetaKey(b, path)); err != nil {
		s.dbError(w, r, err)
		return
	}
	if err := s.db.Delete(ctx, s.fmetaKey(b, path), ob.Cond{}); err != nil {
		s.dbError(w, r, err)
		return
	}
	if err := s.db.Delete(ctx, s.fileKey(b, path), ob.Cond{}); err != nil && !errors.Is(err, ob.ErrNotFound) {
		s.dbError(w, r, err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

func (s *Server) handleListFiles(w http.ResponseWriter, r *http.Request) {
	b, rule, ok := s.bucketReq(w, r)
	if !ok {
		return
	}
	p := who(r)
	if rule.Read != Public {
		if p = requireKey(w, r); p == nil {
			return
		}
	}
	limit, after, ok := pageParams(w, r)
	if !ok {
		return
	}
	prefix := r.URL.Query().Get("prefix")
	if rule.Read == Owner && p.role != RoleService {
		// Users list only their own folder.
		if p.uid == "" {
			denied(w, p, Owner)
			return
		}
		own := p.uid + "/"
		if prefix == "" {
			prefix = own
		} else if !strings.HasPrefix(prefix, own) {
			writeError(w, http.StatusForbidden, "forbidden", "you may only list your own folder: "+own)
			return
		}
	} else if !allow(rule.Read, p, "") && rule.Read != Owner {
		denied(w, p, rule.Read)
		return
	}
	base := s.fmetaPrefix(b)
	cursor := ""
	if after != "" {
		cursor = base + after
	}
	items, next, err := s.db.Scan(r.Context(), base+prefix, cursor, limit)
	if err != nil {
		s.dbError(w, r, err)
		return
	}
	out := make([]fileMeta, 0, len(items))
	for _, it := range items {
		var m fileMeta
		if json.Unmarshal(it.Value, &m) == nil {
			out = append(out, m)
		}
	}
	writeJSON(w, http.StatusOK, map[string]any{"files": out, "next": strings.TrimPrefix(next, base)})
}
