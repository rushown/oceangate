package platform

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"time"
	"unicode/utf8"

	"oceangate/internal/gate"
	"oceangate/internal/ob"
)

// Console API, used by the website at /. Every call but bootstrap needs a
// developer's access token (from /platform/v1/auth) as the bearer token.

type devKey struct{}

type developer struct{ id, email string }

func (p *Platform) dev(h http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		id, email, err := p.devs.User(r)
		switch {
		case errors.Is(err, gate.ErrUnavailable):
			writeError(w, http.StatusServiceUnavailable, "unavailable", err.Error())
			return
		case errors.Is(err, gate.ErrExpired):
			writeError(w, http.StatusUnauthorized, "token_expired", err.Error())
			return
		case err != nil:
			writeError(w, http.StatusUnauthorized, "invalid_token", "sign in to the console first")
			return
		}
		ctx := context.WithValue(r.Context(), devKey{}, developer{id, email})
		h(w, r.WithContext(ctx))
	}
}

func devFrom(r *http.Request) developer { return r.Context().Value(devKey{}).(developer) }

func (p *Platform) handleReady(w http.ResponseWriter, r *http.Request) {
	ctx, cancel := context.WithTimeout(r.Context(), 3*time.Second)
	defer cancel()
	if err := p.db.Ready(ctx); err != nil {
		p.log.Warn("not ready", "err", err)
		writeJSON(w, http.StatusServiceUnavailable, map[string]string{"status": "unavailable"})
		return
	}
	writeJSON(w, http.StatusOK, map[string]string{"status": "ready"})
}

// handleBootstrap tells the console where developer auth lives.
func (p *Platform) handleBootstrap(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, http.StatusOK, map[string]any{"auth_path": "/platform", "anon_key": p.anon, "max_projects": p.cfg.MaxProjects})
}

// projectView is what the console sees of a project.
type projectView struct {
	Ref        string          `json:"ref"`
	Name       string          `json:"name"`
	Path       string          `json:"path"` // API base path; prepend the gateway origin
	CreatedAt  time.Time       `json:"created_at"`
	UpdatedAt  time.Time       `json:"updated_at"`
	AnonKey    string          `json:"anon_key,omitempty"`
	ServiceKey string          `json:"service_key,omitempty"`
	Rules      json.RawMessage `json:"rules,omitempty"`
	CORS       []string        `json:"cors_origins,omitempty"`
}

func (p *Platform) view(rec *record, full bool) (projectView, error) {
	v := projectView{Ref: rec.Ref, Name: rec.Name, Path: "/p/" + rec.Ref, CreatedAt: rec.CreatedAt, UpdatedAt: rec.UpdatedAt}
	if full {
		secret, err := p.open(rec.SecretEnc)
		if err != nil {
			return v, err
		}
		v.AnonKey, v.ServiceKey = gate.APIKeys(secret)
		v.Rules, v.CORS = rec.Rules, rec.CORS
		if v.CORS == nil {
			v.CORS = []string{}
		}
	}
	return v, nil
}

// owned loads a project the calling developer owns. Someone else's project
// looks the same as a missing one.
func (p *Platform) owned(w http.ResponseWriter, r *http.Request) (*record, uint64, bool) {
	ref := r.PathValue("ref")
	if !refRE.MatchString(ref) {
		writeError(w, http.StatusNotFound, "not_found", "no such project")
		return nil, 0, false
	}
	rec, ver, err := p.load(r.Context(), ref)
	if err == nil && rec.Owner != devFrom(r).id {
		err = ob.ErrNotFound
	}
	if err != nil {
		p.dbError(w, r, err)
		return nil, 0, false
	}
	return rec, ver, true
}

func (p *Platform) handleListProjects(w http.ResponseWriter, r *http.Request) {
	d := devFrom(r)
	prefix := ownersKey + d.id + "/"
	items, _, err := p.db.Scan(r.Context(), prefix, "", 1000)
	if err != nil {
		p.dbError(w, r, err)
		return
	}
	out := []projectView{}
	for _, it := range items {
		rec, _, err := p.load(r.Context(), strings.TrimPrefix(it.Key, prefix))
		if errors.Is(err, ob.ErrNotFound) {
			continue // index entry left by an interrupted delete
		}
		if err != nil {
			p.dbError(w, r, err)
			return
		}
		if rec.Owner != d.id {
			continue
		}
		v, _ := p.view(rec, false)
		out = append(out, v)
	}
	writeJSON(w, http.StatusOK, map[string]any{"projects": out})
}

// defaultRules gives a new project something that works from a browser
// straight away: a private per-user collection and a public avatar bucket.
const defaultRules = `{
  "collections": {
    "todos": {"read": "owner", "write": "owner"}
  },
  "buckets": {
    "avatars": {"read": "public", "write": "owner"}
  },
  "signup": true
}`

func checkName(n string) (string, error) {
	n = strings.TrimSpace(n)
	if n == "" || utf8.RuneCountInString(n) > 64 {
		return "", errors.New("project names are 1-64 characters")
	}
	for _, r := range n {
		if r < 0x20 || r == 0x7f {
			return "", errors.New("project names may not contain control characters")
		}
	}
	return n, nil
}

// checkCORS validates allowed origins: "*" or scheme://host[:port].
func checkCORS(origins []string) ([]string, error) {
	out := []string{}
	for _, o := range origins {
		o = strings.TrimRight(strings.TrimSpace(o), "/")
		if o == "" || slices.Contains(out, o) {
			continue
		}
		if o != "*" {
			u, err := url.Parse(o)
			if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" || u.Path != "" || u.RawQuery != "" {
				return nil, fmt.Errorf("CORS origin %q: want * or a scheme://host[:port] origin", o)
			}
		}
		out = append(out, o)
	}
	if len(out) > 50 {
		return nil, errors.New("at most 50 CORS origins")
	}
	return out, nil
}

func (p *Platform) handleCreateProject(w http.ResponseWriter, r *http.Request) {
	d := devFrom(r)
	var req struct {
		Name  string          `json:"name"`
		Rules json.RawMessage `json:"rules"`
	}
	if !readJSON(w, r, &req) {
		return
	}
	name, err := checkName(req.Name)
	if err != nil {
		writeError(w, http.StatusBadRequest, "bad_name", err.Error())
		return
	}
	rules := json.RawMessage(defaultRules)
	if len(req.Rules) > 0 && string(req.Rules) != "null" {
		if _, err := gate.ParseRules(req.Rules); err != nil {
			writeError(w, http.StatusBadRequest, "bad_rules", err.Error())
			return
		}
		rules = req.Rules
	}
	ctx := r.Context()
	owned, _, err := p.db.Scan(ctx, ownersKey+d.id+"/", "", p.cfg.MaxProjects+1)
	if err != nil {
		p.dbError(w, r, err)
		return
	}
	if len(owned) >= p.cfg.MaxProjects {
		writeError(w, http.StatusForbidden, "project_limit", fmt.Sprintf("you can have at most %d projects; delete one first", p.cfg.MaxProjects))
		return
	}
	now := time.Now().UTC()
	rec := &record{Ref: newRef(), Name: name, Owner: d.id, SecretEnc: p.seal(newSecret()), Rules: rules,
		CORS: []string{"*"}, CreatedAt: now, UpdatedAt: now}
	// Index first: a crash then leaves a dangling index entry (skipped when
	// listing), never an unlisted project.
	if _, err := p.db.Put(ctx, ownersKey+d.id+"/"+rec.Ref, []byte(now.Format(time.RFC3339)), "text/plain", 0, ob.Cond{}); err != nil {
		p.dbError(w, r, err)
		return
	}
	if _, err := p.db.Put(ctx, projectsKey+rec.Ref, mustJSON(rec), "application/json", 0, ob.Cond{IfAbsent: true}); err != nil {
		p.db.Delete(context.WithoutCancel(ctx), ownersKey+d.id+"/"+rec.Ref, ob.Cond{})
		p.dbError(w, r, err)
		return
	}
	p.log.Info("project created", "project", rec.Ref, "developer", d.id)
	v, err := p.view(rec, true)
	if err != nil {
		p.dbError(w, r, err)
		return
	}
	writeJSON(w, http.StatusCreated, v)
}

func (p *Platform) handleGetProject(w http.ResponseWriter, r *http.Request) {
	rec, _, ok := p.owned(w, r)
	if !ok {
		return
	}
	v, err := p.view(rec, true)
	if err != nil {
		p.dbError(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, v)
}

// update applies fn to a project the developer owns, with compare-and-set.
func (p *Platform) update(w http.ResponseWriter, r *http.Request, fn func(*record) error) {
	for range 5 {
		rec, ver, ok := p.owned(w, r)
		if !ok {
			return
		}
		if err := fn(rec); err != nil {
			writeError(w, http.StatusBadRequest, "bad_request", err.Error())
			return
		}
		rec.UpdatedAt = time.Now().UTC()
		_, err := p.db.Put(r.Context(), projectsKey+rec.Ref, mustJSON(rec), "application/json", 0, ob.Cond{IfVersion: ver})
		if errors.Is(err, ob.ErrConflict) {
			continue
		}
		if err != nil {
			p.dbError(w, r, err)
			return
		}
		p.forget(rec.Ref) // apply at once on this instance
		v, err := p.view(rec, true)
		if err != nil {
			p.dbError(w, r, err)
			return
		}
		writeJSON(w, http.StatusOK, v)
		return
	}
	writeError(w, http.StatusConflict, "conflict", "the project was changed concurrently; retry")
}

func (p *Platform) handleUpdateProject(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Name  *string         `json:"name"`
		Rules json.RawMessage `json:"rules"`
		CORS  *[]string       `json:"cors_origins"`
	}
	if !readJSON(w, r, &req) {
		return
	}
	var name string
	var cors []string
	var err error
	if req.Name != nil {
		if name, err = checkName(*req.Name); err != nil {
			writeError(w, http.StatusBadRequest, "bad_name", err.Error())
			return
		}
	}
	if len(req.Rules) > 0 {
		if _, err := gate.ParseRules(req.Rules); err != nil {
			writeError(w, http.StatusBadRequest, "bad_rules", "rules: "+err.Error())
			return
		}
	}
	if req.CORS != nil {
		if cors, err = checkCORS(*req.CORS); err != nil {
			writeError(w, http.StatusBadRequest, "bad_cors", err.Error())
			return
		}
	}
	p.update(w, r, func(rec *record) error {
		if req.Name != nil {
			rec.Name = name
		}
		if len(req.Rules) > 0 {
			rec.Rules = req.Rules
		}
		if req.CORS != nil {
			rec.CORS = cors
		}
		return nil
	})
}

// handleRotateKeys gives the project a new secret: new anon and service
// keys, and every user session signed out.
func (p *Platform) handleRotateKeys(w http.ResponseWriter, r *http.Request) {
	p.update(w, r, func(rec *record) error {
		rec.SecretEnc = p.seal(newSecret())
		return nil
	})
}

func (p *Platform) handleDeleteProject(w http.ResponseWriter, r *http.Request) {
	rec, ver, ok := p.owned(w, r)
	if !ok {
		return
	}
	ctx := r.Context()
	if err := p.db.Delete(ctx, projectsKey+rec.Ref, ob.Cond{IfVersion: ver}); err != nil {
		p.dbError(w, r, err)
		return
	}
	p.db.Delete(ctx, ownersKey+rec.Owner+"/"+rec.Ref, ob.Cond{})
	p.forget(rec.Ref)
	p.log.Info("project deleted", "project", rec.Ref, "developer", rec.Owner)
	go p.purge(rec.Ref)
	w.WriteHeader(http.StatusNoContent)
}

// ---- responses ----

func writeJSON(w http.ResponseWriter, code int, v any) {
	b, err := json.Marshal(v)
	if err != nil {
		code, b = http.StatusInternalServerError, []byte(`{"error":"encoding response","code":"internal"}`)
	}
	h := w.Header()
	h.Set("Content-Type", "application/json")
	h.Set("Cache-Control", "no-store")
	w.WriteHeader(code)
	w.Write(append(b, '\n'))
}

func writeError(w http.ResponseWriter, code int, kind, msg string) {
	writeJSON(w, code, map[string]string{"error": msg, "code": kind})
}

func (p *Platform) dbError(w http.ResponseWriter, r *http.Request, err error) {
	switch {
	case errors.Is(err, ob.ErrNotFound):
		writeError(w, http.StatusNotFound, "not_found", "no such project")
	case errors.Is(err, ob.ErrConflict):
		writeError(w, http.StatusConflict, "conflict", "the project was changed concurrently; retry")
	case errors.Is(err, context.Canceled):
	default:
		p.log.Error("platform error", "path", r.URL.Path, "err", err)
		writeError(w, http.StatusServiceUnavailable, "unavailable", "database unavailable; try again")
	}
}

func readJSON(w http.ResponseWriter, r *http.Request, v any) bool {
	dec := json.NewDecoder(http.MaxBytesReader(w, r.Body, 256<<10))
	if err := dec.Decode(v); err != nil {
		writeError(w, http.StatusBadRequest, "bad_json", "invalid JSON body: "+err.Error())
		return false
	}
	return true
}
