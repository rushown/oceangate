// Package platform runs many OceanGate projects on one gateway, with a
// developer console to create them.
//
// Developers sign up on the console (their accounts are users of a built-in
// gateway mounted at /platform). Each project they create gets:
//
//   - its own API at /p/<ref>/ (the full OceanGate API: auth, collections,
//     storage, realtime, kv),
//   - its own secret, so its own anon and service keys and its own users,
//   - its own access rules and CORS origins,
//   - its own namespace in OceanBase: p/<ref>/...
//
// OceanBase layout:
//
//	platform/devs/...               developer accounts (a gateway prefix)
//	platform/projects/<ref>         project record (JSON; secret encrypted)
//	platform/owners/<dev>/<ref>     index of a developer's projects
//	p/<ref>/...                     the project's data
package platform

import (
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base32"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"regexp"
	"strings"
	"sync"
	"time"

	"oceangate/internal/gate"
	"oceangate/internal/ob"
	"oceangate/web"
)

type Config struct {
	DB     *ob.Client
	Secret string // root secret: encrypts project secrets, signs developer sessions
	Log    *slog.Logger
	// MaxProjects is how many projects one developer may own (default 10).
	MaxProjects int
	// Settings shared by every project's gateway.
	AccessTTL, RefreshTTL time.Duration
	AuthRate              int
	TrustProxy            bool
	MaxDocBytes           int64
	MaxFileSize           int64
	PasswordIter          int // tests lower it
	// Signup lets anyone create a developer account (default true).
	Signup *bool
	// RefreshEvery is how often a cached project is re-read, so changes made
	// through other gateway instances apply (default 5s).
	RefreshEvery time.Duration
}

type Platform struct {
	cfg  Config
	db   *ob.Client
	log  *slog.Logger
	devs *gate.Server // developer accounts, mounted at /platform
	anon string       // the developer gateway's anon key (public)
	aead cipher.AEAD
	mux  *http.ServeMux

	mu       sync.Mutex
	projects map[string]*entry
}

type entry struct {
	mu      sync.Mutex
	srv     *gate.Server
	ver     uint64
	checked time.Time
	gone    bool
}

const (
	projectsKey = "platform/projects/"
	ownersKey   = "platform/owners/"
	devPrefix   = "platform/devs/"
)

func dataPrefix(ref string) string { return "p/" + ref + "/" }

// derive returns a purpose-specific key from the root secret.
func derive(secret, purpose string) []byte {
	m := hmac.New(sha256.New, []byte(secret))
	m.Write([]byte("oceangate-platform/" + purpose))
	return m.Sum(nil)
}

func New(cfg Config) (*Platform, error) {
	if len(cfg.Secret) < 32 {
		return nil, errors.New("the secret must be at least 32 characters (generate one with `oceangate secret`)")
	}
	if cfg.DB == nil {
		return nil, errors.New("no OceanBase client")
	}
	if cfg.Log == nil {
		cfg.Log = slog.Default()
	}
	if cfg.MaxProjects <= 0 {
		cfg.MaxProjects = 10
	}
	if cfg.RefreshEvery <= 0 {
		cfg.RefreshEvery = 5 * time.Second
	}
	block, err := aes.NewCipher(derive(cfg.Secret, "project-secrets"))
	if err != nil {
		return nil, err
	}
	aead, _ := cipher.NewGCM(block)

	devRules := &gate.Rules{Signup: cfg.Signup}
	if devRules, err = gate.ParseRules(mustJSON(devRules)); err != nil {
		return nil, err
	}
	devSecret := base64.RawURLEncoding.EncodeToString(derive(cfg.Secret, "developers"))
	devs, err := gate.New(cfg.gateConfig(devSecret, devPrefix, devRules, nil, cfg.Log.With("project", "platform")))
	if err != nil {
		return nil, err
	}
	anon, _ := gate.APIKeys(devSecret)
	p := &Platform{cfg: cfg, db: cfg.DB, log: cfg.Log, devs: devs, anon: anon, aead: aead, projects: map[string]*entry{}}
	p.routes()
	return p, nil
}

func (c Config) gateConfig(secret, prefix string, rules *gate.Rules, cors []string, log *slog.Logger) gate.Config {
	return gate.Config{
		DB: c.DB, Secret: secret, Rules: rules, Prefix: prefix, CORSOrigins: cors,
		AccessTTL: c.AccessTTL, RefreshTTL: c.RefreshTTL, AuthRate: c.AuthRate, TrustProxy: c.TrustProxy,
		MaxDocBytes: c.MaxDocBytes, MaxFileSize: c.MaxFileSize, PasswordIter: c.PasswordIter, Log: log,
	}
}

func mustJSON(v any) []byte {
	b, err := json.Marshal(v)
	if err != nil {
		panic(err)
	}
	return b
}

// Close ends every project's realtime streams.
func (p *Platform) Close() {
	p.devs.Close()
	p.mu.Lock()
	defer p.mu.Unlock()
	for _, e := range p.projects {
		if e.srv != nil {
			e.srv.Close()
		}
	}
}

func (p *Platform) routes() {
	m := http.NewServeMux()
	m.Handle("GET /", web.Console())
	m.Handle("GET /sdk/", web.SDK())
	m.HandleFunc("GET /health", func(w http.ResponseWriter, r *http.Request) {
		writeJSON(w, http.StatusOK, map[string]string{"status": "ok"})
	})
	m.HandleFunc("GET /ready", p.handleReady)

	m.HandleFunc("GET /api/bootstrap", p.handleBootstrap)
	m.HandleFunc("GET /api/projects", p.dev(p.handleListProjects))
	m.HandleFunc("POST /api/projects", p.dev(p.handleCreateProject))
	m.HandleFunc("GET /api/projects/{ref}", p.dev(p.handleGetProject))
	m.HandleFunc("PATCH /api/projects/{ref}", p.dev(p.handleUpdateProject))
	m.HandleFunc("DELETE /api/projects/{ref}", p.dev(p.handleDeleteProject))
	m.HandleFunc("POST /api/projects/{ref}/rotate-keys", p.dev(p.handleRotateKeys))
	p.mux = m
}

var refRE = regexp.MustCompile(`^[a-z0-9]{16}$`)

func (p *Platform) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if strings.HasPrefix(r.URL.Path, "/platform/") {
		http.StripPrefix("/platform", p.devs).ServeHTTP(w, r) // developer accounts
		return
	}
	if rest, ok := strings.CutPrefix(r.URL.Path, "/p/"); ok {
		ref, _, _ := strings.Cut(rest, "/")
		if !refRE.MatchString(ref) {
			writeError(w, http.StatusNotFound, "no_project", "no such project")
			return
		}
		if rest == ref { // /p/<ref> → /p/<ref>/
			http.Redirect(w, r, "/p/"+ref+"/", http.StatusMovedPermanently)
			return
		}
		srv, err := p.project(r.Context(), ref)
		if errors.Is(err, ob.ErrNotFound) {
			writeError(w, http.StatusNotFound, "no_project", "no such project")
			return
		}
		if err != nil {
			p.log.Error("loading project", "project", ref, "err", err)
			writeError(w, http.StatusServiceUnavailable, "unavailable", "database unavailable; try again")
			return
		}
		http.StripPrefix("/p/"+ref, srv).ServeHTTP(w, r)
		return
	}
	defer func() {
		if v := recover(); v != nil {
			if v == http.ErrAbortHandler {
				panic(v)
			}
			p.log.Error("panic", "err", v, "path", r.URL.Path)
			writeError(w, http.StatusInternalServerError, "internal", "internal error")
		}
	}()
	w.Header().Set("X-Content-Type-Options", "nosniff")
	p.mux.ServeHTTP(w, r)
}

// ---- projects ----

type record struct {
	Ref       string          `json:"ref"`
	Name      string          `json:"name"`
	Owner     string          `json:"owner"`
	SecretEnc string          `json:"secret_enc"`
	Rules     json.RawMessage `json:"rules"`
	CORS      []string        `json:"cors_origins"`
	CreatedAt time.Time       `json:"created_at"`
	UpdatedAt time.Time       `json:"updated_at"`
}

func (p *Platform) seal(secret string) string {
	nonce := make([]byte, p.aead.NonceSize())
	rand.Read(nonce)
	return base64.RawStdEncoding.EncodeToString(p.aead.Seal(nonce, nonce, []byte(secret), nil))
}

func (p *Platform) open(enc string) (string, error) {
	b, err := base64.RawStdEncoding.DecodeString(enc)
	if err != nil || len(b) < p.aead.NonceSize() {
		return "", errors.New("corrupt project secret")
	}
	n := p.aead.NonceSize()
	out, err := p.aead.Open(nil, b[:n], b[n:], nil)
	if err != nil {
		return "", errors.New("cannot decrypt project secret (was OCEANGATE_SECRET changed?)")
	}
	return string(out), nil
}

func newSecret() string {
	b := make([]byte, 32)
	rand.Read(b)
	return base64.RawURLEncoding.EncodeToString(b)
}

var refEnc = base32.NewEncoding("abcdefghijklmnopqrstuvwxyz234567").WithPadding(base32.NoPadding)

func newRef() string {
	b := make([]byte, 10)
	rand.Read(b)
	return refEnc.EncodeToString(b) // 16 chars
}

func (p *Platform) load(ctx context.Context, ref string) (*record, uint64, error) {
	it, err := p.db.Get(ctx, projectsKey+ref)
	if err != nil {
		return nil, 0, err
	}
	var rec record
	if err := json.Unmarshal(it.Value, &rec); err != nil {
		return nil, 0, fmt.Errorf("corrupt project %s: %w", ref, err)
	}
	return &rec, it.Version, nil
}

// build makes the gateway for a project record.
func (p *Platform) build(rec *record) (*gate.Server, error) {
	secret, err := p.open(rec.SecretEnc)
	if err != nil {
		return nil, err
	}
	rules, err := gate.ParseRules(rec.Rules)
	if err != nil {
		return nil, fmt.Errorf("project %s rules: %w", rec.Ref, err)
	}
	return gate.New(p.cfg.gateConfig(secret, dataPrefix(rec.Ref), rules, rec.CORS, p.log.With("project", rec.Ref)))
}

// project returns the live gateway for ref, re-reading its record every
// RefreshEvery so edits made on other instances apply.
func (p *Platform) project(ctx context.Context, ref string) (*gate.Server, error) {
	p.mu.Lock()
	e := p.projects[ref]
	if e == nil {
		if len(p.projects) > 50_000 { // bound memory under ref scanning
			for k, old := range p.projects {
				if old.srv == nil {
					delete(p.projects, k)
				}
			}
		}
		e = &entry{}
		p.projects[ref] = e
	}
	p.mu.Unlock()

	e.mu.Lock()
	defer e.mu.Unlock()
	if time.Since(e.checked) < p.cfg.RefreshEvery {
		if e.gone {
			return nil, ob.ErrNotFound
		}
		if e.srv != nil {
			return e.srv, nil
		}
	}
	rec, ver, err := p.load(ctx, ref)
	switch {
	case errors.Is(err, ob.ErrNotFound):
		if e.srv != nil {
			e.srv.Close()
			e.srv = nil
		}
		e.gone, e.checked = true, time.Now()
		return nil, err
	case err != nil:
		if e.srv != nil {
			return e.srv, nil // database hiccup: keep serving what we have
		}
		return nil, err
	}
	e.gone, e.checked = false, time.Now()
	if e.srv != nil && e.ver == ver {
		return e.srv, nil
	}
	srv, err := p.build(rec)
	if err != nil {
		return nil, err
	}
	if e.srv != nil {
		e.srv.Close() // realtime clients reconnect to the new config
	}
	e.srv, e.ver = srv, ver
	return srv, nil
}

// forget drops a cached project so the next request re-reads it.
func (p *Platform) forget(ref string) {
	p.mu.Lock()
	e := p.projects[ref]
	delete(p.projects, ref)
	p.mu.Unlock()
	if e != nil {
		e.mu.Lock()
		if e.srv != nil {
			e.srv.Close()
		}
		e.mu.Unlock()
	}
}

// purge deletes every key of a deleted project, in the background.
func (p *Platform) purge(ref string) {
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Minute)
	defer cancel()
	prefix := dataPrefix(ref)
	n := 0
	for {
		items, _, err := p.db.Scan(ctx, prefix, "", 500)
		if err != nil {
			p.log.Error("purging project data", "project", ref, "deleted", n, "err", err)
			return
		}
		if len(items) == 0 {
			break
		}
		ops := make([]map[string]string, len(items))
		for i, it := range items {
			ops[i] = map[string]string{"op": "delete", "key": it.Key}
		}
		resp, err := p.db.Do(ctx, http.MethodPost, "/v1/batch", mustJSON(map[string]any{"ops": ops}), http.Header{"Content-Type": {"application/json"}})
		if err != nil {
			p.log.Error("purging project data", "project", ref, "deleted", n, "err", err)
			return
		}
		resp.Body.Close()
		if resp.StatusCode != http.StatusOK {
			p.log.Error("purging project data", "project", ref, "deleted", n, "status", resp.StatusCode)
			return
		}
		n += len(items)
	}
	p.log.Info("project data purged", "project", ref, "keys", n)
}
