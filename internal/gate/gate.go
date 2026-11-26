// Package gate is the OceanGate HTTP gateway: auth, access rules, document
// collections, file storage, realtime events and raw key-value access, on
// top of an OceanBase cluster.
package gate

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"oceangate/internal/ob"
	"oceangate/web"
)

type Config struct {
	DB     *ob.Client
	Secret string // HMAC key for tokens; at least 32 bytes
	Rules  *Rules
	// Prefix namespaces every key the gateway writes in OceanBase, so
	// several apps can share one cluster. Default "og/".
	Prefix      string
	CORSOrigins []string // allowed browser origins; "*" for any
	AccessTTL   time.Duration
	RefreshTTL  time.Duration
	MaxDocBytes int64 // largest JSON document; default 1 MB
	MaxFileSize int64 // largest stored file; default 16 MB (OceanBase's default value limit)
	// AuthRate is how many sign-in/sign-up attempts one client IP may make
	// per minute (default 30; negative disables).
	AuthRate int
	// TrustProxy takes the client IP from X-Forwarded-For (set it only
	// behind a proxy that sets that header).
	TrustProxy bool
	Log        *slog.Logger
	// PasswordIter is the PBKDF2 iteration count (default 600,000; tests lower it).
	PasswordIter int
}

type Server struct {
	cfg     Config
	db      *ob.Client
	sig     signer
	rules   *Rules
	mux     *http.ServeMux
	log     *slog.Logger
	users   *userCache
	limiter *rateLimiter
	hub     *hub
	stats   stats
	anyCORS bool
}

func New(cfg Config) (*Server, error) {
	if len(cfg.Secret) < 32 {
		return nil, errors.New("the JWT secret must be at least 32 characters (generate one with `oceangate secret`)")
	}
	if cfg.DB == nil {
		return nil, errors.New("no OceanBase client")
	}
	if cfg.Rules == nil {
		cfg.Rules = &Rules{}
		if err := cfg.Rules.prepare(); err != nil {
			return nil, err
		}
	}
	if cfg.Prefix == "" {
		cfg.Prefix = "og/"
	}
	if cfg.AccessTTL <= 0 {
		cfg.AccessTTL = time.Hour
	}
	if cfg.RefreshTTL <= 0 {
		cfg.RefreshTTL = 30 * 24 * time.Hour
	}
	if cfg.MaxDocBytes <= 0 {
		cfg.MaxDocBytes = 1 << 20
	}
	if cfg.MaxFileSize <= 0 {
		cfg.MaxFileSize = 16 << 20
	}
	if cfg.AuthRate == 0 {
		cfg.AuthRate = 30
	}
	if cfg.PasswordIter <= 0 {
		cfg.PasswordIter = 600_000
	}
	if cfg.Log == nil {
		cfg.Log = slog.Default()
	}
	s := &Server{
		cfg: cfg, db: cfg.DB, sig: signer{[]byte(cfg.Secret)}, rules: cfg.Rules,
		log: cfg.Log, users: newUserCache(), hub: newHub(),
		anyCORS: slices.Contains(cfg.CORSOrigins, "*"),
	}
	if cfg.AuthRate > 0 {
		s.limiter = newRateLimiter(cfg.AuthRate, time.Minute)
	}
	s.routes()
	return s, nil
}

// Close ends realtime streams.
func (s *Server) Close() { s.hub.close() }

func (s *Server) routes() {
	m := http.NewServeMux()
	m.HandleFunc("GET /{$}", s.handleRoot)
	m.HandleFunc("GET /health", func(w http.ResponseWriter, r *http.Request) {
		writeJSON(w, http.StatusOK, map[string]string{"status": "ok"})
	})
	m.HandleFunc("GET /ready", s.handleReady)
	m.HandleFunc("GET /metrics", s.service(s.handleMetrics))
	m.Handle("GET /sdk/", web.SDK())
	m.Handle("GET /admin/", web.Admin())
	m.HandleFunc("GET /admin", func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, "/admin/", http.StatusMovedPermanently)
	})

	// Auth.
	m.HandleFunc("POST /v1/auth/signup", s.limited(s.handleSignup))
	m.HandleFunc("POST /v1/auth/token", s.limited(s.handleToken))
	m.HandleFunc("POST /v1/auth/logout", s.handleLogout)
	m.HandleFunc("GET /v1/auth/user", s.handleGetUser)
	m.HandleFunc("PATCH /v1/auth/user", s.limited(s.handleUpdateUser))

	// Admin (service key).
	m.HandleFunc("GET /v1/admin/users", s.service(s.handleListUsers))
	m.HandleFunc("POST /v1/admin/users", s.service(s.handleAdminCreateUser))
	m.HandleFunc("GET /v1/admin/users/{id}", s.service(s.handleAdminGetUser))
	m.HandleFunc("DELETE /v1/admin/users/{id}", s.service(s.handleAdminDeleteUser))
	m.HandleFunc("POST /v1/admin/users/{id}/logout", s.service(s.handleAdminLogoutUser))
	m.HandleFunc("GET /v1/admin/config", s.service(s.handleConfig))

	// Documents.
	m.HandleFunc("POST /v1/collections/{c}", s.handleCreateDoc)
	m.HandleFunc("GET /v1/collections/{c}", s.handleListDocs)
	m.HandleFunc("GET /v1/collections/{c}/{id}", s.handleGetDoc)
	m.HandleFunc("PUT /v1/collections/{c}/{id}", s.handlePutDoc)
	m.HandleFunc("PATCH /v1/collections/{c}/{id}", s.handlePatchDoc)
	m.HandleFunc("DELETE /v1/collections/{c}/{id}", s.handleDeleteDoc)

	// Files.
	m.HandleFunc("GET /v1/storage/{bucket}", s.handleListFiles)
	m.HandleFunc("GET /v1/storage/{bucket}/{path...}", s.handleGetFile)
	m.HandleFunc("HEAD /v1/storage/{bucket}/{path...}", s.handleGetFile)
	m.HandleFunc("PUT /v1/storage/{bucket}/{path...}", s.handlePutFile)
	m.HandleFunc("POST /v1/storage/{bucket}/{path...}", s.handlePutFile)
	m.HandleFunc("DELETE /v1/storage/{bucket}/{path...}", s.handleDeleteFile)

	// Realtime.
	m.HandleFunc("GET /v1/realtime", s.handleRealtime)

	// Raw key-value (service key): the OceanBase API, namespaced.
	m.HandleFunc("GET /v1/kv/{key...}", s.service(s.handleKVGet))
	m.HandleFunc("PUT /v1/kv/{key...}", s.service(s.handleKVPut))
	m.HandleFunc("DELETE /v1/kv/{key...}", s.service(s.handleKVDelete))
	m.HandleFunc("GET /v1/scan", s.service(s.handleKVScan))
	m.HandleFunc("POST /v1/batch", s.service(s.handleKVBatch))
	m.HandleFunc("POST /v1/txn", s.service(s.handleKVTxn))
	s.mux = m
}

// ---- request plumbing ----

type ctxKey struct{}

// principal is who is making a request.
type principal struct {
	role  string // RoleAnon, RoleAuthenticated, RoleService, or "" (no key)
	uid   string
	email string
	gen   int   // session generation the token was issued under
	exp   int64 // token expiry (unix seconds); 0 = never
	err   error // why a presented token was rejected
}

func (s *Server) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	start := time.Now()
	sw := &statusWriter{ResponseWriter: w, code: http.StatusOK}
	defer func() {
		if v := recover(); v != nil {
			if v == http.ErrAbortHandler {
				panic(v)
			}
			s.log.Error("panic", "err", v, "path", r.URL.Path)
			if !sw.wrote {
				writeError(sw, http.StatusInternalServerError, "internal", "internal error")
			}
		}
		s.stats.observe(r.Pattern, sw.code)
		s.log.Info("request", "method", r.Method, "path", r.URL.Path, "status", sw.code,
			"ms", time.Since(start).Milliseconds(), "ip", s.clientIP(r))
	}()

	h := sw.Header()
	h.Set("X-Content-Type-Options", "nosniff")
	if s.cors(sw, r) {
		return
	}
	p := s.authenticate(r)
	r = r.WithContext(context.WithValue(r.Context(), ctxKey{}, p))
	s.mux.ServeHTTP(sw, r)
}

// cors sets CORS headers and answers preflights; true means handled.
func (s *Server) cors(w http.ResponseWriter, r *http.Request) bool {
	origin := r.Header.Get("Origin")
	if origin == "" || len(s.cfg.CORSOrigins) == 0 {
		return false
	}
	if !s.anyCORS && !slices.Contains(s.cfg.CORSOrigins, origin) {
		return false
	}
	h := w.Header()
	h.Set("Access-Control-Allow-Origin", origin)
	h.Add("Vary", "Origin")
	h.Set("Access-Control-Expose-Headers", "ETag, X-Version, Content-Length, Content-Type")
	if r.Method == http.MethodOptions && r.Header.Get("Access-Control-Request-Method") != "" {
		h.Set("Access-Control-Allow-Methods", "GET, HEAD, POST, PUT, PATCH, DELETE, OPTIONS")
		h.Set("Access-Control-Allow-Headers", "Authorization, apikey, Content-Type, If-Match, If-None-Match, X-Client-Info")
		h.Set("Access-Control-Max-Age", "86400")
		w.WriteHeader(http.StatusNoContent)
		return true
	}
	return false
}

// authenticate resolves the request's token. A bearer token takes
// precedence over the apikey header (clients send the anon key as apikey
// and the user's session as the bearer token). Query parameters are
// accepted for EventSource and <img> URLs, which cannot set headers.
func (s *Server) authenticate(r *http.Request) *principal {
	tok := ""
	if a := r.Header.Get("Authorization"); a != "" {
		if t, ok := strings.CutPrefix(a, "Bearer "); ok {
			tok = strings.TrimSpace(t)
		}
	}
	// A user's token (header or ?access_token=) outranks the anon key.
	q := r.URL.Query()
	if tok == "" {
		tok = q.Get("access_token")
	}
	if tok == "" {
		tok = r.Header.Get("apikey")
	}
	if tok == "" {
		tok = q.Get("apikey")
	}
	if tok == "" {
		return &principal{}
	}
	c, err := s.sig.verify(tok, time.Now())
	if err != nil {
		return &principal{err: err}
	}
	p := &principal{role: c.Role, uid: c.Sub, email: c.Email, gen: c.Gen, exp: c.Exp}
	if c.Role == RoleAuthenticated {
		// Tokens die with their user, or when the user signs out everywhere.
		if err := s.users.check(r.Context(), s, c.Sub, c.Gen); err != nil {
			return &principal{err: err}
		}
	}
	return p
}

// User verifies the request's bearer token as a signed-in user of this
// gateway and returns who it is. Other services embedding the gateway (the
// multi-project platform) use it to authenticate their own endpoints.
func (s *Server) User(r *http.Request) (id, email string, err error) {
	p := s.authenticate(r)
	if p.err != nil {
		return "", "", p.err
	}
	if p.role != RoleAuthenticated {
		return "", "", errors.New("sign in first")
	}
	return p.uid, p.email, nil
}

// ErrUnavailable reports that a token could not be checked because the
// database is unreachable.
var ErrUnavailable = errAuthUnavailable

// ErrExpired reports an expired token.
var ErrExpired = errExpired

func who(r *http.Request) *principal {
	if p, ok := r.Context().Value(ctxKey{}).(*principal); ok {
		return p
	}
	return &principal{}
}

// requireKey rejects requests with no valid key; it returns nil then.
func requireKey(w http.ResponseWriter, r *http.Request) *principal {
	p := who(r)
	if p.err != nil {
		if errors.Is(p.err, errAuthUnavailable) {
			// A database outage is not the client's fault: don't make SDKs
			// drop the session.
			w.Header().Set("Retry-After", "1")
			writeError(w, http.StatusServiceUnavailable, "unavailable", p.err.Error())
			return nil
		}
		code := "invalid_token"
		if errors.Is(p.err, errExpired) {
			code = "token_expired"
		}
		writeError(w, http.StatusUnauthorized, code, p.err.Error())
		return nil
	}
	if p.role == "" {
		writeError(w, http.StatusUnauthorized, "no_api_key", "send an API key in the apikey header or a bearer token")
		return nil
	}
	return p
}

func (s *Server) service(h http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		p := requireKey(w, r)
		if p == nil {
			return
		}
		if p.role != RoleService {
			writeError(w, http.StatusForbidden, "forbidden", "this endpoint needs the service key")
			return
		}
		h(w, r)
	}
}

func (s *Server) limited(h http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if s.limiter != nil && who(r).role != RoleService {
			if wait, ok := s.limiter.allow(s.clientIP(r)); !ok {
				w.Header().Set("Retry-After", strconv.Itoa(int(wait.Seconds())+1))
				writeError(w, http.StatusTooManyRequests, "rate_limited", "too many attempts; try again later")
				return
			}
		}
		h(w, r)
	}
}

func (s *Server) clientIP(r *http.Request) string {
	if s.cfg.TrustProxy {
		if xff := r.Header.Get("X-Forwarded-For"); xff != "" {
			// The last entry is the one our proxy added.
			parts := strings.Split(xff, ",")
			return strings.TrimSpace(parts[len(parts)-1])
		}
	}
	host, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		return r.RemoteAddr
	}
	return host
}

// ---- small handlers ----

func (s *Server) handleRoot(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, http.StatusOK, map[string]any{
		"name": "oceangate", "sdk": "/sdk/oceangate.js", "admin": "/admin/",
	})
}

func (s *Server) handleReady(w http.ResponseWriter, r *http.Request) {
	ctx, cancel := context.WithTimeout(r.Context(), 3*time.Second)
	defer cancel()
	if err := s.db.Ready(ctx); err != nil {
		// Unauthenticated endpoint: log the details, don't expose node addresses.
		s.log.Warn("not ready", "err", err)
		writeJSON(w, http.StatusServiceUnavailable, map[string]string{"status": "unavailable"})
		return
	}
	writeJSON(w, http.StatusOK, map[string]string{"status": "ready"})
}

func (s *Server) handleConfig(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, http.StatusOK, map[string]any{
		"collections": s.rules.Collections, "buckets": s.rules.Buckets,
		"default": s.rules.Default, "signup": s.rules.signupOpen(),
		"access_ttl_seconds": int(s.cfg.AccessTTL.Seconds()), "max_doc_bytes": s.cfg.MaxDocBytes,
		"max_file_bytes": s.cfg.MaxFileSize,
	})
}

// ---- metrics ----

type stats struct {
	mu   sync.Mutex
	reqs map[string]*atomic.Uint64 // "pattern\x00code"
}

func (st *stats) observe(pattern string, code int) {
	if pattern == "" {
		pattern = "unmatched"
	}
	k := pattern + "\x00" + strconv.Itoa(code)
	st.mu.Lock()
	if st.reqs == nil {
		st.reqs = map[string]*atomic.Uint64{}
	}
	c := st.reqs[k]
	if c == nil {
		c = new(atomic.Uint64)
		st.reqs[k] = c
	}
	st.mu.Unlock()
	c.Add(1)
}

func (s *Server) handleMetrics(w http.ResponseWriter, r *http.Request) {
	var b strings.Builder
	b.WriteString("# HELP oceangate_requests_total HTTP requests by route and status.\n# TYPE oceangate_requests_total counter\n")
	s.stats.mu.Lock()
	keys := make([]string, 0, len(s.stats.reqs))
	for k := range s.stats.reqs {
		keys = append(keys, k)
	}
	slices.Sort(keys)
	for _, k := range keys {
		pat, code, _ := strings.Cut(k, "\x00")
		fmt.Fprintf(&b, "oceangate_requests_total{route=%q,code=%q} %d\n", pat, code, s.stats.reqs[k].Load())
	}
	s.stats.mu.Unlock()
	fmt.Fprintf(&b, "# HELP oceangate_realtime_subscribers Open realtime streams.\n# TYPE oceangate_realtime_subscribers gauge\noceangate_realtime_subscribers %d\n", s.hub.count())
	w.Header().Set("Content-Type", "text/plain; version=0.0.4")
	io.WriteString(w, b.String())
}

// ---- responses ----

type statusWriter struct {
	http.ResponseWriter
	code  int
	wrote bool
}

func (w *statusWriter) WriteHeader(c int) {
	if !w.wrote {
		w.code, w.wrote = c, true
	}
	w.ResponseWriter.WriteHeader(c)
}

func (w *statusWriter) Write(b []byte) (int, error) {
	w.wrote = true
	return w.ResponseWriter.Write(b)
}

func (w *statusWriter) Flush() {
	if f, ok := w.ResponseWriter.(http.Flusher); ok {
		f.Flush()
	}
}

func (w *statusWriter) Unwrap() http.ResponseWriter { return w.ResponseWriter }

func writeJSON(w http.ResponseWriter, code int, v any) {
	b, err := json.Marshal(v)
	if err != nil {
		code, b = http.StatusInternalServerError, []byte(`{"error":"encoding response","code":"internal"}`)
	}
	b = append(b, '\n')
	h := w.Header()
	h.Set("Content-Type", "application/json")
	h.Set("Content-Length", strconv.Itoa(len(b)))
	h.Set("Cache-Control", "no-store")
	w.WriteHeader(code)
	w.Write(b)
}

func writeError(w http.ResponseWriter, code int, kind, msg string) {
	writeJSON(w, code, map[string]string{"error": msg, "code": kind})
}

// dbError reports an OceanBase failure without leaking internals.
func (s *Server) dbError(w http.ResponseWriter, r *http.Request, err error) {
	switch {
	case errors.Is(err, ob.ErrNotFound):
		writeError(w, http.StatusNotFound, "not_found", "not found")
	case errors.Is(err, ob.ErrConflict):
		writeError(w, http.StatusPreconditionFailed, "conflict", "the item was changed by someone else; reload and retry")
	case errors.Is(err, context.Canceled):
		// client went away
	default:
		s.log.Error("database error", "path", r.URL.Path, "err", err)
		writeError(w, http.StatusServiceUnavailable, "unavailable", "database unavailable; try again")
	}
}

// readJSON decodes a JSON body of at most limit bytes into v.
func readJSON(w http.ResponseWriter, r *http.Request, limit int64, v any) bool {
	dec := json.NewDecoder(http.MaxBytesReader(w, r.Body, limit))
	dec.UseNumber()
	if err := dec.Decode(v); err != nil {
		var mbe *http.MaxBytesError
		if errors.As(err, &mbe) {
			writeError(w, http.StatusRequestEntityTooLarge, "too_large", fmt.Sprintf("body exceeds %d bytes", limit))
		} else {
			writeError(w, http.StatusBadRequest, "bad_json", "invalid JSON body: "+err.Error())
		}
		return false
	}
	return true
}
