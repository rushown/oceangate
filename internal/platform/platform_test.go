package platform

import (
	"bytes"
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"oceangate/internal/ob"
	"oceangate/internal/obtest"
)

const secret = "platform-test-secret-0123456789abcdef"

type tenv struct {
	t   *testing.T
	ob  *obtest.Fake
	pf  *Platform
	srv *httptest.Server
}

func newTEnv(t *testing.T) *tenv {
	f, obSrv := obtest.New(t)
	db, err := ob.New(ob.Options{URLs: []string{obSrv.URL}})
	if err != nil {
		t.Fatal(err)
	}
	pf, err := New(Config{DB: db, Secret: secret, PasswordIter: 10, AuthRate: -1, MaxProjects: 3,
		Log: slog.New(slog.NewTextHandler(io.Discard, nil))})
	if err != nil {
		t.Fatal(err)
	}
	srv := httptest.NewServer(pf)
	t.Cleanup(func() { pf.Close(); srv.Close() })
	return &tenv{t, f, pf, srv}
}

type res struct {
	code int
	body []byte
}

func (r res) m(t *testing.T) map[string]any {
	t.Helper()
	var m map[string]any
	if err := json.Unmarshal(r.body, &m); err != nil {
		t.Fatalf("decode %q: %v", r.body, err)
	}
	return m
}

func (e *tenv) do(method, path string, hdr map[string]string, body any) res {
	e.t.Helper()
	var rd io.Reader
	if body != nil {
		b, _ := json.Marshal(body)
		rd = bytes.NewReader(b)
	}
	req, _ := http.NewRequest(method, e.srv.URL+path, rd)
	for k, v := range hdr {
		req.Header.Set(k, v)
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		e.t.Fatal(err)
	}
	defer resp.Body.Close()
	b, _ := io.ReadAll(resp.Body)
	return res{resp.StatusCode, b}
}

func (e *tenv) want(r res, code int) res {
	e.t.Helper()
	if r.code != code {
		e.t.Fatalf("got %d want %d: %s", r.code, code, r.body)
	}
	return r
}

// developer signs up a console account and returns its bearer header.
func (e *tenv) developer(email string) map[string]string {
	boot := e.want(e.do("GET", "/api/bootstrap", nil, nil), 200).m(e.t)
	r := e.want(e.do("POST", "/platform/v1/auth/signup", map[string]string{"apikey": boot["anon_key"].(string)},
		map[string]string{"email": email, "password": "developer pw"}), 200).m(e.t)
	return map[string]string{"Authorization": "Bearer " + r["access_token"].(string)}
}

func (e *tenv) create(dev map[string]string, name string) map[string]any {
	return e.want(e.do("POST", "/api/projects", dev, map[string]any{"name": name}), 201).m(e.t)
}

func TestProjectLifecycle(t *testing.T) {
	e := newTEnv(t)
	dev := e.developer("dev@example.com")
	e.want(e.do("GET", "/api/projects", nil, nil), 401)

	p := e.create(dev, "Todo app")
	ref, anon, service := p["ref"].(string), p["anon_key"].(string), p["service_key"].(string)
	if !refRE.MatchString(ref) || p["path"] != "/p/"+ref || anon == "" || service == "" {
		t.Fatalf("project = %v", p)
	}
	l := e.want(e.do("GET", "/api/projects", dev, nil), 200).m(t)
	if ps := l["projects"].([]any); len(ps) != 1 || ps[0].(map[string]any)["service_key"] != nil {
		t.Errorf("list = %v (must not include keys)", l)
	}

	// The project API works with its keys and the default rules.
	base := "/p/" + ref
	key := map[string]string{"apikey": anon}
	u := e.want(e.do("POST", base+"/v1/auth/signup", key, map[string]string{"email": "user@example.com", "password": "user password"}), 200).m(t)
	userAuth := map[string]string{"apikey": anon, "Authorization": "Bearer " + u["access_token"].(string)}
	e.want(e.do("POST", base+"/v1/collections/todos", userAuth, map[string]any{"title": "x"}), 201)
	e.want(e.do("GET", base+"/v1/collections/secret", userAuth, nil), 403)
	e.want(e.do("GET", base+"/v1/admin/config", map[string]string{"apikey": service}, nil), 200)
	if ks := e.ob.Keys("p/" + ref + "/"); len(ks) == 0 {
		t.Error("project data not under its namespace")
	}
	if ks := e.ob.Keys("og/"); len(ks) != 0 {
		t.Errorf("data leaked outside namespaces: %v", ks)
	}

	// Rules edits apply immediately.
	e.want(e.do("PATCH", "/api/projects/"+ref, dev, map[string]any{"rules": map[string]any{
		"collections": map[string]any{"secret": map[string]string{"read": "authenticated", "write": "authenticated"}}}}), 200)
	e.want(e.do("GET", base+"/v1/collections/secret", userAuth, nil), 200)
	e.want(e.do("GET", base+"/v1/collections/todos", userAuth, nil), 403)
	e.want(e.do("PATCH", "/api/projects/"+ref, dev, map[string]any{"rules": map[string]any{"colections": map[string]any{}}}), 400)
	e.want(e.do("PATCH", "/api/projects/"+ref, dev, map[string]any{"rules": map[string]any{
		"collections": map[string]any{"x": map[string]string{"read": "everyone"}}}}), 400)
	e.want(e.do("PATCH", "/api/projects/"+ref, dev, map[string]any{"cors_origins": []string{"javascript:alert(1)"}}), 400)
	e.want(e.do("PATCH", "/api/projects/"+ref, dev, map[string]any{"cors_origins": []string{"https://app.example.com/"}}), 200)

	// Rotating keys revokes old keys and user sessions.
	r := e.want(e.do("POST", "/api/projects/"+ref+"/rotate-keys", dev, nil), 200).m(t)
	if r["anon_key"] == anon || r["service_key"] == service {
		t.Error("keys unchanged")
	}
	e.want(e.do("GET", base+"/v1/admin/config", map[string]string{"apikey": service}, nil), 401)
	e.want(e.do("GET", base+"/v1/auth/user", userAuth, nil), 401)
	e.want(e.do("GET", base+"/v1/admin/config", map[string]string{"apikey": r["service_key"].(string)}, nil), 200)

	// Delete: API gone, data purged.
	e.want(e.do("DELETE", "/api/projects/"+ref, dev, nil), 204)
	e.want(e.do("GET", base+"/v1/admin/config", map[string]string{"apikey": r["service_key"].(string)}, nil), 404)
	deadline := time.Now().Add(3 * time.Second)
	for len(e.ob.Keys("p/"+ref+"/")) > 0 && time.Now().Before(deadline) {
		time.Sleep(20 * time.Millisecond)
	}
	if ks := e.ob.Keys("p/" + ref + "/"); len(ks) != 0 {
		t.Errorf("not purged: %v", ks)
	}
	if ps := e.want(e.do("GET", "/api/projects", dev, nil), 200).m(t)["projects"].([]any); len(ps) != 0 {
		t.Errorf("deleted project still listed: %v", ps)
	}
}

func TestIsolation(t *testing.T) {
	e := newTEnv(t)
	alice, bob := e.developer("alice@example.com"), e.developer("bob@example.com")
	pa, pb := e.create(alice, "A"), e.create(bob, "B")
	refA, refB := pa["ref"].(string), pb["ref"].(string)

	// Developers can't see or change each other's projects.
	e.want(e.do("GET", "/api/projects/"+refA, bob, nil), 404)
	e.want(e.do("PATCH", "/api/projects/"+refA, bob, map[string]any{"name": "pwned"}), 404)
	e.want(e.do("DELETE", "/api/projects/"+refA, bob, nil), 404)
	e.want(e.do("POST", "/api/projects/"+refA+"/rotate-keys", bob, nil), 404)

	// Keys and sessions from one project are worthless in another.
	e.want(e.do("GET", "/p/"+refB+"/v1/admin/config", map[string]string{"apikey": pa["service_key"].(string)}, nil), 401)
	u := e.want(e.do("POST", "/p/"+refA+"/v1/auth/signup", map[string]string{"apikey": pa["anon_key"].(string)},
		map[string]string{"email": "u@example.com", "password": "user password"}), 200).m(t)
	e.want(e.do("GET", "/p/"+refB+"/v1/auth/user", map[string]string{"apikey": pb["anon_key"].(string), "Authorization": "Bearer " + u["access_token"].(string)}, nil), 401)
	// The same email can sign up in both projects: separate user tables.
	e.want(e.do("POST", "/p/"+refB+"/v1/auth/signup", map[string]string{"apikey": pb["anon_key"].(string)},
		map[string]string{"email": "u@example.com", "password": "user password"}), 200)

	// A project service key can't reach the console API or developer data.
	e.want(e.do("GET", "/api/projects", map[string]string{"Authorization": "Bearer " + pa["service_key"].(string)}, nil), 401)
	// Developer tokens are not project tokens either.
	e.want(e.do("GET", "/p/"+refA+"/v1/auth/user", map[string]string{"apikey": pa["anon_key"].(string), "Authorization": alice["Authorization"]}, nil), 401)
	// The developer gateway's own data endpoints are service-only.
	e.want(e.do("GET", "/platform/v1/admin/users", alice, nil), 403)

	// Project secrets are encrypted at rest.
	rec, _, err := e.pf.load(t.Context(), refA)
	if err != nil {
		t.Fatal(err)
	}
	raw, _ := json.Marshal(rec)
	sec, _ := e.pf.open(rec.SecretEnc)
	if strings.Contains(string(raw), sec) {
		t.Error("project secret stored in plain text")
	}
}

func TestLimitsAndValidation(t *testing.T) {
	e := newTEnv(t)
	dev := e.developer("dev@example.com")
	e.want(e.do("POST", "/api/projects", dev, map[string]any{"name": "  "}), 400)
	e.want(e.do("POST", "/api/projects", dev, map[string]any{"name": "x", "rules": map[string]any{"buckets": map[string]any{"a/b": map[string]any{}}}}), 400)
	for i := range 3 {
		e.create(dev, "p"+string(rune('a'+i)))
	}
	e.want(e.do("POST", "/api/projects", dev, map[string]any{"name": "one too many"}), 403)

	e.want(e.do("GET", "/p/notarealref/v1/admin/config", nil, nil), 404)
	e.want(e.do("GET", "/p/aaaaaaaaaaaaaaaa/health", nil, nil), 404)
	r := e.do("GET", "/", nil, nil)
	if r.code != 200 || !bytes.Contains(r.body, []byte("OceanGate Console")) {
		t.Errorf("console: %d", r.code)
	}
	e.want(e.do("GET", "/sdk/oceangate.js", nil, nil), 200)
	e.want(e.do("GET", "/ready", nil, nil), 200)
}

func TestProjectChangesSeenByOtherInstances(t *testing.T) {
	f, obSrv := obtest.New(t)
	_ = f
	mk := func() (*Platform, *httptest.Server) {
		db, _ := ob.New(ob.Options{URLs: []string{obSrv.URL}})
		pf, err := New(Config{DB: db, Secret: secret, PasswordIter: 10, AuthRate: -1, RefreshEvery: 50 * time.Millisecond,
			Log: slog.New(slog.NewTextHandler(io.Discard, nil))})
		if err != nil {
			t.Fatal(err)
		}
		s := httptest.NewServer(pf)
		t.Cleanup(func() { pf.Close(); s.Close() })
		return pf, s
	}
	_, s1 := mk()
	_, s2 := mk()
	e1 := &tenv{t: t, srv: s1}
	e2 := &tenv{t: t, srv: s2}
	dev := e1.developer("dev@example.com")
	p := e1.create(dev, "shared")
	ref := p["ref"].(string)
	svc := map[string]string{"apikey": p["service_key"].(string)}
	e2.want(e2.do("GET", "/p/"+ref+"/v1/admin/config", svc, nil), 200)
	r := e1.want(e1.do("POST", "/api/projects/"+ref+"/rotate-keys", dev, nil), 200).m(t)
	time.Sleep(80 * time.Millisecond)
	e2.want(e2.do("GET", "/p/"+ref+"/v1/admin/config", svc, nil), 401)
	e2.want(e2.do("GET", "/p/"+ref+"/v1/admin/config", map[string]string{"apikey": r["service_key"].(string)}, nil), 200)
}
