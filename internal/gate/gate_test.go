package gate

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"oceangate/internal/ob"
	"oceangate/internal/obtest"
)

const testSecret = "0123456789abcdef0123456789abcdef-test"

type env struct {
	t       *testing.T
	ob      *obtest.Fake
	gw      *Server
	srv     *httptest.Server
	anon    string
	service string
}

func newEnv(t *testing.T, rulesJSON string) *env {
	t.Helper()
	f, obSrv := obtest.New(t)
	db, err := ob.New(ob.Options{URLs: []string{obSrv.URL}})
	if err != nil {
		t.Fatal(err)
	}
	rules := &Rules{}
	if rulesJSON != "" {
		if err := json.Unmarshal([]byte(rulesJSON), rules); err != nil {
			t.Fatal(err)
		}
	}
	if err := rules.prepare(); err != nil {
		t.Fatal(err)
	}
	gw, err := New(Config{
		DB: db, Secret: testSecret, Rules: rules, PasswordIter: 10, AuthRate: -1,
		Log: slog.New(slog.NewTextHandler(io.Discard, nil)),
	})
	if err != nil {
		t.Fatal(err)
	}
	srv := httptest.NewServer(gw)
	t.Cleanup(func() { gw.Close(); srv.Close() })
	anon, service := APIKeys(testSecret)
	return &env{t: t, ob: f, gw: gw, srv: srv, anon: anon, service: service}
}

type resp struct {
	code int
	h    http.Header
	body []byte
}

func (r resp) json(t *testing.T) map[string]any {
	t.Helper()
	var m map[string]any
	if err := json.Unmarshal(r.body, &m); err != nil {
		t.Fatalf("decoding %q: %v", r.body, err)
	}
	return m
}

// do sends a request with the anon key as apikey and tok (if any) as the
// bearer token.
func (e *env) do(method, path, tok string, body any, hdr ...string) resp {
	e.t.Helper()
	var rd io.Reader
	switch b := body.(type) {
	case nil:
	case string:
		rd = strings.NewReader(b)
	case []byte:
		rd = bytes.NewReader(b)
	default:
		j, _ := json.Marshal(b)
		rd = bytes.NewReader(j)
	}
	req, _ := http.NewRequest(method, e.srv.URL+path, rd)
	req.Header.Set("apikey", e.anon)
	if tok != "" {
		req.Header.Set("Authorization", "Bearer "+tok)
	}
	for i := 0; i+1 < len(hdr); i += 2 {
		req.Header.Set(hdr[i], hdr[i+1])
	}
	res, err := http.DefaultClient.Do(req)
	if err != nil {
		e.t.Fatal(err)
	}
	defer res.Body.Close()
	b, _ := io.ReadAll(res.Body)
	return resp{res.StatusCode, res.Header, b}
}

func (e *env) expect(r resp, code int) resp {
	e.t.Helper()
	if r.code != code {
		e.t.Fatalf("got %d, want %d: %s", r.code, code, r.body)
	}
	return r
}

type sess struct {
	Access  string `json:"access_token"`
	Refresh string `json:"refresh_token"`
	User    struct {
		ID string `json:"id"`
	} `json:"user"`
}

func (e *env) signup(email string) sess {
	e.t.Helper()
	r := e.expect(e.do("POST", "/v1/auth/signup", "", map[string]string{"email": email, "password": "correct horse"}), 200)
	var s sess
	json.Unmarshal(r.body, &s)
	return s
}

// ---- auth ----

func TestAuthFlow(t *testing.T) {
	e := newEnv(t, "")
	s := e.signup("Ada@Example.com")
	if s.Access == "" || s.Refresh == "" || s.User.ID == "" {
		t.Fatalf("incomplete session %+v", s)
	}
	e.expect(e.do("POST", "/v1/auth/signup", "", map[string]string{"email": "ada@example.com", "password": "another one"}), 409)
	e.expect(e.do("POST", "/v1/auth/signup", "", map[string]string{"email": "nope", "password": "another one"}), 400)
	e.expect(e.do("POST", "/v1/auth/signup", "", map[string]string{"email": "b@example.com", "password": "short"}), 400)

	// Wrong password and unknown user look the same.
	bad := e.expect(e.do("POST", "/v1/auth/token", "", map[string]string{"grant_type": "password", "email": "ada@example.com", "password": "wrong password"}), 400)
	unk := e.expect(e.do("POST", "/v1/auth/token", "", map[string]string{"grant_type": "password", "email": "who@example.com", "password": "wrong password"}), 400)
	if !bytes.Equal(bad.body, unk.body) {
		t.Errorf("responses differ: %s vs %s", bad.body, unk.body)
	}
	r := e.expect(e.do("POST", "/v1/auth/token", "", map[string]string{"grant_type": "password", "email": "ada@example.com", "password": "correct horse"}), 200)
	var s2 sess
	json.Unmarshal(r.body, &s2)

	u := e.expect(e.do("GET", "/v1/auth/user", s2.Access, nil), 200).json(t)
	if u["email"] != "ada@example.com" || u["password_hash"] != nil {
		t.Errorf("user = %v", u)
	}

	// Refresh tokens rotate: the second use fails.
	e.expect(e.do("POST", "/v1/auth/token", "", map[string]string{"grant_type": "refresh_token", "refresh_token": s2.Refresh}), 200)
	e.expect(e.do("POST", "/v1/auth/token", "", map[string]string{"grant_type": "refresh_token", "refresh_token": s2.Refresh}), 401)

	// Changing the password needs the current one and revokes other sessions.
	e.expect(e.do("PATCH", "/v1/auth/user", s.Access, map[string]any{"password": "new password!", "current_password": "nope"}), 400)
	r = e.expect(e.do("PATCH", "/v1/auth/user", s.Access, map[string]any{"password": "new password!", "current_password": "correct horse"}), 200)
	var upd struct{ Session sess }
	json.Unmarshal(r.body, &upd)
	e.expect(e.do("GET", "/v1/auth/user", s2.Access, nil), 401)
	e.expect(e.do("GET", "/v1/auth/user", upd.Session.Access, nil), 200)
	e.expect(e.do("POST", "/v1/auth/token", "", map[string]string{"grant_type": "refresh_token", "refresh_token": s.Refresh}), 401)

	// Global sign-out revokes the access token too.
	e.expect(e.do("POST", "/v1/auth/logout", upd.Session.Access, map[string]string{"scope": "global"}), 204)
	e.expect(e.do("GET", "/v1/auth/user", upd.Session.Access, nil), 401)
}

func TestTokens(t *testing.T) {
	e := newEnv(t, "")
	s := e.signup("a@example.com")
	parts := strings.Split(s.Access, ".")
	// Tampered payload.
	forged := parts[0] + "." + b64.EncodeToString([]byte(`{"sub":"x","role":"service_role","iss":"oceangate","iat":1}`)) + "." + parts[2]
	if r := e.do("GET", "/v1/admin/users", forged, nil); r.code != 401 {
		t.Errorf("forged token: %d", r.code)
	}
	// alg none.
	none := b64.EncodeToString([]byte(`{"alg":"none","typ":"JWT"}`)) + "." + parts[1] + "."
	if r := e.do("GET", "/v1/auth/user", none, nil); r.code != 401 {
		t.Errorf("alg none: %d", r.code)
	}
	// Expired.
	exp := e.gw.sig.sign(Claims{Sub: s.User.ID, Role: RoleAuthenticated, Iat: 1, Exp: time.Now().Add(-time.Minute).Unix()})
	if r := e.do("GET", "/v1/auth/user", exp, nil); r.code != 401 || r.json(t)["code"] != "token_expired" {
		t.Errorf("expired: %d %s", r.code, r.body)
	}
	// The anon key can't reach admin endpoints; the service key can.
	e.expect(e.do("GET", "/v1/admin/users", e.anon, nil), 403)
	e.expect(e.do("GET", "/v1/admin/users", e.service, nil), 200)
	// No key at all.
	req, _ := http.NewRequest("GET", e.srv.URL+"/v1/collections/x", nil)
	res, _ := http.DefaultClient.Do(req)
	res.Body.Close()
	if res.StatusCode != 401 {
		t.Errorf("no key: %d", res.StatusCode)
	}
}

func TestDatabaseOutageIsNot401(t *testing.T) {
	e := newEnv(t, `{"collections":{"notes":{"read":"authenticated","write":"authenticated"}}}`)
	s := e.signup("a@example.com")
	e.gw.users.forget(s.User.ID)
	e.gw.users.mu.Lock()
	delete(e.gw.users.m, s.User.ID)
	e.gw.users.mu.Unlock()
	e.ob.SetDown(true)
	if r := e.do("GET", "/v1/collections/notes", s.Access, nil); r.code != 503 {
		t.Fatalf("got %d, want 503 so clients keep their session: %s", r.code, r.body)
	}
	if r := e.do("GET", "/ready", "", nil); r.code != 503 || strings.Contains(string(r.body), "127.0.0.1") {
		t.Errorf("ready: %d %s", r.code, r.body)
	}
}

func TestAdminDeleteUserRevokes(t *testing.T) {
	e := newEnv(t, "")
	s := e.signup("a@example.com")
	e.expect(e.do("DELETE", "/v1/admin/users/"+s.User.ID, e.service, nil), 204)
	e.expect(e.do("GET", "/v1/auth/user", s.Access, nil), 401)
	e.expect(e.do("POST", "/v1/auth/token", "", map[string]string{"grant_type": "refresh_token", "refresh_token": s.Refresh}), 401)
	// The email is free again.
	e.signup("a@example.com")
}

// ---- documents ----

func TestDocsOwnerRules(t *testing.T) {
	e := newEnv(t, `{"collections":{"todos":{"read":"owner","write":"owner"},"posts":{"read":"public","write":"authenticated"}}}`)
	a, b := e.signup("a@example.com"), e.signup("b@example.com")

	e.expect(e.do("POST", "/v1/collections/todos", "", map[string]any{"t": 1}), 401) // anon
	d := e.expect(e.do("POST", "/v1/collections/todos", a.Access, map[string]any{"title": "milk", "n": 3}), 201).json(t)
	id := d["id"].(string)
	if d["owner"] != a.User.ID {
		t.Errorf("owner = %v", d["owner"])
	}
	e.expect(e.do("GET", "/v1/collections/todos/"+id, a.Access, nil), 200)
	e.expect(e.do("GET", "/v1/collections/todos/"+id, b.Access, nil), 404) // hidden, not 403
	e.expect(e.do("PATCH", "/v1/collections/todos/"+id, b.Access, map[string]any{"x": 1}), 404)
	e.expect(e.do("DELETE", "/v1/collections/todos/"+id, b.Access, nil), 404)

	// Lists show only one's own documents.
	e.expect(e.do("POST", "/v1/collections/todos", b.Access, map[string]any{"title": "eggs"}), 201)
	l := e.expect(e.do("GET", "/v1/collections/todos", a.Access, nil), 200).json(t)
	if items := l["items"].([]any); len(items) != 1 {
		t.Errorf("a sees %d docs", len(items))
	}

	// Merge patch, optimistic concurrency.
	p := e.expect(e.do("PATCH", "/v1/collections/todos/"+id, a.Access, map[string]any{"n": nil, "done": true}), 200)
	data := p.json(t)["data"].(map[string]any)
	if _, has := data["n"]; has || data["done"] != true || data["title"] != "milk" {
		t.Errorf("patched data = %v", data)
	}
	e.expect(e.do("PATCH", "/v1/collections/todos/"+id, a.Access, map[string]any{"x": 1}, "If-Match", `"1"`), 412)
	e.expect(e.do("PATCH", "/v1/collections/todos/"+id, a.Access, map[string]any{"x": 1}, "If-Match", `"`+p.h.Get("X-Version")+`"`), 200)

	// Public read, authenticated write.
	e.expect(e.do("POST", "/v1/collections/posts", "", map[string]any{"t": 1}), 401)
	post := e.expect(e.do("POST", "/v1/collections/posts", a.Access, map[string]any{"t": 1}), 201).json(t)
	e.expect(e.do("GET", "/v1/collections/posts/"+post["id"].(string), "", nil), 200)

	// Unlisted collections are service-only.
	e.expect(e.do("GET", "/v1/collections/secret", a.Access, nil), 403)
	e.expect(e.do("POST", "/v1/collections/secret", e.service, map[string]any{"t": 1}), 201)

	e.expect(e.do("DELETE", "/v1/collections/todos/"+id, a.Access, nil), 204)
	e.expect(e.do("GET", "/v1/collections/todos/"+id, a.Access, nil), 404)
}

func TestDocIDs(t *testing.T) {
	e := newEnv(t, `{"collections":{"c":{"read":"public","write":"public"}}}`)
	for _, id := range []string{"..", ".", "a%2Fb"} {
		if r := e.do("POST", "/v1/collections/c?id="+id, "", map[string]any{}); r.code != 400 {
			t.Errorf("create id %q: %d", id, r.code)
		}
	}
	e.expect(e.do("PUT", "/v1/collections/c/my.doc", "", map[string]any{"a": 1}), 201)
	e.expect(e.do("PUT", "/v1/collections/c/my.doc", "", map[string]any{"b": 1}), 200)
	if r := e.do("GET", "/v1/collections/c/a%2Fb", "", nil); r.code != 400 {
		t.Errorf("get id with slash: %d", r.code)
	}
	e.expect(e.do("POST", "/v1/collections/c", "", "[1,2]"), 400)
	e.expect(e.do("POST", "/v1/collections/c", "", "{bad"), 400)
}

func TestListFiltersAndPaging(t *testing.T) {
	e := newEnv(t, `{"collections":{"c":{"read":"public","write":"public"}}}`)
	for i := range 25 {
		e.expect(e.do("POST", "/v1/collections/c", "", map[string]any{"n": i, "even": i%2 == 0, "tag": []string{"a", "b"}[i%2]}), 201)
	}
	var all []any
	after := ""
	for range 10 {
		l := e.expect(e.do("GET", "/v1/collections/c?even=is.true&limit=5&after="+url.QueryEscape(after), "", nil), 200).json(t)
		all = append(all, l["items"].([]any)...)
		if after = l["next"].(string); after == "" {
			break
		}
	}
	if len(all) != 13 {
		t.Errorf("paged %d even docs, want 13", len(all))
	}
	l := e.expect(e.do("GET", "/v1/collections/c?n=gte.20&tag=in.a,b", "", nil), 200).json(t)
	if n := len(l["items"].([]any)); n != 5 {
		t.Errorf("n>=20: %d", n)
	}
	e.expect(e.do("GET", "/v1/collections/c?n=bogus.1", "", nil), 400)
}

// ---- files ----

func TestFiles(t *testing.T) {
	e := newEnv(t, `{"buckets":{"avatars":{"read":"public","write":"owner"},"private":{"read":"owner","write":"owner"}}}`)
	a, b := e.signup("a@example.com"), e.signup("b@example.com")
	path := "/v1/storage/avatars/" + a.User.ID + "/me.png"

	e.expect(e.do("PUT", path, b.Access, "png"), 403)
	e.expect(e.do("PUT", path, a.Access, "png bytes", "Content-Type", "image/png"), 201)
	e.expect(e.do("POST", path, a.Access, "again"), 409) // create-only
	e.expect(e.do("PUT", path, a.Access, "new bytes", "Content-Type", "image/png"), 200)

	// Public read without any key, served sandboxed.
	res, err := http.Get(e.srv.URL + path + "?download")
	if err != nil {
		t.Fatal(err)
	}
	body, _ := io.ReadAll(res.Body)
	res.Body.Close()
	if string(body) != "new bytes" || !strings.Contains(res.Header.Get("Content-Security-Policy"), "sandbox") ||
		res.Header.Get("Content-Disposition") != `attachment; filename=me.png` {
		t.Errorf("download: %q %v", body, res.Header)
	}

	// Private bucket: owner only, listing confined to own folder.
	pp := "/v1/storage/private/" + a.User.ID + "/notes.txt"
	e.expect(e.do("PUT", pp, a.Access, "secret"), 201)
	e.expect(e.do("GET", pp, b.Access, nil), 404)
	e.expect(e.do("GET", pp, "", nil), 404) // anon key
	if r := e.expect(e.do("GET", pp+"?access_token="+url.QueryEscape(a.Access), "", nil), 200); string(r.body) != "secret" {
		t.Errorf("private read = %q", r.body)
	}
	e.expect(e.do("GET", "/v1/storage/private?prefix="+a.User.ID+"/", b.Access, nil), 403)
	l := e.expect(e.do("GET", "/v1/storage/private", b.Access, nil), 200).json(t)
	if n := len(l["files"].([]any)); n != 0 {
		t.Errorf("b lists %d files", n)
	}

	for _, bad := range []string{"/v1/storage/avatars/" + a.User.ID + "/%2E%2E/x", "/v1/storage/avatars/" + a.User.ID + "/a%2F%2Fb"} {
		if r := e.do("PUT", bad, a.Access, "x"); r.code < 300 {
			t.Errorf("PUT %s: %d", bad, r.code)
		}
	}
	e.expect(e.do("DELETE", path, b.Access, nil), 403)
	e.expect(e.do("DELETE", path, a.Access, nil), 204)
	e.expect(e.do("GET", path, "", nil), 404)
}

// ---- raw kv ----

func TestKVNamespace(t *testing.T) {
	e := newEnv(t, "")
	e.signup("a@example.com")
	e.expect(e.do("PUT", "/v1/kv/settings/theme", e.service, "dark"), 200)
	if r := e.expect(e.do("GET", "/v1/kv/settings/theme", e.service, nil), 200); string(r.body) != "dark" {
		t.Errorf("kv get = %q", r.body)
	}
	if ks := e.ob.Keys("og/kv/"); len(ks) != 1 || ks[0] != "og/kv/settings/theme" {
		t.Errorf("stored keys %v", ks)
	}
	for _, bad := range []string{"/v1/kv/%2E%2E/auth/users/x", "/v1/kv/a/%2E/b"} {
		if r := e.do("GET", bad, e.service, nil); r.code != 400 {
			t.Errorf("GET %s: %d %s", bad, r.code, r.body)
		}
	}
	l := e.expect(e.do("GET", "/v1/scan?prefix=", e.service, nil), 200).json(t)
	items := l["items"].([]any)
	if len(items) != 1 || items[0].(map[string]any)["key"] != "settings/theme" {
		t.Errorf("scan = %v (must not see auth keys)", items)
	}
	e.expect(e.do("GET", "/v1/kv/settings/theme", e.anon, nil), 403)
}

// ---- realtime ----

func TestRealtime(t *testing.T) {
	e := newEnv(t, `{"collections":{"todos":{"read":"owner","write":"owner"}}}`)
	a, b := e.signup("a@example.com"), e.signup("b@example.com")

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	req, _ := http.NewRequestWithContext(ctx, "GET", e.srv.URL+"/v1/realtime?collections=todos", nil)
	req.Header.Set("Authorization", "Bearer "+a.Access)
	res, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer res.Body.Close()
	if res.StatusCode != 200 {
		t.Fatalf("realtime: %d", res.StatusCode)
	}
	events := make(chan string, 10)
	go func() {
		sc := bufio.NewScanner(res.Body)
		for sc.Scan() {
			if d, ok := strings.CutPrefix(sc.Text(), "data: "); ok {
				events <- d
			}
		}
		close(events)
	}()
	if ev := <-events; !strings.Contains(ev, "todos") {
		t.Fatalf("ready event = %s", ev)
	}
	e.expect(e.do("POST", "/v1/collections/todos", b.Access, map[string]any{"who": "b"}), 201)
	e.expect(e.do("POST", "/v1/collections/todos", a.Access, map[string]any{"who": "a"}), 201)
	select {
	case ev := <-events:
		if !strings.Contains(ev, `"who":"a"`) {
			t.Errorf("a received someone else's change: %s", ev)
		}
	case <-ctx.Done():
		t.Fatal("no event")
	}

	// Shutting down ends the stream.
	e.gw.Close()
	select {
	case _, ok := <-events:
		for ok {
			_, ok = <-events
		}
	case <-ctx.Done():
		t.Fatal("stream not closed on shutdown")
	}
}

func TestRealtimeEndsAtTokenExpiry(t *testing.T) {
	e := newEnv(t, `{"collections":{"todos":{"read":"owner","write":"owner"}}}`)
	s := e.signup("a@example.com")
	tok := e.gw.sig.sign(Claims{Sub: s.User.ID, Role: RoleAuthenticated, Iat: time.Now().Unix(), Exp: time.Now().Add(1500 * time.Millisecond).Unix()})
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	req, _ := http.NewRequestWithContext(ctx, "GET", e.srv.URL+"/v1/realtime?collections=todos", nil)
	req.Header.Set("Authorization", "Bearer "+tok)
	res, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer res.Body.Close()
	if _, err := io.ReadAll(res.Body); err != nil {
		t.Fatalf("stream did not end cleanly at expiry: %v", err)
	}
}

// ---- misc ----

func TestCORSAndHeaders(t *testing.T) {
	f, obSrv := obtest.New(t)
	_ = f
	db, _ := ob.New(ob.Options{URLs: []string{obSrv.URL}})
	gw, err := New(Config{DB: db, Secret: testSecret, CORSOrigins: []string{"https://app.example"}, Log: slog.New(slog.NewTextHandler(io.Discard, nil))})
	if err != nil {
		t.Fatal(err)
	}
	defer gw.Close()
	rec := httptest.NewRecorder()
	req := httptest.NewRequest("OPTIONS", "/v1/collections/x", nil)
	req.Header.Set("Origin", "https://app.example")
	req.Header.Set("Access-Control-Request-Method", "POST")
	gw.ServeHTTP(rec, req)
	if rec.Code != 204 || rec.Header().Get("Access-Control-Allow-Origin") != "https://app.example" {
		t.Errorf("preflight: %d %v", rec.Code, rec.Header())
	}
	rec = httptest.NewRecorder()
	req = httptest.NewRequest("GET", "/health", nil)
	req.Header.Set("Origin", "https://evil.example")
	gw.ServeHTTP(rec, req)
	if rec.Header().Get("Access-Control-Allow-Origin") != "" || rec.Header().Get("X-Content-Type-Options") != "nosniff" {
		t.Errorf("headers: %v", rec.Header())
	}
	for _, p := range []string{"/sdk/oceangate.js", "/admin/"} {
		rec = httptest.NewRecorder()
		gw.ServeHTTP(rec, httptest.NewRequest("GET", p, nil))
		if rec.Code != 200 {
			t.Errorf("%s: %d", p, rec.Code)
		}
	}
	if _, err := New(Config{DB: db, Secret: "short"}); err == nil {
		t.Error("short secret accepted")
	}
}

func TestRateLimit(t *testing.T) {
	l := newRateLimiter(3, time.Minute)
	for i := range 3 {
		if _, ok := l.allow("ip"); !ok {
			t.Fatalf("attempt %d limited", i)
		}
	}
	if wait, ok := l.allow("ip"); ok || wait <= 0 {
		t.Errorf("4th attempt: ok=%v wait=%v", ok, wait)
	}
	if _, ok := l.allow("other"); !ok {
		t.Error("other key limited")
	}
}

func TestGlobAndCompare(t *testing.T) {
	cases := []struct {
		pat, s string
		want   bool
	}{{"*milk*", "buy milk now", true}, {"m?lk", "milk", true}, {"m?lk", "mlk", false}, {"*", "", true}, {"a*b*c", "aXbYc", true}, {"a*b*c", "aXbY", false}}
	for _, c := range cases {
		if got := glob(c.pat, c.s); got != c.want {
			t.Errorf("glob(%q,%q)=%v", c.pat, c.s, got)
		}
	}
	if compare(json.Number("10"), "9") != 1 || compare("b", "a") != 1 || compare(true, "true") != 0 || compare(json.Number("1"), "x") != 2 {
		t.Error("compare")
	}
}

func TestMergePatch(t *testing.T) {
	got := mergePatch(json.RawMessage(`{"a":1,"b":{"c":2,"d":3},"e":4}`), json.RawMessage(`{"b":{"c":null,"x":1},"e":null,"f":[1]}`))
	var m map[string]any
	json.Unmarshal(got, &m)
	want := `{"a":1,"b":{"d":3,"x":1},"f":[1]}`
	var w map[string]any
	json.Unmarshal([]byte(want), &w)
	gb, _ := json.Marshal(m)
	wb, _ := json.Marshal(w)
	if !bytes.Equal(gb, wb) {
		t.Errorf("got %s want %s", gb, wb)
	}
}

func TestIDsSortAndAreUnique(t *testing.T) {
	prev := ""
	seen := map[string]bool{}
	for range 10000 {
		id := newID()
		if len(id) != 26 || id <= prev || seen[id] {
			t.Fatalf("id %q after %q", id, prev)
		}
		seen[id], prev = true, id
	}
}

func TestRulesValidation(t *testing.T) {
	for _, bad := range []string{`{"collections":{"x":{"read":"everyone"}}}`, `{"collections":{"bad/name":{}}}`, `{"default":{"write":"nobody"}}`} {
		r := &Rules{}
		json.Unmarshal([]byte(bad), r)
		if r.prepare() == nil {
			t.Errorf("accepted %s", bad)
		}
	}
}
