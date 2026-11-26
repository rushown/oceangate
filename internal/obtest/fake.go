// Package obtest is an in-memory stand-in for the OceanBase HTTP API, for tests.
package obtest

import (
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"sort"
	"strconv"
	"strings"
	"sync"
	"testing"
)

// Fake is an in-memory stand-in for the OceanBase HTTP API: /v1/kv with
// If-Match (hex version) / If-None-Match: *, /v1/scan and /ready.
type Fake struct {
	mu   sync.Mutex
	ver  uint64
	data map[string]item
	down bool
}

type item struct {
	val []byte
	ct  string
	ver uint64
}

// New starts a fake OceanBase server, closed when the test ends.
func New(t testing.TB) (*Fake, *httptest.Server) {
	f := &Fake{data: map[string]item{}}
	srv := httptest.NewServer(f)
	t.Cleanup(srv.Close)
	return f, srv
}

func (f *Fake) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.down {
		http.Error(w, `{"error":"down"}`, http.StatusServiceUnavailable)
		return
	}
	switch {
	case r.URL.Path == "/ready":
		w.WriteHeader(http.StatusOK)
	case r.URL.Path == "/v1/scan":
		f.scan(w, r)
	case r.URL.Path == "/v1/batch" && r.Method == http.MethodPost:
		f.batch(w, r)
	case strings.HasPrefix(r.URL.Path, "/v1/kv/"):
		f.kv(w, r, strings.TrimPrefix(r.URL.Path, "/v1/kv/"))
	default:
		http.NotFound(w, r)
	}
}

func (f *Fake) precondition(r *http.Request, it item, ok bool) bool {
	if r.Header.Get("If-None-Match") == "*" && ok {
		return false
	}
	if m := r.Header.Get("If-Match"); m != "" {
		v, _ := strconv.ParseUint(strings.Trim(m, `"`), 16, 64)
		if !ok || it.ver != v {
			return false
		}
	}
	return true
}

func (f *Fake) kv(w http.ResponseWriter, r *http.Request, key string) {
	it, ok := f.data[key]
	switch r.Method {
	case http.MethodGet:
		if !ok {
			http.Error(w, `{"error":"not found"}`, http.StatusNotFound)
			return
		}
		w.Header().Set("Content-Type", it.ct)
		w.Header().Set("X-Ocean-Version", strconv.FormatUint(it.ver, 10))
		w.Write(it.val)
	case http.MethodPut:
		if !f.precondition(r, it, ok) {
			http.Error(w, `{"error":"precondition"}`, http.StatusPreconditionFailed)
			return
		}
		b, _ := io.ReadAll(r.Body)
		f.ver++
		f.data[key] = item{b, r.Header.Get("Content-Type"), f.ver}
		json.NewEncoder(w).Encode(map[string]string{"key": key, "version": strconv.FormatUint(f.ver, 10)})
	case http.MethodDelete:
		if !ok {
			http.Error(w, `{"error":"not found"}`, http.StatusNotFound)
			return
		}
		if !f.precondition(r, it, ok) {
			http.Error(w, `{"error":"precondition"}`, http.StatusPreconditionFailed)
			return
		}
		delete(f.data, key)
		f.ver++
		json.NewEncoder(w).Encode(map[string]string{"version": strconv.FormatUint(f.ver, 10)})
	default:
		w.WriteHeader(http.StatusMethodNotAllowed)
	}
}

func (f *Fake) scan(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	prefix, after := q.Get("prefix"), q.Get("after")
	limit, _ := strconv.Atoi(q.Get("limit"))
	if limit <= 0 {
		limit = 100
	}
	var ks []string
	for k := range f.data {
		if strings.HasPrefix(k, prefix) && k > after {
			ks = append(ks, k)
		}
	}
	sort.Strings(ks)
	next := ""
	if len(ks) > limit {
		ks = ks[:limit]
		next = ks[limit-1]
	}
	type scanItem struct {
		Key     string `json:"key"`
		Value   string `json:"value"`
		Version string `json:"version"`
	}
	items := []scanItem{}
	for _, k := range ks {
		it := f.data[k]
		items = append(items, scanItem{k, string(it.val), strconv.FormatUint(it.ver, 10)})
	}
	json.NewEncoder(w).Encode(map[string]any{"items": items, "next": next})
}

// Keys lists the stored keys with prefix, sorted.
func (f *Fake) Keys(prefix string) []string {
	f.mu.Lock()
	defer f.mu.Unlock()
	var out []string
	for k := range f.data {
		if strings.HasPrefix(k, prefix) {
			out = append(out, k)
		}
	}
	sort.Strings(out)
	return out
}

// SetDown makes every request fail with 503 (true) or work again (false).
func (f *Fake) SetDown(down bool) {
	f.mu.Lock()
	f.down = down
	f.mu.Unlock()
}

// batch supports put, get and delete ops (no conditions).
func (f *Fake) batch(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Ops []struct {
			Op, Key, Value string
		}
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		http.Error(w, `{"error":"bad json"}`, http.StatusBadRequest)
		return
	}
	var results []map[string]any
	for _, op := range req.Ops {
		res := map[string]any{"key": op.Key}
		switch op.Op {
		case "put":
			f.ver++
			f.data[op.Key] = item{[]byte(op.Value), "", f.ver}
			res["version"] = strconv.FormatUint(f.ver, 10)
		case "delete":
			if _, ok := f.data[op.Key]; ok {
				delete(f.data, op.Key)
				f.ver++
			} else {
				res["error"] = "not found"
			}
		case "get":
			if it, ok := f.data[op.Key]; ok {
				res["value"] = string(it.val)
				res["version"] = strconv.FormatUint(it.ver, 10)
			} else {
				res["error"] = "not found"
			}
		}
		results = append(results, res)
	}
	json.NewEncoder(w).Encode(map[string]any{"results": results})
}
