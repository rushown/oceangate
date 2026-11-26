package gate

import (
	"encoding/json"
	"io"
	"net/http"
	"net/url"
	"strings"
)

// Raw key-value access for servers holding the service key: the OceanBase
// API (/v1/kv, /v1/scan, /v1/batch, /v1/txn) with every key confined to
// <prefix>kv/, so it can never touch users, documents or files.

func (s *Server) kvNS() string { return s.cfg.Prefix + "kv/" }

// forward relays a request to OceanBase and copies the response back.
func (s *Server) forward(w http.ResponseWriter, r *http.Request, method, path string, body []byte, hdrs ...string) {
	h := http.Header{}
	for _, k := range hdrs {
		if v := r.Header.Get(k); v != "" {
			h.Set(k, v)
		}
	}
	resp, err := s.db.Do(r.Context(), method, path, body, h)
	if err != nil {
		s.dbError(w, r, err)
		return
	}
	defer resp.Body.Close()
	for _, k := range []string{"Content-Type", "Content-Length", "Etag", "X-Ocean-Version", "X-Ocean-Expires"} {
		if v := resp.Header.Get(k); v != "" {
			w.Header().Set(k, v)
		}
	}
	w.WriteHeader(resp.StatusCode)
	io.Copy(w, resp.Body)
}

func escapeKey(key string) string {
	parts := strings.Split(key, "/")
	for i, p := range parts {
		parts[i] = url.PathEscape(p)
	}
	return strings.Join(parts, "/")
}

// validKey rejects keys whose path segments an HTTP server would rewrite
// ("", ".", ".."), which could otherwise address keys outside the namespace.
func validKey(key string) bool {
	if key == "" {
		return false
	}
	for _, seg := range strings.Split(key, "/") {
		if seg == "" || seg == "." || seg == ".." {
			return false
		}
	}
	return true
}

// kvURL returns the upstream path for the request's key, or "" after
// answering 400 for a bad key.
func (s *Server) kvURL(w http.ResponseWriter, r *http.Request) string {
	key := r.PathValue("key")
	if !validKey(key) {
		writeError(w, http.StatusBadRequest, "bad_key", "keys may not be empty or have empty, . or .. segments")
		return ""
	}
	p := "/v1/kv/" + escapeKey(s.kvNS()+key)
	if q := r.URL.Query(); len(q) > 0 {
		out := url.Values{}
		for _, k := range []string{"ttl", "consistency"} {
			if v := q.Get(k); v != "" {
				out.Set(k, v)
			}
		}
		if len(out) > 0 {
			p += "?" + out.Encode()
		}
	}
	return p
}

func (s *Server) handleKVGet(w http.ResponseWriter, r *http.Request) {
	if u := s.kvURL(w, r); u != "" {
		s.forward(w, r, http.MethodGet, u, nil, "If-None-Match")
	}
}

func (s *Server) handleKVPut(w http.ResponseWriter, r *http.Request) {
	u := s.kvURL(w, r)
	if u == "" {
		return
	}
	body, err := io.ReadAll(http.MaxBytesReader(w, r.Body, s.cfg.MaxFileSize))
	if err != nil {
		writeError(w, http.StatusRequestEntityTooLarge, "too_large", "value too large")
		return
	}
	s.forward(w, r, http.MethodPut, u, body, "Content-Type", "If-Match", "If-None-Match")
}

func (s *Server) handleKVDelete(w http.ResponseWriter, r *http.Request) {
	if u := s.kvURL(w, r); u != "" {
		s.forward(w, r, http.MethodDelete, u, nil, "If-Match", "If-None-Match")
	}
}

func (s *Server) handleKVScan(w http.ResponseWriter, r *http.Request) {
	ns := s.kvNS()
	q := r.URL.Query()
	out := url.Values{"prefix": {ns + q.Get("prefix")}}
	if a := q.Get("after"); a != "" {
		out.Set("after", ns+a)
	}
	if l := q.Get("limit"); l != "" {
		out.Set("limit", l)
	}
	resp, err := s.db.Do(r.Context(), http.MethodGet, "/v1/scan?"+out.Encode(), nil, nil)
	if err != nil {
		s.dbError(w, r, err)
		return
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		if ct := resp.Header.Get("Content-Type"); ct != "" {
			w.Header().Set("Content-Type", ct)
		}
		w.WriteHeader(resp.StatusCode)
		io.Copy(w, resp.Body)
		return
	}
	var page struct {
		Items []map[string]json.RawMessage `json:"items"`
		Next  string                       `json:"next"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&page); err != nil {
		s.dbError(w, r, err)
		return
	}
	for _, it := range page.Items {
		stripKey(it, ns)
	}
	if page.Items == nil {
		page.Items = []map[string]json.RawMessage{}
	}
	writeJSON(w, http.StatusOK, map[string]any{"items": page.Items, "next": strings.TrimPrefix(page.Next, ns)})
}

func stripKey(m map[string]json.RawMessage, ns string) {
	var k string
	if json.Unmarshal(m["key"], &k) == nil {
		m["key"], _ = json.Marshal(strings.TrimPrefix(k, ns))
	}
}

func addKey(m map[string]json.RawMessage, ns string) bool {
	var k string
	if json.Unmarshal(m["key"], &k) != nil || k == "" {
		return false
	}
	m["key"], _ = json.Marshal(ns + k)
	return true
}

// relayJSON prefixes the "key" of every object in the named request
// arrays, forwards the request, and strips the prefix from the response.
func (s *Server) relayJSON(w http.ResponseWriter, r *http.Request, path string, reqArrays, respArrays []string) {
	ns := s.kvNS()
	var req map[string]json.RawMessage
	if !readJSON(w, r, 64<<20, &req) {
		return
	}
	for _, name := range reqArrays {
		var arr []map[string]json.RawMessage
		if raw, ok := req[name]; ok {
			if err := json.Unmarshal(raw, &arr); err != nil {
				writeError(w, http.StatusBadRequest, "bad_json", name+" must be an array of objects")
				return
			}
			for _, o := range arr {
				if !addKey(o, ns) {
					writeError(w, http.StatusBadRequest, "bad_key", "every "+name+" entry needs a non-empty key")
					return
				}
			}
			req[name], _ = json.Marshal(arr)
		}
	}
	body, _ := json.Marshal(req)
	resp, err := s.db.Do(r.Context(), http.MethodPost, path, body, http.Header{"Content-Type": {"application/json"}})
	if err != nil {
		s.dbError(w, r, err)
		return
	}
	defer resp.Body.Close()
	var out map[string]json.RawMessage
	if json.NewDecoder(resp.Body).Decode(&out) != nil {
		writeError(w, http.StatusBadGateway, "bad_upstream", "unexpected response from the database")
		return
	}
	for _, name := range respArrays {
		var arr []map[string]json.RawMessage
		if raw, ok := out[name]; ok && json.Unmarshal(raw, &arr) == nil {
			for _, o := range arr {
				stripKey(o, ns)
			}
			out[name], _ = json.Marshal(arr)
		}
	}
	writeJSON(w, resp.StatusCode, out)
}

func (s *Server) handleKVBatch(w http.ResponseWriter, r *http.Request) {
	s.relayJSON(w, r, "/v1/batch", []string{"ops"}, []string{"results"})
}

func (s *Server) handleKVTxn(w http.ResponseWriter, r *http.Request) {
	s.relayJSON(w, r, "/v1/txn", []string{"ops", "checks"}, []string{"conflicts"})
}
