package gate

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/json"
	"errors"
	"net/http"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"time"

	"oceangate/internal/ob"
)

// Documents are JSON objects in named collections, stored one per key:
//
//	<prefix>doc/<collection>/<id>  {"id","owner","created_at","updated_at","data":{...}}
//
// Generated ids sort by creation time, so listing returns oldest first.

type doc struct {
	ID        string          `json:"id"`
	Owner     string          `json:"owner,omitempty"`
	CreatedAt time.Time       `json:"created_at"`
	UpdatedAt time.Time       `json:"updated_at"`
	Data      json.RawMessage `json:"data"`
	Version   string          `json:"version,omitempty"` // OceanBase version; not stored
}

func (s *Server) docPrefix(c string) string  { return s.cfg.Prefix + "doc/" + c + "/" }
func (s *Server) docKey(c, id string) string { return s.docPrefix(c) + id }

var idRE = regexp.MustCompile(`^[A-Za-z0-9_.-]{1,128}$`)

// validID reports whether id may name a document. "." and ".." would turn
// into path segments that HTTP servers rewrite.
func validID(id string) bool { return idRE.MatchString(id) && id != "." && id != ".." }

func badID(w http.ResponseWriter) {
	writeError(w, http.StatusBadRequest, "bad_id", "ids are 1-128 letters, digits, _ . or - (not . or ..)")
}

// ---- ids ----

const crockford = "0123456789ABCDEFGHJKMNPQRSTVWXYZ"

var (
	idMu   sync.Mutex
	lastMs int64
	lastR  [10]byte
)

// newID returns a 26-character ULID: 48 bits of milliseconds then 80
// random bits, monotonic within a millisecond, so ids sort by creation.
func newID() string {
	idMu.Lock()
	ms := time.Now().UnixMilli()
	if ms <= lastMs {
		ms = lastMs
		for i := 9; i >= 0; i-- { // increment the random part
			lastR[i]++
			if lastR[i] != 0 {
				break
			}
		}
	} else {
		lastMs = ms
		rand.Read(lastR[:])
	}
	var b [16]byte
	for i := 0; i < 6; i++ {
		b[i] = byte(ms >> (40 - 8*i))
	}
	copy(b[6:], lastR[:])
	idMu.Unlock()

	// 128 bits -> 26 base32 characters (the first carries 3 bits).
	var out [26]byte
	var acc uint64
	bits, j := 0, 25
	for i := 15; i >= 0; i-- {
		acc |= uint64(b[i]) << bits
		bits += 8
		for bits >= 5 {
			out[j] = crockford[acc&31]
			acc >>= 5
			bits -= 5
			j--
		}
	}
	out[0] = crockford[acc&31]
	return string(out[:])
}

// ---- helpers ----

func (s *Server) collectionReq(w http.ResponseWriter, r *http.Request) (*principal, string, Rule, bool) {
	p := requireKey(w, r)
	if p == nil {
		return nil, "", Rule{}, false
	}
	c := r.PathValue("c")
	if !nameRE.MatchString(c) {
		writeError(w, http.StatusBadRequest, "bad_name", "collection names are 1-64 letters, digits, _ or -")
		return nil, "", Rule{}, false
	}
	return p, c, s.rules.collection(c), true
}

func denied(w http.ResponseWriter, p *principal, level string) {
	if p.uid == "" && p.role != RoleService && level != Service {
		writeError(w, http.StatusUnauthorized, "not_signed_in", "sign in to do this")
		return
	}
	writeError(w, http.StatusForbidden, "forbidden", "not allowed by this collection's rules")
}

func (s *Server) loadDoc(ctx context.Context, c, id string) (*doc, uint64, error) {
	it, err := s.db.Get(ctx, s.docKey(c, id))
	if err != nil {
		return nil, 0, err
	}
	var d doc
	if err := json.Unmarshal(it.Value, &d); err != nil {
		return nil, 0, err
	}
	d.Version = strconv.FormatUint(it.Version, 10)
	return &d, it.Version, nil
}

func (s *Server) storeDoc(ctx context.Context, c string, d *doc, cond ob.Cond) error {
	d.Version = ""
	b, _ := json.Marshal(d)
	v, err := s.db.Put(ctx, s.docKey(c, d.ID), b, "application/json", 0, cond)
	if err == nil {
		d.Version = strconv.FormatUint(v, 10)
	}
	return err
}

func writeDoc(w http.ResponseWriter, code int, d *doc) {
	w.Header().Set("ETag", `"`+d.Version+`"`)
	w.Header().Set("X-Version", d.Version)
	writeJSON(w, code, d)
}

// readData reads a JSON object body.
func (s *Server) readData(w http.ResponseWriter, r *http.Request) (json.RawMessage, bool) {
	var m map[string]json.RawMessage
	if !readJSON(w, r, s.cfg.MaxDocBytes, &m) {
		return nil, false
	}
	if m == nil {
		writeError(w, http.StatusBadRequest, "bad_json", "the body must be a JSON object")
		return nil, false
	}
	b, _ := json.Marshal(m)
	return b, true
}

// ifMatch parses an optional If-Match header (a version from a read).
func ifMatch(w http.ResponseWriter, r *http.Request) (uint64, bool) {
	h := r.Header.Get("If-Match")
	if h == "" {
		return 0, true
	}
	v, err := strconv.ParseUint(strings.Trim(strings.TrimPrefix(h, "W/"), `"`), 10, 64)
	if err != nil || v == 0 {
		writeError(w, http.StatusBadRequest, "bad_version", "If-Match must be a document version")
		return 0, false
	}
	return v, true
}

// ---- handlers ----

func (s *Server) handleCreateDoc(w http.ResponseWriter, r *http.Request) {
	p, c, rule, ok := s.collectionReq(w, r)
	if !ok {
		return
	}
	if !allowCreate(rule.Create, p) {
		denied(w, p, rule.Create)
		return
	}
	data, ok := s.readData(w, r)
	if !ok {
		return
	}
	id := r.URL.Query().Get("id")
	if id == "" {
		id = newID()
	} else if !validID(id) {
		badID(w)
		return
	}
	now := time.Now().UTC()
	d := &doc{ID: id, Owner: p.uid, CreatedAt: now, UpdatedAt: now, Data: data}
	if p.role == RoleService {
		// Servers may create documents on a user's behalf.
		if o := r.URL.Query().Get("owner"); o != "" {
			d.Owner = o
		}
	}
	if err := s.storeDoc(r.Context(), c, d, ob.Cond{IfAbsent: true}); err != nil {
		if errors.Is(err, ob.ErrConflict) {
			writeError(w, http.StatusConflict, "exists", "a document with this id already exists")
			return
		}
		s.dbError(w, r, err)
		return
	}
	s.hub.publish(event{Type: "insert", Collection: c, Doc: d})
	writeDoc(w, http.StatusCreated, d)
}

func (s *Server) handleGetDoc(w http.ResponseWriter, r *http.Request) {
	p, c, rule, ok := s.collectionReq(w, r)
	if !ok {
		return
	}
	if rule.Read == Service && p.role != RoleService {
		denied(w, p, rule.Read)
		return
	}
	id := r.PathValue("id")
	if !validID(id) {
		badID(w)
		return
	}
	d, _, err := s.loadDoc(r.Context(), c, id)
	if err != nil {
		s.dbError(w, r, err)
		return
	}
	if !allow(rule.Read, p, d.Owner) {
		// Don't reveal that someone else's document exists.
		writeError(w, http.StatusNotFound, "not_found", "not found")
		return
	}
	if inm := r.Header.Get("If-None-Match"); inm != "" && strings.Trim(inm, `"`) == d.Version {
		w.Header().Set("ETag", `"`+d.Version+`"`)
		w.WriteHeader(http.StatusNotModified)
		return
	}
	writeDoc(w, http.StatusOK, d)
}

// handlePutDoc replaces a document's data, creating it if absent.
func (s *Server) handlePutDoc(w http.ResponseWriter, r *http.Request) {
	s.modifyDoc(w, r, true)
}

// handlePatchDoc merges fields into a document (JSON merge patch: null
// deletes a field).
func (s *Server) handlePatchDoc(w http.ResponseWriter, r *http.Request) {
	s.modifyDoc(w, r, false)
}

func (s *Server) modifyDoc(w http.ResponseWriter, r *http.Request, replace bool) {
	p, c, rule, ok := s.collectionReq(w, r)
	if !ok {
		return
	}
	id := r.PathValue("id")
	if !validID(id) {
		badID(w)
		return
	}
	want, ok := ifMatch(w, r)
	if !ok {
		return
	}
	body, ok := s.readData(w, r)
	if !ok {
		return
	}
	ctx := r.Context()
	for attempt := 0; ; attempt++ {
		cur, ver, err := s.loadDoc(ctx, c, id)
		if errors.Is(err, ob.ErrNotFound) {
			if !replace || want != 0 {
				s.dbError(w, r, err)
				return
			}
			// PUT of a new id creates it.
			if !allowCreate(rule.Create, p) {
				denied(w, p, rule.Create)
				return
			}
			now := time.Now().UTC()
			d := &doc{ID: id, Owner: p.uid, CreatedAt: now, UpdatedAt: now, Data: body}
			err := s.storeDoc(ctx, c, d, ob.Cond{IfAbsent: true})
			if errors.Is(err, ob.ErrConflict) && attempt < 5 {
				continue // created concurrently: update it instead
			}
			if err != nil {
				s.dbError(w, r, err)
				return
			}
			s.hub.publish(event{Type: "insert", Collection: c, Doc: d})
			writeDoc(w, http.StatusCreated, d)
			return
		}
		if err != nil {
			s.dbError(w, r, err)
			return
		}
		if !allow(rule.Update, p, cur.Owner) {
			if allow(rule.Read, p, cur.Owner) {
				denied(w, p, rule.Update)
			} else {
				writeError(w, http.StatusNotFound, "not_found", "not found")
			}
			return
		}
		if want != 0 && want != ver {
			writeError(w, http.StatusPreconditionFailed, "conflict", "the document was changed by someone else; reload and retry")
			return
		}
		next := *cur
		if replace {
			next.Data = body
		} else {
			next.Data = mergePatch(cur.Data, body)
		}
		next.UpdatedAt = time.Now().UTC()
		err = s.storeDoc(ctx, c, &next, ob.Cond{IfVersion: ver})
		if errors.Is(err, ob.ErrConflict) && want == 0 && attempt < 10 {
			continue // lost a race with another writer: re-read and re-apply
		}
		if err != nil {
			s.dbError(w, r, err)
			return
		}
		s.hub.publish(event{Type: "update", Collection: c, Doc: &next})
		writeDoc(w, http.StatusOK, &next)
		return
	}
}

func (s *Server) handleDeleteDoc(w http.ResponseWriter, r *http.Request) {
	p, c, rule, ok := s.collectionReq(w, r)
	if !ok {
		return
	}
	want, ok := ifMatch(w, r)
	if !ok {
		return
	}
	ctx := r.Context()
	id := r.PathValue("id")
	if !validID(id) {
		badID(w)
		return
	}
	cur, ver, err := s.loadDoc(ctx, c, id)
	if err != nil {
		s.dbError(w, r, err)
		return
	}
	if !allow(rule.Delete, p, cur.Owner) {
		if allow(rule.Read, p, cur.Owner) {
			denied(w, p, rule.Delete)
		} else {
			writeError(w, http.StatusNotFound, "not_found", "not found")
		}
		return
	}
	if want != 0 && want != ver {
		writeError(w, http.StatusPreconditionFailed, "conflict", "the document was changed by someone else; reload and retry")
		return
	}
	// Conditional on the version we checked ownership against.
	if err := s.db.Delete(ctx, s.docKey(c, id), ob.Cond{IfVersion: ver}); err != nil {
		s.dbError(w, r, err)
		return
	}
	s.hub.publish(event{Type: "delete", Collection: c, Doc: &doc{ID: id, Owner: cur.Owner}})
	w.WriteHeader(http.StatusNoContent)
}

// scanBudget caps how many stored documents one list request examines
// when filters or owner rules skip most of them; the response's next
// cursor lets the client continue.
const scanBudget = 5000

func pageParams(w http.ResponseWriter, r *http.Request) (limit int, after string, ok bool) {
	q := r.URL.Query()
	limit = 50
	if l := q.Get("limit"); l != "" {
		n, err := strconv.Atoi(l)
		if err != nil || n < 1 || n > 1000 {
			writeError(w, http.StatusBadRequest, "bad_limit", "limit must be 1..1000")
			return 0, "", false
		}
		limit = n
	}
	return limit, q.Get("after"), true
}

func (s *Server) handleListDocs(w http.ResponseWriter, r *http.Request) {
	p, c, rule, ok := s.collectionReq(w, r)
	if !ok {
		return
	}
	if !allow(rule.Read, p, p.uid) { // owner-level: allowed, filtered to own docs below
		denied(w, p, rule.Read)
		return
	}
	limit, after, ok := pageParams(w, r)
	if !ok {
		return
	}
	filters, err := parseFilters(r.URL.Query())
	if err != nil {
		writeError(w, http.StatusBadRequest, "bad_filter", err.Error())
		return
	}
	prefix := s.docPrefix(c)
	cursor := ""
	if after != "" {
		cursor = prefix + after
	}
	out := make([]*doc, 0, min(limit, 100))
	scanned := 0
	next := ""
	for {
		page := min(1000, max(limit*2, 100))
		items, more, err := s.db.Scan(r.Context(), prefix, cursor, page)
		if err != nil {
			s.dbError(w, r, err)
			return
		}
		for i, it := range items {
			scanned++
			var d doc
			if json.Unmarshal(it.Value, &d) != nil {
				continue
			}
			if !allow(rule.Read, p, d.Owner) || !matchAll(filters, d.Data) {
				continue
			}
			d.Version = strconv.FormatUint(it.Version, 10)
			out = append(out, &d)
			if len(out) == limit {
				if i < len(items)-1 || more != "" {
					next = d.ID
				}
				writeJSON(w, http.StatusOK, map[string]any{"items": out, "next": next})
				return
			}
		}
		if more == "" {
			break
		}
		cursor = more
		if scanned >= scanBudget {
			next = strings.TrimPrefix(more, prefix)
			break
		}
	}
	writeJSON(w, http.StatusOK, map[string]any{"items": out, "next": next})
}

// mergePatch applies an RFC 7386 JSON merge patch to target.
func mergePatch(target, patch json.RawMessage) json.RawMessage {
	var t, p map[string]json.RawMessage
	if json.Unmarshal(target, &t) != nil || t == nil {
		t = map[string]json.RawMessage{}
	}
	if json.Unmarshal(patch, &p) != nil {
		return patch
	}
	for k, v := range p {
		if bytes.Equal(bytes.TrimSpace(v), []byte("null")) {
			delete(t, k)
			continue
		}
		if v = bytes.TrimSpace(v); len(v) > 0 && v[0] == '{' {
			cur := t[k]
			if len(cur) == 0 || cur[0] != '{' {
				cur = json.RawMessage("{}")
			}
			t[k] = mergePatch(cur, v)
			continue
		}
		t[k] = v
	}
	b, _ := json.Marshal(t)
	return b
}
