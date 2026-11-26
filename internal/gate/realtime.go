package gate

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"sync"
	"time"
)

// Realtime: GET /v1/realtime?collections=todos,posts streams Server-Sent
// Events for every insert, update and delete made through this gateway in
// those collections, filtered by each subscriber's read access. Events are
// delivered at most once; a client that reconnects should re-list to catch
// up. Changes made through other gateway instances or directly in
// OceanBase are not seen (run one gateway, or see README).

type event struct {
	Type       string `json:"type"` // insert | update | delete
	Collection string `json:"collection"`
	Doc        *doc   `json:"doc"`
}

type subscriber struct {
	p           *principal
	collections map[string]bool
	ch          chan []byte
	rules       *Rules
}

type hub struct {
	mu     sync.Mutex
	subs   map[*subscriber]struct{}
	closed chan struct{}
	once   sync.Once
}

const maxSubscribers = 10_000

func newHub() *hub { return &hub{subs: map[*subscriber]struct{}{}, closed: make(chan struct{})} }

func (h *hub) count() int {
	h.mu.Lock()
	defer h.mu.Unlock()
	return len(h.subs)
}

func (h *hub) close() { h.once.Do(func() { close(h.closed) }) }

func (h *hub) publish(e event) {
	h.mu.Lock()
	defer h.mu.Unlock()
	if len(h.subs) == 0 {
		return
	}
	var msg []byte
	for sub := range h.subs {
		if !sub.collections[e.Collection] {
			continue
		}
		if !allow(sub.rules.collection(e.Collection).Read, sub.p, e.Doc.Owner) {
			continue
		}
		if msg == nil {
			b, _ := json.Marshal(e)
			msg = []byte("event: change\ndata: " + string(b) + "\n\n")
		}
		select {
		case sub.ch <- msg:
		default:
			// Slow consumer: drop it rather than stall writers; it will
			// reconnect and re-list.
			close(sub.ch)
			delete(h.subs, sub)
		}
	}
}

func (s *Server) handleRealtime(w http.ResponseWriter, r *http.Request) {
	p := requireKey(w, r)
	if p == nil {
		return
	}
	names := strings.Split(r.URL.Query().Get("collections"), ",")
	cols := map[string]bool{}
	for _, n := range names {
		n = strings.TrimSpace(n)
		if n == "" {
			continue
		}
		if !nameRE.MatchString(n) {
			writeError(w, http.StatusBadRequest, "bad_name", "bad collection name "+n)
			return
		}
		rule := s.rules.collection(n)
		if !allow(rule.Read, p, p.uid) {
			denied(w, p, rule.Read)
			return
		}
		cols[n] = true
	}
	if len(cols) == 0 {
		writeError(w, http.StatusBadRequest, "no_collections", "pass ?collections=name1,name2")
		return
	}
	rc := http.NewResponseController(w)
	// Streams outlive the server's read and write timeouts. (An expired read
	// deadline would cancel the request context and end the stream.)
	rc.SetWriteDeadline(time.Time{})
	rc.SetReadDeadline(time.Time{})

	sub := &subscriber{p: p, collections: cols, ch: make(chan []byte, 256), rules: s.rules}
	s.hub.mu.Lock()
	if len(s.hub.subs) >= maxSubscribers {
		s.hub.mu.Unlock()
		writeError(w, http.StatusServiceUnavailable, "too_many_streams", "too many realtime connections")
		return
	}
	s.hub.subs[sub] = struct{}{}
	s.hub.mu.Unlock()
	defer func() {
		s.hub.mu.Lock()
		if _, ok := s.hub.subs[sub]; ok {
			delete(s.hub.subs, sub)
		}
		s.hub.mu.Unlock()
	}()

	h := w.Header()
	h.Set("Content-Type", "text/event-stream")
	h.Set("Cache-Control", "no-store")
	h.Set("X-Accel-Buffering", "no") // nginx: don't buffer the stream
	w.WriteHeader(http.StatusOK)
	fmt.Fprintf(w, "retry: 3000\nevent: ready\ndata: {\"collections\":%q}\n\n", strings.Join(keys(cols), ","))
	rc.Flush()

	ping := time.NewTicker(25 * time.Second)
	defer ping.Stop()
	// End the stream when the token expires; the client reconnects with a
	// fresh one, so access is re-checked.
	var expired <-chan time.Time
	if p.exp != 0 {
		t := time.NewTimer(time.Until(time.Unix(p.exp, 0)))
		defer t.Stop()
		expired = t.C
	}
	for {
		select {
		case msg, ok := <-sub.ch:
			if !ok {
				return
			}
			if _, err := w.Write(msg); err != nil {
				return
			}
			rc.Flush()
		case <-ping.C:
			if p.role == RoleAuthenticated {
				// Signed out everywhere or deleted: stop streaming.
				if err := s.users.check(r.Context(), s, p.uid, p.gen); errors.Is(err, errSessionRevoked) {
					fmt.Fprint(w, "event: revoked\ndata: {}\n\n")
					rc.Flush()
					return
				}
			}
			if _, err := w.Write([]byte(": ping\n\n")); err != nil {
				return
			}
			rc.Flush()
		case <-expired:
			return
		case <-r.Context().Done():
			return
		case <-s.hub.closed:
			return
		}
	}
}

func keys(m map[string]bool) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	return out
}
