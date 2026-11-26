package gate

import (
	"context"
	"crypto/pbkdf2"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/mail"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"time"

	"oceangate/internal/ob"
)

// Users live in OceanBase:
//
//	<prefix>auth/users/<id>        user record (JSON)
//	<prefix>auth/emails/<email>    user id; created with If-None-Match: * so emails are unique
//	<prefix>auth/refresh/<sha256>  {"uid","gen"} with a TTL; deleted on use (rotation)

type user struct {
	ID         string         `json:"id"`
	Email      string         `json:"email"`
	Hash       string         `json:"password_hash"`
	Metadata   map[string]any `json:"metadata,omitempty"`
	Gen        int            `json:"gen"` // bumped to revoke every session
	CreatedAt  time.Time      `json:"created_at"`
	UpdatedAt  time.Time      `json:"updated_at"`
	LastSignIn *time.Time     `json:"last_sign_in_at,omitempty"`
}

// publicUser is what clients see.
type publicUser struct {
	ID         string         `json:"id"`
	Email      string         `json:"email"`
	Metadata   map[string]any `json:"metadata"`
	CreatedAt  time.Time      `json:"created_at"`
	UpdatedAt  time.Time      `json:"updated_at"`
	LastSignIn *time.Time     `json:"last_sign_in_at,omitempty"`
}

func (u *user) public() publicUser {
	m := u.Metadata
	if m == nil {
		m = map[string]any{}
	}
	return publicUser{u.ID, u.Email, m, u.CreatedAt, u.UpdatedAt, u.LastSignIn}
}

func (s *Server) userKey(id string) string { return s.cfg.Prefix + "auth/users/" + id }
func (s *Server) emailKey(e string) string { return s.cfg.Prefix + "auth/emails/" + e }
func (s *Server) refreshKey(tok string) string {
	return s.cfg.Prefix + "auth/refresh/" + sha256hex(tok)
}

func sha256hex(s string) string {
	h := sha256.Sum256([]byte(s))
	return hex.EncodeToString(h[:])
}

var (
	errInvalidCreds    = errors.New("invalid email or password")
	errAuthUnavailable = errors.New("cannot verify session right now; try again")
	errSessionRevoked  = errors.New("session revoked; sign in again")
)

// ---- passwords ----

const (
	minPassword = 8
	maxPassword = 256
)

// hashSem bounds concurrent password hashing so a burst of sign-ins cannot
// starve every other request of CPU.
var hashSem = make(chan struct{}, max(1, runtime.NumCPU()))

func hashPassword(pw string, iter int) (string, error) {
	salt := make([]byte, 16)
	rand.Read(salt)
	hashSem <- struct{}{}
	k, err := pbkdf2.Key(sha256.New, pw, salt, iter, 32)
	<-hashSem
	if err != nil {
		return "", err
	}
	return fmt.Sprintf("pbkdf2-sha256$%d$%s$%s", iter, base64.RawStdEncoding.EncodeToString(salt), base64.RawStdEncoding.EncodeToString(k)), nil
}

func checkPassword(pw, encoded string) bool {
	parts := strings.Split(encoded, "$")
	if len(parts) != 4 || parts[0] != "pbkdf2-sha256" {
		return false
	}
	iter, err := strconv.Atoi(parts[1])
	if err != nil || iter < 1 || iter > 10_000_000 {
		return false
	}
	salt, err1 := base64.RawStdEncoding.DecodeString(parts[2])
	want, err2 := base64.RawStdEncoding.DecodeString(parts[3])
	if err1 != nil || err2 != nil {
		return false
	}
	hashSem <- struct{}{}
	got, err := pbkdf2.Key(sha256.New, pw, salt, iter, len(want))
	<-hashSem
	return err == nil && subtle.ConstantTimeCompare(got, want) == 1
}

// dummyHash is checked when an email is unknown, so a failed sign-in takes
// the same time whether or not the account exists.
var (
	dummyOnce sync.Once
	dummyHash string
)

func (s *Server) dummy() string {
	dummyOnce.Do(func() { dummyHash, _ = hashPassword("not-a-real-password", s.cfg.PasswordIter) })
	return dummyHash
}

func normalizeEmail(e string) (string, error) {
	e = strings.ToLower(strings.TrimSpace(e))
	if len(e) > 254 {
		return "", errors.New("email is too long")
	}
	a, err := mail.ParseAddress(e)
	if err != nil || a.Address != e || !strings.Contains(e[strings.LastIndex(e, "@")+1:], ".") {
		return "", errors.New("invalid email address")
	}
	return e, nil
}

func checkNewPassword(pw string) error {
	if n := len([]rune(pw)); n < minPassword || len(pw) > maxPassword {
		return fmt.Errorf("password must be %d to %d characters", minPassword, maxPassword)
	}
	return nil
}

// ---- storage ----

func (s *Server) loadUser(ctx context.Context, id string) (*user, uint64, error) {
	it, err := s.db.Get(ctx, s.userKey(id))
	if err != nil {
		return nil, 0, err
	}
	var u user
	if err := json.Unmarshal(it.Value, &u); err != nil {
		return nil, 0, fmt.Errorf("corrupt user record %s: %w", id, err)
	}
	return &u, it.Version, nil
}

func (s *Server) userByEmail(ctx context.Context, email string) (*user, uint64, error) {
	it, err := s.db.Get(ctx, s.emailKey(email))
	if err != nil {
		return nil, 0, err
	}
	return s.loadUser(ctx, string(it.Value))
}

// createUser registers a new account, enforcing unique emails.
func (s *Server) createUser(ctx context.Context, email, password string, meta map[string]any) (*user, error) {
	hash, err := hashPassword(password, s.cfg.PasswordIter)
	if err != nil {
		return nil, err
	}
	now := time.Now().UTC()
	u := &user{ID: newID(), Email: email, Hash: hash, Metadata: meta, CreatedAt: now, UpdatedAt: now}

	ek := s.emailKey(email)
	ever, err := s.db.Put(ctx, ek, []byte(u.ID), "text/plain", 0, ob.Cond{IfAbsent: true})
	if errors.Is(err, ob.ErrConflict) {
		// Taken, unless a previous sign-up crashed between claiming the
		// email and writing the user: then reclaim it.
		it, gerr := s.db.Get(ctx, ek)
		if gerr != nil {
			return nil, gerr
		}
		if _, _, uerr := s.loadUser(ctx, string(it.Value)); !errors.Is(uerr, ob.ErrNotFound) {
			if uerr != nil {
				return nil, uerr
			}
			return nil, errEmailTaken
		}
		ever, err = s.db.Put(ctx, ek, []byte(u.ID), "text/plain", 0, ob.Cond{IfVersion: it.Version})
		if errors.Is(err, ob.ErrConflict) {
			return nil, errEmailTaken
		}
	}
	if err != nil {
		return nil, err
	}
	b, _ := json.Marshal(u)
	if _, err := s.db.Put(ctx, s.userKey(u.ID), b, "application/json", 0, ob.Cond{IfAbsent: true}); err != nil {
		s.db.Delete(context.WithoutCancel(ctx), ek, ob.Cond{IfVersion: ever})
		return nil, err
	}
	return u, nil
}

var errEmailTaken = errors.New("a user with this email already exists")

// updateUser applies fn to the stored user with compare-and-set, retrying
// on concurrent changes.
func (s *Server) updateUser(ctx context.Context, id string, fn func(*user) error) (*user, error) {
	for range 8 {
		u, ver, err := s.loadUser(ctx, id)
		if err != nil {
			return nil, err
		}
		if err := fn(u); err != nil {
			return nil, err
		}
		u.UpdatedAt = time.Now().UTC()
		b, _ := json.Marshal(u)
		_, err = s.db.Put(ctx, s.userKey(id), b, "application/json", 0, ob.Cond{IfVersion: ver})
		if errors.Is(err, ob.ErrConflict) {
			continue
		}
		if err != nil {
			return nil, err
		}
		s.users.set(id, u.Gen)
		return u, nil
	}
	return nil, ob.ErrConflict
}

// ---- sessions ----

type session struct {
	AccessToken  string     `json:"access_token"`
	TokenType    string     `json:"token_type"`
	ExpiresIn    int        `json:"expires_in"`
	ExpiresAt    int64      `json:"expires_at"`
	RefreshToken string     `json:"refresh_token"`
	User         publicUser `json:"user"`
}

type refreshRec struct {
	UID string `json:"uid"`
	Gen int    `json:"gen"`
}

func (s *Server) issueSession(ctx context.Context, u *user) (*session, error) {
	now := time.Now()
	exp := now.Add(s.cfg.AccessTTL)
	access := s.sig.sign(Claims{Sub: u.ID, Role: RoleAuthenticated, Email: u.Email, Gen: u.Gen, Iat: now.Unix(), Exp: exp.Unix()})
	rb := make([]byte, 32)
	rand.Read(rb)
	refresh := base64.RawURLEncoding.EncodeToString(rb)
	rec, _ := json.Marshal(refreshRec{u.ID, u.Gen})
	if _, err := s.db.Put(ctx, s.refreshKey(refresh), rec, "application/json", s.cfg.RefreshTTL, ob.Cond{IfAbsent: true}); err != nil {
		return nil, err
	}
	return &session{access, "bearer", int(s.cfg.AccessTTL.Seconds()), exp.Unix(), refresh, u.public()}, nil
}

// ---- handlers ----

func (s *Server) handleSignup(w http.ResponseWriter, r *http.Request) {
	p := requireKey(w, r)
	if p == nil {
		return
	}
	if !s.rules.signupOpen() && p.role != RoleService {
		writeError(w, http.StatusForbidden, "signup_disabled", "sign-ups are disabled")
		return
	}
	var req struct {
		Email    string         `json:"email"`
		Password string         `json:"password"`
		Metadata map[string]any `json:"metadata"`
	}
	if !readJSON(w, r, 64<<10, &req) {
		return
	}
	email, err := normalizeEmail(req.Email)
	if err != nil {
		writeError(w, http.StatusBadRequest, "invalid_email", err.Error())
		return
	}
	if err := checkNewPassword(req.Password); err != nil {
		writeError(w, http.StatusBadRequest, "weak_password", err.Error())
		return
	}
	u, err := s.createUser(r.Context(), email, req.Password, req.Metadata)
	if errors.Is(err, errEmailTaken) {
		writeError(w, http.StatusConflict, "user_exists", err.Error())
		return
	}
	if err != nil {
		s.dbError(w, r, err)
		return
	}
	sess, err := s.issueSession(r.Context(), u)
	if err != nil {
		s.dbError(w, r, err)
		return
	}
	s.log.Info("user signed up", "user", u.ID)
	writeJSON(w, http.StatusOK, sess)
}

func (s *Server) handleToken(w http.ResponseWriter, r *http.Request) {
	if requireKey(w, r) == nil {
		return
	}
	var req struct {
		GrantType    string `json:"grant_type"`
		Email        string `json:"email"`
		Password     string `json:"password"`
		RefreshToken string `json:"refresh_token"`
	}
	if !readJSON(w, r, 64<<10, &req) {
		return
	}
	switch req.GrantType {
	case "password":
		s.passwordGrant(w, r, req.Email, req.Password)
	case "refresh_token":
		s.refreshGrant(w, r, req.RefreshToken)
	default:
		writeError(w, http.StatusBadRequest, "bad_grant", `grant_type must be "password" or "refresh_token"`)
	}
}

func (s *Server) passwordGrant(w http.ResponseWriter, r *http.Request, email, password string) {
	ctx := r.Context()
	email, eerr := normalizeEmail(email)
	var u *user
	var ver uint64
	var err error
	if eerr == nil && len(password) <= maxPassword {
		u, ver, err = s.userByEmail(ctx, email)
		if err != nil && !errors.Is(err, ob.ErrNotFound) {
			s.dbError(w, r, err)
			return
		}
	}
	if u == nil {
		checkPassword(password, s.dummy())
		writeError(w, http.StatusBadRequest, "invalid_credentials", errInvalidCreds.Error())
		return
	}
	if !checkPassword(password, u.Hash) {
		writeError(w, http.StatusBadRequest, "invalid_credentials", errInvalidCreds.Error())
		return
	}
	// Record the sign-in; best effort (a concurrent change wins).
	now := time.Now().UTC()
	u.LastSignIn = &now
	b, _ := json.Marshal(u)
	s.db.Put(ctx, s.userKey(u.ID), b, "application/json", 0, ob.Cond{IfVersion: ver})
	sess, err := s.issueSession(ctx, u)
	if err != nil {
		s.dbError(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, sess)
}

func (s *Server) refreshGrant(w http.ResponseWriter, r *http.Request, tok string) {
	ctx := r.Context()
	bad := func() {
		writeError(w, http.StatusUnauthorized, "invalid_refresh_token", "refresh token is invalid, expired or already used")
	}
	if tok == "" || len(tok) > 128 {
		bad()
		return
	}
	key := s.refreshKey(tok)
	it, err := s.db.Get(ctx, key)
	if errors.Is(err, ob.ErrNotFound) {
		bad()
		return
	}
	if err != nil {
		s.dbError(w, r, err)
		return
	}
	// Consume it: only one of several concurrent refreshes can win.
	if err := s.db.Delete(ctx, key, ob.Cond{IfVersion: it.Version}); err != nil {
		if errors.Is(err, ob.ErrConflict) || errors.Is(err, ob.ErrNotFound) {
			bad()
			return
		}
		s.dbError(w, r, err)
		return
	}
	var rec refreshRec
	json.Unmarshal(it.Value, &rec)
	u, _, err := s.loadUser(ctx, rec.UID)
	if errors.Is(err, ob.ErrNotFound) {
		bad()
		return
	}
	if err != nil {
		s.dbError(w, r, err)
		return
	}
	if u.Gen != rec.Gen {
		bad()
		return
	}
	sess, err := s.issueSession(ctx, u)
	if err != nil {
		s.dbError(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, sess)
}

func (s *Server) handleLogout(w http.ResponseWriter, r *http.Request) {
	p := requireKey(w, r)
	if p == nil {
		return
	}
	var req struct {
		RefreshToken string `json:"refresh_token"`
		Scope        string `json:"scope"` // "local" (default) or "global"
	}
	if r.ContentLength != 0 && !readJSON(w, r, 64<<10, &req) {
		return
	}
	if req.RefreshToken != "" && len(req.RefreshToken) <= 128 {
		if err := s.db.Delete(r.Context(), s.refreshKey(req.RefreshToken), ob.Cond{}); err != nil && !errors.Is(err, ob.ErrNotFound) {
			s.dbError(w, r, err)
			return
		}
	}
	if req.Scope == "global" {
		if p.uid == "" {
			writeError(w, http.StatusUnauthorized, "not_signed_in", "global sign-out needs the user's access token")
			return
		}
		if _, err := s.updateUser(r.Context(), p.uid, func(u *user) error { u.Gen++; return nil }); err != nil {
			s.dbError(w, r, err)
			return
		}
	}
	w.WriteHeader(http.StatusNoContent)
}

func (s *Server) requireUser(w http.ResponseWriter, r *http.Request) *principal {
	p := requireKey(w, r)
	if p == nil {
		return nil
	}
	if p.uid == "" {
		writeError(w, http.StatusUnauthorized, "not_signed_in", "sign in first: send the user's access token as the bearer token")
		return nil
	}
	return p
}

func (s *Server) handleGetUser(w http.ResponseWriter, r *http.Request) {
	p := s.requireUser(w, r)
	if p == nil {
		return
	}
	u, _, err := s.loadUser(r.Context(), p.uid)
	if err != nil {
		s.dbError(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, u.public())
}

func (s *Server) handleUpdateUser(w http.ResponseWriter, r *http.Request) {
	p := s.requireUser(w, r)
	if p == nil {
		return
	}
	var req struct {
		Password        *string        `json:"password"`
		CurrentPassword string         `json:"current_password"`
		Metadata        map[string]any `json:"metadata"`
	}
	if !readJSON(w, r, 64<<10, &req) {
		return
	}
	var newHash string
	if req.Password != nil {
		if err := checkNewPassword(*req.Password); err != nil {
			writeError(w, http.StatusBadRequest, "weak_password", err.Error())
			return
		}
		var err error
		if newHash, err = hashPassword(*req.Password, s.cfg.PasswordIter); err != nil {
			s.dbError(w, r, err)
			return
		}
	}
	errWrongPw := errors.New("current_password is wrong")
	u, err := s.updateUser(r.Context(), p.uid, func(u *user) error {
		if newHash != "" {
			// A stolen access token alone must not be able to take over the account.
			if !checkPassword(req.CurrentPassword, u.Hash) {
				return errWrongPw
			}
			u.Hash = newHash
			u.Gen++ // sign out every other session
		}
		if req.Metadata != nil {
			u.Metadata = req.Metadata
		}
		return nil
	})
	if errors.Is(err, errWrongPw) {
		writeError(w, http.StatusBadRequest, "invalid_credentials", err.Error())
		return
	}
	if err != nil {
		s.dbError(w, r, err)
		return
	}
	if newHash == "" {
		writeJSON(w, http.StatusOK, map[string]any{"user": u.public()})
		return
	}
	// Other sessions are now revoked; hand this one a fresh session.
	sess, err := s.issueSession(r.Context(), u)
	if err != nil {
		s.dbError(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"user": u.public(), "session": sess})
}

// ---- admin ----

func (s *Server) handleListUsers(w http.ResponseWriter, r *http.Request) {
	limit, after, ok := pageParams(w, r)
	if !ok {
		return
	}
	prefix := s.userKey("")
	cursor := ""
	if after != "" {
		cursor = prefix + after
	}
	items, next, err := s.db.Scan(r.Context(), prefix, cursor, limit)
	if err != nil {
		s.dbError(w, r, err)
		return
	}
	out := make([]publicUser, 0, len(items))
	for _, it := range items {
		var u user
		if json.Unmarshal(it.Value, &u) == nil {
			out = append(out, u.public())
		}
	}
	writeJSON(w, http.StatusOK, map[string]any{"users": out, "next": strings.TrimPrefix(next, prefix)})
}

// userID returns the {id} path value, or "" after answering 404 for one
// that cannot name a user.
func userID(w http.ResponseWriter, r *http.Request) string {
	id := r.PathValue("id")
	if !validID(id) {
		writeError(w, http.StatusNotFound, "not_found", "not found")
		return ""
	}
	return id
}

func (s *Server) handleAdminGetUser(w http.ResponseWriter, r *http.Request) {
	id := userID(w, r)
	if id == "" {
		return
	}
	u, _, err := s.loadUser(r.Context(), id)
	if err != nil {
		s.dbError(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, u.public())
}

func (s *Server) handleAdminCreateUser(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Email    string         `json:"email"`
		Password string         `json:"password"`
		Metadata map[string]any `json:"metadata"`
	}
	if !readJSON(w, r, 64<<10, &req) {
		return
	}
	email, err := normalizeEmail(req.Email)
	if err != nil {
		writeError(w, http.StatusBadRequest, "invalid_email", err.Error())
		return
	}
	if err := checkNewPassword(req.Password); err != nil {
		writeError(w, http.StatusBadRequest, "weak_password", err.Error())
		return
	}
	u, err := s.createUser(r.Context(), email, req.Password, req.Metadata)
	if errors.Is(err, errEmailTaken) {
		writeError(w, http.StatusConflict, "user_exists", err.Error())
		return
	}
	if err != nil {
		s.dbError(w, r, err)
		return
	}
	writeJSON(w, http.StatusCreated, u.public())
}

func (s *Server) handleAdminDeleteUser(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	id := userID(w, r)
	if id == "" {
		return
	}
	u, _, err := s.loadUser(ctx, id)
	if err != nil {
		s.dbError(w, r, err)
		return
	}
	if err := s.db.Delete(ctx, s.userKey(id), ob.Cond{}); err != nil {
		s.dbError(w, r, err)
		return
	}
	s.users.forget(id)
	// Free the email only if it still points at this user.
	if it, err := s.db.Get(ctx, s.emailKey(u.Email)); err == nil && string(it.Value) == id {
		s.db.Delete(ctx, s.emailKey(u.Email), ob.Cond{IfVersion: it.Version})
	}
	s.log.Info("user deleted", "user", id)
	w.WriteHeader(http.StatusNoContent)
}

func (s *Server) handleAdminLogoutUser(w http.ResponseWriter, r *http.Request) {
	id := userID(w, r)
	if id == "" {
		return
	}
	if _, err := s.updateUser(r.Context(), id, func(u *user) error { u.Gen++; return nil }); err != nil {
		s.dbError(w, r, err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

// ---- token revocation cache ----

// userCache remembers each user's session generation briefly, so access
// tokens are checked against deletions and global sign-outs without a
// database read on every request. A revoked token stops working on this
// gateway at once and on other gateways within userCacheTTL.
type userCache struct {
	mu sync.Mutex
	m  map[string]cachedUser
}

type cachedUser struct {
	gen    int
	exists bool
	at     time.Time
}

const userCacheTTL = 15 * time.Second

func newUserCache() *userCache { return &userCache{m: map[string]cachedUser{}} }

func (c *userCache) set(id string, gen int) {
	c.mu.Lock()
	c.m[id] = cachedUser{gen, true, time.Now()}
	c.mu.Unlock()
}

func (c *userCache) forget(id string) {
	c.mu.Lock()
	c.m[id] = cachedUser{exists: false, at: time.Now()}
	c.mu.Unlock()
}

func (c *userCache) check(ctx context.Context, s *Server, id string, gen int) error {
	c.mu.Lock()
	e, ok := c.m[id]
	c.mu.Unlock()
	if !ok || time.Since(e.at) > userCacheTTL {
		u, _, err := s.loadUser(ctx, id)
		switch {
		case err == nil:
			e = cachedUser{u.Gen, true, time.Now()}
		case errors.Is(err, ob.ErrNotFound):
			e = cachedUser{exists: false, at: time.Now()}
		case ok:
			// Database hiccup: trust the stale entry rather than signing everyone out.
		default:
			return errAuthUnavailable
		}
		c.mu.Lock()
		if len(c.m) > 100_000 {
			clear(c.m)
		}
		c.m[id] = e
		c.mu.Unlock()
	}
	if !e.exists || e.gen != gen {
		return errSessionRevoked
	}
	return nil
}
