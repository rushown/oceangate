package gate

import (
	"bytes"
	"encoding/json"
	"fmt"
	"os"
	"regexp"
	"sort"
)

// Access levels, from most to least open.
const (
	Public        = "public"        // anyone with the anon key (files: anyone at all)
	Authenticated = "authenticated" // any signed-in user
	Owner         = "owner"         // the user who created the document / owns the path
	Service       = "service"       // only the service key
)

// Rule is the access policy for one collection or bucket.
type Rule struct {
	Read   string `json:"read,omitempty"`
	Create string `json:"create,omitempty"`
	Update string `json:"update,omitempty"`
	Delete string `json:"delete,omitempty"`
	// Write is shorthand for create, update and delete.
	Write string `json:"write,omitempty"`
}

// Rules is the gateway's access configuration (rules.json).
type Rules struct {
	Collections map[string]Rule `json:"collections"`
	Buckets     map[string]Rule `json:"buckets"`
	// Default applies to collections and buckets not listed. Unless set,
	// they are reachable only with the service key.
	Default *Rule `json:"default,omitempty"`
	// Signup allows anyone to create an account (default true).
	Signup *bool `json:"signup,omitempty"`
}

var nameRE = regexp.MustCompile(`^[a-zA-Z0-9_-]{1,64}$`)

func validLevel(l string) bool {
	switch l {
	case Public, Authenticated, Owner, Service:
		return true
	}
	return false
}

// normalize fills Write shorthand and defaults, and validates levels.
func (r Rule) normalize(def Rule) (Rule, error) {
	if r.Write != "" {
		for _, p := range []*string{&r.Create, &r.Update, &r.Delete} {
			if *p == "" {
				*p = r.Write
			}
		}
	}
	for _, p := range []struct {
		v   *string
		def string
	}{{&r.Read, def.Read}, {&r.Create, def.Create}, {&r.Update, def.Update}, {&r.Delete, def.Delete}} {
		if *p.v == "" {
			*p.v = p.def
		}
		if !validLevel(*p.v) {
			return r, fmt.Errorf("unknown access level %q (want public, authenticated, owner or service)", *p.v)
		}
	}
	r.Write = ""
	return r, nil
}

var serviceOnly = Rule{Read: Service, Create: Service, Update: Service, Delete: Service}

// LoadRules reads a rules file; an empty path means service-only defaults.
func LoadRules(path string) (*Rules, error) {
	if path == "" {
		return ParseRules(nil)
	}
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	r, err := ParseRules(b)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	return r, nil
}

// ParseRules validates rules JSON; empty input means service-only defaults.
func ParseRules(b []byte) (*Rules, error) {
	r := &Rules{}
	if len(b) > 0 {
		dec := json.NewDecoder(bytes.NewReader(b))
		dec.DisallowUnknownFields() // catch typos like "colections"
		if err := dec.Decode(r); err != nil {
			return nil, err
		}
	}
	return r, r.prepare()
}

func (r *Rules) prepare() error {
	def := serviceOnly
	if r.Default != nil {
		d, err := r.Default.normalize(serviceOnly)
		if err != nil {
			return fmt.Errorf("default: %w", err)
		}
		def = d
	}
	r.Default = &def
	for kind, m := range map[string]map[string]Rule{"collection": r.Collections, "bucket": r.Buckets} {
		for name, rule := range m {
			if !nameRE.MatchString(name) {
				return fmt.Errorf("%s name %q: use 1-64 letters, digits, _ or -", kind, name)
			}
			n, err := rule.normalize(def)
			if err != nil {
				return fmt.Errorf("%s %q: %w", kind, name, err)
			}
			m[name] = n
		}
	}
	if r.Collections == nil {
		r.Collections = map[string]Rule{}
	}
	if r.Buckets == nil {
		r.Buckets = map[string]Rule{}
	}
	return nil
}

func (r *Rules) collection(name string) Rule {
	if c, ok := r.Collections[name]; ok {
		return c
	}
	return *r.Default
}

func (r *Rules) bucket(name string) Rule {
	if b, ok := r.Buckets[name]; ok {
		return b
	}
	return *r.Default
}

func (r *Rules) signupOpen() bool { return r.Signup == nil || *r.Signup }

func (r *Rules) names() (collections, buckets []string) {
	for n := range r.Collections {
		collections = append(collections, n)
	}
	for n := range r.Buckets {
		buckets = append(buckets, n)
	}
	sort.Strings(collections)
	sort.Strings(buckets)
	return
}

// allow reports whether p may act at level on something owned by owner
// ("" for a new or ownerless item).
func allow(level string, p *principal, owner string) bool {
	if p.role == RoleService {
		return true
	}
	switch level {
	case Public:
		return true
	case Authenticated:
		return p.uid != ""
	case Owner:
		return p.uid != "" && p.uid == owner
	}
	return false
}

// allowCreate reports whether p may create under level. Owner-level
// creation needs a user, who becomes the owner.
func allowCreate(level string, p *principal) bool {
	if p.role == RoleService {
		return true
	}
	switch level {
	case Public:
		return true
	case Authenticated, Owner:
		return p.uid != ""
	}
	return false
}
