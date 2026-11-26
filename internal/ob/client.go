// Package ob is a small OceanBase HTTP client used by the gateway.
//
// It spreads requests across the configured nodes and fails over to the
// next node when one is unreachable. Reads fail over on any transport
// error; writes fail over only when the connection could not be made, so a
// write is never sent twice.
package ob

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"sync/atomic"
	"time"
)

var (
	ErrNotFound = errors.New("oceanbase: not found")
	// ErrConflict is returned when an If-Match / If-None-Match condition fails.
	ErrConflict = errors.New("oceanbase: precondition failed")
)

// Client talks to one OceanBase cluster.
type Client struct {
	urls  []string
	token string
	hc    *http.Client
	next  atomic.Uint32
}

type Options struct {
	URLs    []string
	Token   string
	TLS     *tls.Config
	Timeout time.Duration
}

func New(o Options) (*Client, error) {
	if len(o.URLs) == 0 {
		return nil, errors.New("oceanbase: no node URLs")
	}
	for i, u := range o.URLs {
		pu, err := url.Parse(u)
		if err != nil || (pu.Scheme != "http" && pu.Scheme != "https") || pu.Host == "" {
			return nil, fmt.Errorf("oceanbase: bad node URL %q", u)
		}
		o.URLs[i] = strings.TrimRight(u, "/")
	}
	if o.Timeout <= 0 {
		o.Timeout = 10 * time.Second
	}
	tr := &http.Transport{
		TLSClientConfig:     o.TLS,
		DialContext:         (&net.Dialer{Timeout: 3 * time.Second, KeepAlive: 30 * time.Second}).DialContext,
		MaxIdleConns:        1024,
		MaxIdleConnsPerHost: 256,
		IdleConnTimeout:     90 * time.Second,
		ForceAttemptHTTP2:   true,
	}
	hc := &http.Client{
		Transport: tr,
		Timeout:   o.Timeout,
		// Never follow redirects: a redirected write could be replayed as a
		// GET, and a redirect could carry the token to another key or host.
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}
	return &Client{urls: o.URLs, token: o.Token, hc: hc}, nil
}

// Item is a stored value.
type Item struct {
	Key         string
	Value       []byte
	ContentType string
	Version     uint64
}

// Cond is an optional write precondition.
type Cond struct {
	IfVersion uint64 // write only if this is the current version
	IfAbsent  bool   // write only if the key does not exist
}

func (c Cond) apply(h http.Header) {
	switch {
	case c.IfAbsent:
		h.Set("If-None-Match", "*")
	case c.IfVersion != 0:
		h.Set("If-Match", `"`+strconv.FormatUint(c.IfVersion, 16)+`"`)
	}
}

// Do sends a request to the cluster with failover. path includes the query
// string. body may be nil; it is re-sent on failover, so it is a []byte.
func (c *Client) Do(ctx context.Context, method, path string, body []byte, h http.Header) (*http.Response, error) {
	idempotent := method == http.MethodGet || method == http.MethodHead
	start := int(c.next.Add(1))
	var lastErr error
	for i := range c.urls {
		u := c.urls[(start+i)%len(c.urls)]
		var rd io.Reader
		if body != nil {
			rd = bytes.NewReader(body)
		}
		req, err := http.NewRequestWithContext(ctx, method, u+path, rd)
		if err != nil {
			return nil, err
		}
		for k, v := range h {
			req.Header[k] = v
		}
		if c.token != "" {
			req.Header.Set("Authorization", "Bearer "+c.token)
		}
		resp, err := c.hc.Do(req)
		if err == nil {
			if resp.StatusCode == http.StatusServiceUnavailable && idempotent && i < len(c.urls)-1 {
				resp.Body.Close()
				lastErr = fmt.Errorf("oceanbase %s: 503", u)
				continue
			}
			return resp, nil
		}
		lastErr = err
		if ctx.Err() != nil {
			return nil, err
		}
		if !idempotent && !isDialError(err) {
			return nil, err // may have reached the server: don't resend
		}
	}
	return nil, fmt.Errorf("oceanbase: no node reachable: %w", lastErr)
}

func isDialError(err error) bool {
	var op *net.OpError
	return errors.As(err, &op) && op.Op == "dial"
}

func kvPath(key string) string {
	// Keep "/" so hierarchical keys read naturally in OceanBase; escape the rest.
	parts := strings.Split(key, "/")
	for i, p := range parts {
		parts[i] = url.PathEscape(p)
	}
	return "/v1/kv/" + strings.Join(parts, "/")
}

// errorFrom turns a non-2xx response into an error and closes it.
func errorFrom(resp *http.Response) error {
	defer resp.Body.Close()
	b, _ := io.ReadAll(io.LimitReader(resp.Body, 4096))
	var e struct{ Error string }
	json.Unmarshal(b, &e)
	switch resp.StatusCode {
	case http.StatusNotFound:
		return ErrNotFound
	case http.StatusPreconditionFailed:
		return ErrConflict
	}
	if e.Error == "" {
		e.Error = strings.TrimSpace(string(b))
	}
	return &StatusError{Code: resp.StatusCode, Msg: e.Error}
}

// StatusError is an unexpected OceanBase response.
type StatusError struct {
	Code int
	Msg  string
}

func (e *StatusError) Error() string { return fmt.Sprintf("oceanbase: %d %s", e.Code, e.Msg) }

func (c *Client) Get(ctx context.Context, key string) (*Item, error) {
	resp, err := c.Do(ctx, http.MethodGet, kvPath(key), nil, nil)
	if err != nil {
		return nil, err
	}
	if resp.StatusCode != http.StatusOK {
		return nil, errorFrom(resp)
	}
	defer resp.Body.Close()
	v, err := io.ReadAll(resp.Body)
	if err != nil {
		return nil, err
	}
	ver, _ := strconv.ParseUint(resp.Header.Get("X-Ocean-Version"), 10, 64)
	return &Item{Key: key, Value: v, ContentType: resp.Header.Get("Content-Type"), Version: ver}, nil
}

// Put writes value and returns its new version. ttl 0 means no expiry.
func (c *Client) Put(ctx context.Context, key string, value []byte, contentType string, ttl time.Duration, cond Cond) (uint64, error) {
	p := kvPath(key)
	if ttl > 0 {
		p += "?ttl=" + url.QueryEscape(ttl.String())
	}
	h := http.Header{}
	if contentType != "" {
		h.Set("Content-Type", contentType)
	}
	cond.apply(h)
	if value == nil {
		value = []byte{}
	}
	resp, err := c.Do(ctx, http.MethodPut, p, value, h)
	if err != nil {
		return 0, err
	}
	return versionFrom(resp)
}

func (c *Client) Delete(ctx context.Context, key string, cond Cond) error {
	h := http.Header{}
	cond.apply(h)
	resp, err := c.Do(ctx, http.MethodDelete, kvPath(key), nil, h)
	if err != nil {
		return err
	}
	_, err = versionFrom(resp)
	return err
}

func versionFrom(resp *http.Response) (uint64, error) {
	if resp.StatusCode != http.StatusOK {
		return 0, errorFrom(resp)
	}
	defer resp.Body.Close()
	var out struct{ Version string }
	if err := json.NewDecoder(resp.Body).Decode(&out); err != nil {
		return 0, err
	}
	return strconv.ParseUint(out.Version, 10, 64)
}

// Scan returns up to limit live keys with prefix after the cursor, in key
// order, and the cursor for the next page ("" when done).
func (c *Client) Scan(ctx context.Context, prefix, after string, limit int) ([]Item, string, error) {
	q := url.Values{"prefix": {prefix}, "limit": {strconv.Itoa(limit)}}
	if after != "" {
		q.Set("after", after)
	}
	resp, err := c.Do(ctx, http.MethodGet, "/v1/scan?"+q.Encode(), nil, nil)
	if err != nil {
		return nil, "", err
	}
	if resp.StatusCode != http.StatusOK {
		return nil, "", errorFrom(resp)
	}
	defer resp.Body.Close()
	var out struct {
		Items []struct {
			Key, Value, Version string
			ValueB64            []byte `json:"value_b64"`
		}
		Next string
	}
	if err := json.NewDecoder(resp.Body).Decode(&out); err != nil {
		return nil, "", err
	}
	items := make([]Item, len(out.Items))
	for i, it := range out.Items {
		v, _ := strconv.ParseUint(it.Version, 10, 64)
		val := []byte(it.Value)
		if it.ValueB64 != nil {
			val = it.ValueB64
		}
		items[i] = Item{Key: it.Key, Value: val, Version: v}
	}
	return items, out.Next, nil
}

// Ready reports whether any node is ready.
func (c *Client) Ready(ctx context.Context) error {
	resp, err := c.Do(ctx, http.MethodGet, "/ready", nil, nil)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	io.Copy(io.Discard, resp.Body)
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("oceanbase not ready: %s", resp.Status)
	}
	return nil
}
