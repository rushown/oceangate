// Command oceangate runs the OceanGate HTTP gateway in front of an
// OceanBase cluster.
//
//	oceangate [serve]   run the gateway for one app (flags or OCEANGATE_* env)
//	oceangate platform  run many projects with the developer console at /
//	oceangate secret    print a new random secret
//	oceangate keys      print the anon and service API keys for OCEANGATE_SECRET
package main

import (
	"context"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"errors"
	"flag"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"os"
	"os/signal"
	"strconv"
	"strings"
	"syscall"
	"time"

	"oceangate/internal/gate"
	"oceangate/internal/ob"
	"oceangate/internal/platform"
)

func main() {
	cmd, args := "serve", os.Args[1:]
	if len(args) > 0 && !strings.HasPrefix(args[0], "-") {
		cmd, args = args[0], args[1:]
	}
	var err error
	switch cmd {
	case "serve":
		err = serve(args)
	case "platform":
		err = platformCmd(args)
	case "secret":
		b := make([]byte, 32)
		rand.Read(b)
		fmt.Println(base64.RawURLEncoding.EncodeToString(b))
	case "keys":
		err = keys(args)
	case "health":
		err = health()
	case "help", "-h", "--help":
		usage()
	default:
		fmt.Fprintf(os.Stderr, "oceangate: unknown command %q\n\n", cmd)
		usage()
		os.Exit(2)
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, "oceangate:", err)
		os.Exit(1)
	}
}

func usage() {
	fmt.Fprint(os.Stderr, `usage:
  oceangate [serve] [flags]   run the gateway for one app (oceangate serve -h lists flags)
  oceangate platform [flags]  run many projects with a developer console at /
  oceangate secret            print a new random secret for OCEANGATE_SECRET
  oceangate keys              print the anon and service keys for the secret
  oceangate health            exit 0 if the local gateway answers /health (container health checks)
`)
}

// env returns the environment variable or a default.
func env(k, def string) string {
	if v, ok := os.LookupEnv(k); ok {
		return v
	}
	return def
}

func envBool(k string, def bool) bool {
	if v, err := strconv.ParseBool(os.Getenv(k)); err == nil {
		return v
	}
	return def
}

func envInt(k string, def int) int {
	if v, err := strconv.Atoi(os.Getenv(k)); err == nil {
		return v
	}
	return def
}

func envDur(k string, def time.Duration) time.Duration {
	if v, err := time.ParseDuration(os.Getenv(k)); err == nil {
		return v
	}
	return def
}

// secret reads the HMAC secret from OCEANGATE_SECRET or the file named by
// OCEANGATE_SECRET_FILE (for Docker/Kubernetes secrets).
func secret() (string, error) {
	if f := os.Getenv("OCEANGATE_SECRET_FILE"); f != "" {
		b, err := os.ReadFile(f)
		if err != nil {
			return "", err
		}
		return strings.TrimSpace(string(b)), nil
	}
	s := os.Getenv("OCEANGATE_SECRET")
	if s == "" {
		return "", errors.New("set OCEANGATE_SECRET (or OCEANGATE_SECRET_FILE); generate one with `oceangate secret`")
	}
	return s, nil
}

// health checks the gateway on OCEANGATE_ADDR, for container health checks
// in images without curl.
func health() error {
	addr := env("OCEANGATE_ADDR", ":8080")
	host, port, err := net.SplitHostPort(addr)
	if err != nil {
		return err
	}
	if host == "" || host == "0.0.0.0" || host == "::" {
		host = "127.0.0.1"
	}
	scheme := "http"
	hc := &http.Client{Timeout: 3 * time.Second}
	if os.Getenv("OCEANGATE_TLS_CERT") != "" {
		scheme = "https"
		hc.Transport = &http.Transport{TLSClientConfig: &tls.Config{InsecureSkipVerify: true}} // local probe of our own listener
	}
	resp, err := hc.Get(scheme + "://" + net.JoinHostPort(host, port) + "/health")
	if err != nil {
		return err
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("health: %s", resp.Status)
	}
	return nil
}

func keys(args []string) error {
	fs := flag.NewFlagSet("keys", flag.ExitOnError)
	fs.Parse(args)
	s, err := secret()
	if err != nil {
		return err
	}
	if len(s) < 32 {
		return errors.New("the secret must be at least 32 characters")
	}
	anon, service := gate.APIKeys(s)
	fmt.Printf("anon key (safe for browsers):\n%s\n\nservice key (servers only; bypasses every rule):\n%s\n", anon, service)
	return nil
}

// common holds the flags both serve and platform take.
type common struct {
	addr, obURLs, obCA, tlsCert, tlsKey, logLevel, logFormat string
	obTimeout, accessTTL, refreshTTL                         time.Duration
	trustProxy                                               bool
	authRate                                                 int
	maxDoc, maxFile                                          int64
}

func (c *common) register(fs *flag.FlagSet) {
	fs.StringVar(&c.addr, "addr", env("OCEANGATE_ADDR", ":8080"), "listen address (OCEANGATE_ADDR)")
	fs.StringVar(&c.obURLs, "oceanbase", env("OCEANBASE_URLS", ""), "comma-separated OceanBase node URLs (OCEANBASE_URLS)")
	fs.StringVar(&c.obCA, "oceanbase-ca", env("OCEANBASE_CA_FILE", ""), "PEM CA bundle for OceanBase TLS (OCEANBASE_CA_FILE)")
	fs.DurationVar(&c.obTimeout, "oceanbase-timeout", envDur("OCEANBASE_TIMEOUT", 10*time.Second), "per-request OceanBase timeout (OCEANBASE_TIMEOUT)")
	fs.BoolVar(&c.trustProxy, "trust-proxy", envBool("OCEANGATE_TRUST_PROXY", false), "take client IPs from X-Forwarded-For (OCEANGATE_TRUST_PROXY)")
	fs.DurationVar(&c.accessTTL, "access-ttl", envDur("OCEANGATE_ACCESS_TTL", time.Hour), "access token lifetime (OCEANGATE_ACCESS_TTL)")
	fs.DurationVar(&c.refreshTTL, "refresh-ttl", envDur("OCEANGATE_REFRESH_TTL", 30*24*time.Hour), "refresh token lifetime (OCEANGATE_REFRESH_TTL)")
	fs.IntVar(&c.authRate, "auth-rate", envInt("OCEANGATE_AUTH_RATE", 30), "sign-in attempts per IP per minute; negative disables (OCEANGATE_AUTH_RATE)")
	fs.Int64Var(&c.maxDoc, "max-doc-bytes", int64(envInt("OCEANGATE_MAX_DOC_BYTES", 1<<20)), "largest JSON document (OCEANGATE_MAX_DOC_BYTES)")
	fs.Int64Var(&c.maxFile, "max-file-bytes", int64(envInt("OCEANGATE_MAX_FILE_BYTES", 16<<20)), "largest file (OCEANGATE_MAX_FILE_BYTES)")
	fs.StringVar(&c.tlsCert, "tls-cert", env("OCEANGATE_TLS_CERT", ""), "serve HTTPS with this certificate (OCEANGATE_TLS_CERT)")
	fs.StringVar(&c.tlsKey, "tls-key", env("OCEANGATE_TLS_KEY", ""), "private key for -tls-cert (OCEANGATE_TLS_KEY)")
	fs.StringVar(&c.logLevel, "log-level", env("OCEANGATE_LOG_LEVEL", "info"), "debug, info, warn or error (OCEANGATE_LOG_LEVEL)")
	fs.StringVar(&c.logFormat, "log-format", env("OCEANGATE_LOG_FORMAT", "json"), "json or text (OCEANGATE_LOG_FORMAT)")
}

// setup builds the logger, reads the secret and connects to OceanBase.
func (c *common) setup() (*slog.Logger, string, *ob.Client, error) {
	var lvl slog.Level
	if err := lvl.UnmarshalText([]byte(c.logLevel)); err != nil {
		return nil, "", nil, fmt.Errorf("log level: %w", err)
	}
	hopts := &slog.HandlerOptions{Level: lvl}
	var log *slog.Logger
	switch c.logFormat {
	case "json":
		log = slog.New(slog.NewJSONHandler(os.Stderr, hopts))
	case "text":
		log = slog.New(slog.NewTextHandler(os.Stderr, hopts))
	default:
		return nil, "", nil, fmt.Errorf("log format %q: want json or text", c.logFormat)
	}
	slog.SetDefault(log)

	sec, err := secret()
	if err != nil {
		return nil, "", nil, err
	}
	if c.obURLs == "" {
		return nil, "", nil, errors.New("set OCEANBASE_URLS (or -oceanbase) to the OceanBase node URLs")
	}
	if (c.tlsCert == "") != (c.tlsKey == "") {
		return nil, "", nil, errors.New("-tls-cert and -tls-key go together")
	}
	var obTLS *tls.Config
	if c.obCA != "" {
		pem, err := os.ReadFile(c.obCA)
		if err != nil {
			return nil, "", nil, err
		}
		pool := x509.NewCertPool()
		if !pool.AppendCertsFromPEM(pem) {
			return nil, "", nil, fmt.Errorf("%s: no PEM certificates", c.obCA)
		}
		obTLS = &tls.Config{RootCAs: pool, MinVersion: tls.VersionTLS12}
	}
	db, err := ob.New(ob.Options{URLs: splitList(c.obURLs), Token: os.Getenv("OCEANBASE_TOKEN"), TLS: obTLS, Timeout: c.obTimeout})
	if err != nil {
		return nil, "", nil, err
	}
	return log, sec, db, nil
}

func serve(args []string) error {
	fs := flag.NewFlagSet("serve", flag.ExitOnError)
	var c common
	c.register(fs)
	rulesPath := fs.String("rules", env("OCEANGATE_RULES", ""), "access rules JSON file; empty = service key only (OCEANGATE_RULES)")
	prefix := fs.String("prefix", env("OCEANGATE_PREFIX", "og/"), "key namespace in OceanBase (OCEANGATE_PREFIX)")
	cors := fs.String("cors", env("OCEANGATE_CORS_ORIGINS", ""), `comma-separated allowed browser origins, or "*" (OCEANGATE_CORS_ORIGINS)`)
	fs.Parse(args)

	log, sec, db, err := c.setup()
	if err != nil {
		return err
	}
	rules, err := gate.LoadRules(*rulesPath)
	if err != nil {
		return fmt.Errorf("rules: %w", err)
	}
	gw, err := gate.New(gate.Config{
		DB: db, Secret: sec, Rules: rules, Prefix: *prefix,
		CORSOrigins: splitList(*cors), TrustProxy: c.trustProxy,
		AccessTTL: c.accessTTL, RefreshTTL: c.refreshTTL, AuthRate: c.authRate,
		MaxDocBytes: c.maxDoc, MaxFileSize: c.maxFile, Log: log,
	})
	if err != nil {
		return err
	}
	if len(rules.Collections) == 0 && len(rules.Buckets) == 0 {
		log.Warn("no rules file: every collection and bucket needs the service key (set OCEANGATE_RULES)")
	}
	return run(&c, log, gw, gw.Close, "mode", "single", "collections", len(rules.Collections), "buckets", len(rules.Buckets))
}

// platform runs the multi-project gateway with the developer console.
func platformCmd(args []string) error {
	fs := flag.NewFlagSet("platform", flag.ExitOnError)
	var c common
	c.register(fs)
	maxProjects := fs.Int("max-projects", envInt("OCEANGATE_MAX_PROJECTS", 10), "projects per developer account (OCEANGATE_MAX_PROJECTS)")
	signup := fs.Bool("signup", envBool("OCEANGATE_DEV_SIGNUP", true), "let anyone create a developer account (OCEANGATE_DEV_SIGNUP)")
	fs.Parse(args)

	log, sec, db, err := c.setup()
	if err != nil {
		return err
	}
	pf, err := platform.New(platform.Config{
		DB: db, Secret: sec, Log: log, MaxProjects: *maxProjects, Signup: signup,
		AccessTTL: c.accessTTL, RefreshTTL: c.refreshTTL, AuthRate: c.authRate, TrustProxy: c.trustProxy,
		MaxDocBytes: c.maxDoc, MaxFileSize: c.maxFile,
	})
	if err != nil {
		return err
	}
	return run(&c, log, pf, pf.Close, "mode", "platform", "console", "/")
}

// run serves h until SIGINT/SIGTERM, then shuts down gracefully.
func run(c *common, log *slog.Logger, h http.Handler, closeStreams func(), attrs ...any) error {
	srv := &http.Server{
		Addr:              c.addr,
		Handler:           h,
		ReadHeaderTimeout: 10 * time.Second,
		ReadTimeout:       2 * time.Minute, // uploads; realtime streams lift it
		WriteTimeout:      2 * time.Minute, // realtime streams lift it
		IdleTimeout:       2 * time.Minute,
		MaxHeaderBytes:    64 << 10,
		ErrorLog:          slog.NewLogLogger(log.Handler(), slog.LevelWarn),
	}
	ln, err := net.Listen("tcp", c.addr)
	if err != nil {
		return err
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	errc := make(chan error, 1)
	go func() {
		if c.tlsCert != "" {
			srv.TLSConfig = &tls.Config{MinVersion: tls.VersionTLS12}
			errc <- srv.ServeTLS(ln, c.tlsCert, c.tlsKey)
		} else {
			errc <- srv.Serve(ln)
		}
	}()
	log.Info("oceangate listening", append([]any{"addr", ln.Addr().String(), "tls", c.tlsCert != "", "oceanbase_nodes", len(splitList(c.obURLs))}, attrs...)...)

	select {
	case err := <-errc:
		return err
	case <-ctx.Done():
	}
	stop()
	log.Info("shutting down")
	closeStreams() // end realtime streams so Shutdown isn't held open by them
	sctx, cancel := context.WithTimeout(context.Background(), 25*time.Second)
	defer cancel()
	if err := srv.Shutdown(sctx); err != nil {
		return fmt.Errorf("shutdown: %w", err)
	}
	log.Info("stopped")
	return nil
}

func splitList(s string) []string {
	var out []string
	for _, p := range strings.Split(s, ",") {
		if p = strings.TrimSpace(p); p != "" {
			out = append(out, p)
		}
	}
	return out
}
