package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"log/slog"
	"net/http"
	"os"
	"os/signal"
	"strings"
	"sync"
	"syscall"
	"time"

	"honeyloop/internal/alert"
	"honeyloop/internal/config"
	"honeyloop/internal/enrich"
	"honeyloop/internal/filter"
	"honeyloop/internal/metrics"
	"honeyloop/internal/persona"
	"honeyloop/internal/responder"
	"honeyloop/internal/server"
	"honeyloop/internal/session"
	"honeyloop/internal/storage"
)

// Version is set at build time via -ldflags "-X main.Version=vX.Y.Z".
var Version = "dev"

func main() {
	if len(os.Args) < 2 {
		printUsage()
		os.Exit(1)
	}

	var err error
	switch os.Args[1] {
	case "init":
		err = runInit(os.Args[2:])
	case "validate":
		err = runValidate(os.Args[2:])
	case "up":
		err = runUp(os.Args[2:])
	case "blocklist":
		err = runBlocklist(os.Args[2:])
	case "version", "--version", "-v":
		fmt.Printf("honeyloop %s\n", Version)
		return
	case "-h", "--help", "help":
		printUsage()
		return
	default:
		fmt.Fprintf(os.Stderr, "unknown command: %s\n\n", os.Args[1])
		printUsage()
		os.Exit(1)
	}

	if err != nil {
		fmt.Fprintf(os.Stderr, "error: %v\n", err)
		os.Exit(1)
	}
}

func printUsage() {
	fmt.Println("Honeyloop - dynamic open-source HTTP honeypot and tarpit")
	fmt.Println()
	fmt.Println("Usage:")
	fmt.Println("  honeyloop init [-o honeyloop.yaml] [--force]")
	fmt.Println("  honeyloop validate [-c honeyloop.yaml]")
	fmt.Println("  honeyloop up [-c honeyloop.yaml]")
	fmt.Println("  honeyloop blocklist [-c honeyloop.yaml] [--format plain|nginx|caddy|cloudflare|crowdsec|json]")
	fmt.Println("  honeyloop version | --version | -v")
}

func runInit(args []string) error {
	fs := flag.NewFlagSet("init", flag.ContinueOnError)
	out := fs.String("o", "honeyloop.yaml", "output config path")
	force := fs.Bool("force", false, "overwrite existing config file")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if err := config.WriteDefault(*out, *force); err != nil {
		return err
	}
	fmt.Printf("Created %s with a freshly generated random admin token.\n", *out)
	return nil
}

func runValidate(args []string) error {
	fs := flag.NewFlagSet("validate", flag.ContinueOnError)
	cfgPath := fs.String("c", "honeyloop.yaml", "path to config file")
	if err := fs.Parse(args); err != nil {
		return err
	}
	cfg, err := config.Load(*cfgPath)
	if err != nil {
		return err
	}
	reg, err := persona.LoadRegistry(cfg.Persona.CustomDir)
	if err != nil {
		return err
	}
	p, err := reg.Get(cfg.Persona.Active)
	if err != nil {
		return err
	}
	if err := reg.ValidateHostMap(cfg.Persona.HostMap); err != nil {
		return err
	}
	if _, err := filter.New(cfg); err != nil {
		return err
	}
	if _, err := enrich.LoadCSV(cfg.Enrich.CIDRFile); err != nil {
		return err
	}
	fmt.Printf("Config valid. Active persona: %s (%d routes, %d host_map entries)\n", p.Name, len(p.Routes), len(cfg.Persona.HostMap))
	return nil
}

func runBlocklist(args []string) error {
	fs := flag.NewFlagSet("blocklist", flag.ContinueOnError)
	cfgPath := fs.String("c", "honeyloop.yaml", "path to config file")
	format := fs.String("format", "plain", "output format: plain, nginx, caddy, cloudflare, crowdsec, or json")
	if err := fs.Parse(args); err != nil {
		return err
	}
	cfg, err := config.Load(*cfgPath)
	if err != nil {
		return err
	}
	st, err := storage.Open(cfg.Storage.SQLitePath, slog.New(slog.NewTextHandler(os.Stderr, &slog.HandlerOptions{Level: slog.LevelError})))
	if err != nil {
		return err
	}
	defer func() { _ = st.Close() }()

	entries, err := st.ListBlocklist(context.Background())
	if err != nil {
		return err
	}

	switch strings.ToLower(strings.TrimSpace(*format)) {
	case "plain":
		for _, e := range entries {
			if ip, ok := storage.CanonicalIP(e.IP); ok {
				fmt.Println(ip)
			}
		}
	case "nginx":
		for _, e := range entries {
			if ip, ok := storage.CanonicalIP(e.IP); ok {
				fmt.Printf("deny %s;\n", ip)
			}
		}
	case "caddy":
		var ips []string
		for _, e := range entries {
			if ip, ok := storage.CanonicalIP(e.IP); ok {
				ips = append(ips, ip)
			}
		}
		if len(ips) == 0 {
			fmt.Println("# No blocked IPs yet")
		} else {
			fmt.Printf("@honeyloop_blocked {\n\tremote_ip %s\n}\nrespond @honeyloop_blocked 403\n", strings.Join(ips, " "))
		}
	case "cloudflare":
		for _, e := range entries {
			if ip, ok := storage.CanonicalIP(e.IP); ok {
				reason := strings.NewReplacer(",", " ", "\r", " ", "\n", " ").Replace(strings.TrimSpace(e.Reason))
				fmt.Printf("%s,Honeyloop: %s\n", ip, reason)
			}
		}
	case "crowdsec":
		for _, e := range entries {
			if ip, ok := storage.CanonicalIP(e.IP); ok {
				fmt.Printf("cscli decisions add --ip %s --duration 24h --reason honeyloop\n", ip)
			}
		}
	case "json":
		enc := json.NewEncoder(os.Stdout)
		enc.SetIndent("", "  ")
		return enc.Encode(entries)
	default:
		return fmt.Errorf("unsupported format %q (use plain, nginx, caddy, cloudflare, crowdsec, or json)", *format)
	}
	return nil
}

func runUp(args []string) error {
	fs := flag.NewFlagSet("up", flag.ContinueOnError)
	cfgPath := fs.String("c", "honeyloop.yaml", "path to config file")
	if err := fs.Parse(args); err != nil {
		return err
	}

	cfg, err := config.Load(*cfgPath)
	if err != nil {
		return err
	}

	logger := slog.New(slog.NewJSONHandler(os.Stdout, &slog.HandlerOptions{Level: slog.LevelInfo}))

	if strings.TrimSpace(cfg.Server.AdminToken) == "" {
		if !config.IsLoopbackBind(cfg.Server.AdminBind) {
			return errors.New("server.admin_token is required when server.admin_bind is non-loopback")
		}
		ephemeral, err := config.GenerateToken()
		if err != nil {
			return err
		}
		cfg.Server.AdminToken = ephemeral
		logger.Warn("ephemeral_admin_token_generated",
			"note", "set server.admin_token or HONEYLOOP_SERVER_ADMIN_TOKEN for persistence",
			"admin_token", ephemeral,
		)
	}

	reg, err := persona.LoadRegistry(cfg.Persona.CustomDir)
	if err != nil {
		return err
	}
	activePersona, err := reg.Get(cfg.Persona.Active)
	if err != nil {
		return err
	}
	if err := reg.ValidateHostMap(cfg.Persona.HostMap); err != nil {
		return err
	}
	clf, err := filter.New(cfg)
	if err != nil {
		return err
	}
	enricher, err := enrich.LoadCSV(cfg.Enrich.CIDRFile)
	if err != nil {
		return err
	}

	st, err := storage.Open(cfg.Storage.SQLitePath, logger)
	if err != nil {
		return err
	}
	defer func() { _ = st.Close() }()

	if err := st.Prune(context.Background(), cfg.Storage.RetentionDays); err != nil {
		logger.Warn("startup_storage_prune_failed", "error", err)
	}

	alerts := alert.NewDispatcher(cfg.Alerts, nil, logger)
	defer alerts.Close()

	cfPusher := alert.NewCloudflarePusher(cfg.Integrations.Cloudflare, nil, logger)
	defer cfPusher.Close()

	collector := metrics.New()

	sessions := session.NewStore(session.DefaultMaxSessions, session.DefaultIdleTTL)
	engine := responder.NewEngine(activePersona, cfg.LLM, nil, logger)
	engine.SetRegistry(reg, cfg.Persona.HostMap, cfg.Persona.Active)
	engine.SetLabyrinthEnabled(cfg.Labyrinth.Enabled)
	engine.SetPersistentCache(st)

	tarpit := responder.NewTarpit(cfg.Tarpit, cfg.Server.MaxConcurrentTarpits)

	decoy := server.NewDecoyServer(cfg, activePersona, clf, sessions, engine, tarpit, st, alerts, logger)
	decoy.SetMetrics(collector)
	decoy.SetEnricher(enricher)
	decoy.SetCloudflarePusher(cfPusher)
	decoySrv := decoy.HTTPServer()

	var reloadOpMu sync.Mutex
	reloadAll := func() error {
		reloadOpMu.Lock()
		defer reloadOpMu.Unlock()
		newReg, err := persona.LoadRegistry(cfg.Persona.CustomDir)
		if err != nil {
			return fmt.Errorf("reload personas: %w", err)
		}
		if _, err := newReg.Get(cfg.Persona.Active); err != nil {
			return fmt.Errorf("reload active persona: %w", err)
		}
		if err := newReg.ValidateHostMap(cfg.Persona.HostMap); err != nil {
			return fmt.Errorf("reload host_map: %w", err)
		}
		newEnricher, err := enrich.LoadCSV(cfg.Enrich.CIDRFile)
		if err != nil {
			return fmt.Errorf("reload cidr_file: %w", err)
		}
		decoy.Reload(newReg, newEnricher)
		logger.Info("honeyloop_reloaded", "personas", len(newReg.Names()), "cidr_file", cfg.Enrich.CIDRFile)
		return nil
	}

	admin, err := server.NewAdminServer(cfg, st, engine, logger)
	if err != nil {
		return err
	}
	admin.SetMetrics(collector)
	admin.SetReloadFunc(reloadAll)
	adminSrv := admin.HTTPServer()

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	sighupCh := make(chan os.Signal, 1)
	signal.Notify(sighupCh, syscall.SIGHUP)
	defer signal.Stop(sighupCh)
	go func() {
		for {
			select {
			case <-sighupCh:
				if err := reloadAll(); err != nil {
					logger.Error("sighup_reload_failed", "error", err)
				}
			case <-ctx.Done():
				return
			}
		}
	}()

	go func() {
		ticker := time.NewTicker(6 * time.Hour)
		defer ticker.Stop()
		for {
			select {
			case <-ticker.C:
				if err := st.Prune(context.Background(), cfg.Storage.RetentionDays); err != nil {
					logger.Warn("storage_prune_failed", "error", err)
				}
			case <-ctx.Done():
				return
			}
		}
	}()

	errCh := make(chan error, 2)
	go func() {
		logger.Info("honeyloop_decoy_started",
			"version", Version,
			"decoy_addr", decoySrv.Addr,
			"persona", activePersona.Name,
			"labyrinth_enabled", cfg.Labyrinth.Enabled,
			"llm_enabled", cfg.LLM.Enabled,
		)
		if err := decoySrv.ListenAndServe(); err != nil && !errors.Is(err, http.ErrServerClosed) {
			errCh <- fmt.Errorf("decoy server: %w", err)
		}
	}()

	go func() {
		logger.Info("honeyloop_admin_started", "admin_addr", adminSrv.Addr)
		if err := adminSrv.ListenAndServe(); err != nil && !errors.Is(err, http.ErrServerClosed) {
			errCh <- fmt.Errorf("admin server: %w", err)
		}
	}()

	select {
	case <-ctx.Done():
		logger.Info("honeyloop_shutting_down")
		shutdownCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		return errors.Join(decoySrv.Shutdown(shutdownCtx), adminSrv.Shutdown(shutdownCtx))
	case err := <-errCh:
		shutdownCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		_ = decoySrv.Shutdown(shutdownCtx)
		_ = adminSrv.Shutdown(shutdownCtx)
		return err
	}
}
