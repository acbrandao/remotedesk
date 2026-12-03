// RemoteDesk - self-hosted web remote desktop manager.
//
//	remotedesk                     run the server
//	remotedesk user create [-admin] <username> <email>   create an account (password read from stdin or RD_PASSWORD)
//	remotedesk user passwd <username>                    set a password
//	remotedesk backup <file>                             write a consistent database snapshot
//	remotedesk healthcheck                               exit 0 if the local server is healthy
package main

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"

	"remotedesk/internal/api"
	"remotedesk/internal/config"
	"remotedesk/internal/gateway"
	"remotedesk/internal/netpolicy"
	"remotedesk/internal/security"
	"remotedesk/internal/store"
)

func main() {
	slog.SetDefault(slog.New(slog.NewJSONHandler(os.Stdout, nil)))
	args := os.Args[1:]
	if len(args) > 0 && args[0] == "healthcheck" {
		os.Exit(healthcheck())
	}
	cfg, err := config.Load()
	if err != nil {
		fatal("configuration", err)
	}
	st, err := store.Open(cfg.DataDir)
	if err != nil {
		fatal("database", err)
	}
	if len(args) > 0 {
		if err := cli(st, args); err != nil {
			fmt.Fprintln(os.Stderr, "error:", err)
			os.Exit(1)
		}
		return
	}
	serve(cfg, st)
}

func fatal(what string, err error) {
	slog.Error(what+" error", "err", err)
	os.Exit(1)
}

func serve(cfg *config.Config, st *store.Store) {
	sealer, err := security.NewSealer(cfg.MasterKey)
	if err != nil {
		fatal("master key", err)
	}
	policy, err := netpolicy.Load(st)
	if err != nil {
		fatal("settings", err)
	}
	if n, _ := st.CountUsers(); n == 0 {
		if cfg.BootstrapAdminUser != "" && cfg.BootstrapAdminPassword != "" {
			email := cfg.BootstrapAdminEmail
			if email == "" {
				email = cfg.BootstrapAdminUser + "@localhost.localdomain"
			}
			if err := createUser(st, cfg.BootstrapAdminUser, email, cfg.BootstrapAdminPassword, "admin"); err != nil {
				fatal("bootstrap admin", err)
			}
			slog.Info("bootstrap administrator created", "username", cfg.BootstrapAdminUser)
		} else {
			slog.Warn("no accounts exist; create one with: remotedesk user create -admin <username> <email>")
		}
	}
	gw := gateway.NewManager(st, policy, sealer, cfg.GuacdAddr)
	srv := api.New(cfg, st, policy, sealer, gw)
	httpSrv := &http.Server{Addr: cfg.Listen, Handler: srv.Handler(), ReadHeaderTimeout: 10 * time.Second, IdleTimeout: 120 * time.Second}

	go func() {
		for range time.Tick(time.Hour) {
			st.Prune(180)
		}
	}()
	go func() {
		slog.Info("remotedesk listening", "addr", cfg.Listen, "guacd", cfg.GuacdAddr, "version", api.Version)
		if err := httpSrv.ListenAndServe(); !errors.Is(err, http.ErrServerClosed) {
			fatal("http server", err)
		}
	}()

	stop := make(chan os.Signal, 1)
	signal.Notify(stop, syscall.SIGINT, syscall.SIGTERM)
	<-stop
	slog.Info("shutting down")
	for _, s := range gw.Active(0) {
		gw.Terminate(s.ID, 0, "the server is restarting")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	_ = httpSrv.Shutdown(ctx)
	_ = st.DB.Close()
}

func healthcheck() int {
	addr := os.Getenv("RD_LISTEN")
	if addr == "" {
		addr = ":8080"
	}
	if strings.HasPrefix(addr, ":") {
		addr = "127.0.0.1" + addr
	}
	c := http.Client{Timeout: 3 * time.Second}
	resp, err := c.Get("http://" + addr + "/healthz")
	if err != nil {
		return 1
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return 1
	}
	return 0
}

func createUser(st *store.Store, username, email, password, role string) error {
	if err := security.ValidatePassword(password); err != nil {
		return err
	}
	hash, err := security.HashPassword(password)
	if err != nil {
		return err
	}
	_, err = st.CreateUser(email, username, hash, role)
	if errors.Is(err, store.ErrConflict) {
		return errors.New("that username or email already exists")
	}
	return err
}

// readPassword takes the password from RD_PASSWORD or the first line of
// stdin, so it never appears in the process list or shell history.
func readPassword() (string, error) {
	if p := os.Getenv("RD_PASSWORD"); p != "" {
		return p, nil
	}
	fmt.Fprint(os.Stderr, "Password: ")
	line, err := bufio.NewReader(os.Stdin).ReadString('\n')
	if err != nil && line == "" {
		return "", errors.New("no password provided")
	}
	return strings.TrimRight(line, "\r\n"), nil
}

func cli(st *store.Store, args []string) error {
	usage := errors.New("usage: remotedesk user create [-admin] <username> <email> | user passwd <username> | backup <file> | healthcheck")
	switch {
	case len(args) >= 2 && args[0] == "user" && args[1] == "create":
		rest, role := args[2:], "user"
		if len(rest) > 0 && (rest[0] == "-admin" || rest[0] == "--admin") {
			role, rest = "admin", rest[1:]
		}
		if len(rest) != 2 {
			return usage
		}
		pw, err := readPassword()
		if err != nil {
			return err
		}
		if err := createUser(st, rest[0], rest[1], pw, role); err != nil {
			return err
		}
		fmt.Println("created", role, rest[0])
	case len(args) == 3 && args[0] == "user" && args[1] == "passwd":
		u, err := st.UserByLogin(args[2])
		if err != nil {
			return errors.New("no such user")
		}
		pw, err := readPassword()
		if err != nil {
			return err
		}
		if err := security.ValidatePassword(pw); err != nil {
			return err
		}
		hash, err := security.HashPassword(pw)
		if err != nil {
			return err
		}
		if err := st.SetPassword(u.ID, hash); err != nil {
			return err
		}
		_ = st.DeleteUserAuthSessions(u.ID, 0)
		fmt.Println("password updated for", u.Username)
	case len(args) == 2 && args[0] == "backup":
		if _, err := os.Stat(args[1]); err == nil {
			return errors.New("destination already exists")
		}
		// VACUUM INTO produces a consistent snapshot while the server runs.
		if _, err := st.DB.Exec(`VACUUM INTO ?`, args[1]); err != nil {
			return err
		}
		_ = os.Chmod(args[1], 0o600)
		fmt.Println("backup written to", args[1])
	default:
		return usage
	}
	return nil
}
