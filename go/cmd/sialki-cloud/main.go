// sialki-cloud serves authenticated MCP behind a TLS terminator.
package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"os"
	"os/signal"
	"syscall"
	"time"

	"github.com/sialki-labs/sialki-cinema-core/go/internal/billing"
	"github.com/sialki-labs/sialki-cinema-core/go/internal/cloud"
)

func allowed(addr string, trusted bool) bool {
	host, _, err := net.SplitHostPort(addr)
	ip := net.ParseIP(host)
	return err == nil && ip != nil && (ip.IsLoopback() || trusted)
}

func run(ctx context.Context) error {
	version := flag.Bool("version", false, "print version and exit")
	addr := flag.String("http", "127.0.0.1:8787", "HTTP bind address")
	trusted := flag.Bool("trusted-tls-termination", false, "allow a private listener behind a trusted TLS terminator")
	path := flag.String("config", "", "private relay configuration")
	flag.Parse()
	if *version {
		fmt.Println("sialki-cloud 0.1.0")
		return nil
	}
	var cfg struct {
		Relay   cloud.Config
		Billing billing.Config
		Ledger  string
	}
	if flag.NArg() != 0 || !allowed(*addr, *trusted) || cloud.ReadConfig(*path, "", &cfg) != nil {
		return errors.New("invalid listener or configuration")
	}
	store, err := billing.Open(cfg.Ledger, cfg.Billing)
	if errors.Is(err, billing.ErrReconciliation) {
		return billing.ErrReconciliation
	}
	if err != nil {
		return errors.New("billing unavailable")
	}
	defer store.Close()
	handler, err := cloud.New(cfg.Relay, store, store)
	if err != nil {
		return err
	}
	srv := &http.Server{Addr: *addr, Handler: handler, ReadHeaderTimeout: 5 * time.Second, ReadTimeout: 10 * time.Second, WriteTimeout: 25 * time.Second, IdleTimeout: 30 * time.Second, MaxHeaderBytes: 16 << 10, ErrorLog: log.New(io.Discard, "", 0)}
	done := make(chan struct{})
	stop := context.AfterFunc(ctx, func() {
		defer close(done)
		drain, cancel := context.WithTimeout(context.Background(), 30*time.Second)
		defer cancel()
		if srv.Shutdown(drain) != nil {
			srv.Close()
		}
	})
	defer stop()
	if err := srv.ListenAndServe(); !errors.Is(err, http.ErrServerClosed) {
		return errors.New("listener unavailable")
	}
	<-done
	return nil
}

func main() {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	if err := run(ctx); err != nil {
		log.Fatal(err)
	}
}
