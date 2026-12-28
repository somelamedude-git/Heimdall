package main

import (
	database "Heimdall/bbolt_db"
	"Heimdall/handlers"
	"Heimdall/middleware"
	"context"
	"crypto/tls"
	"crypto/x509"
	"log"
	"net/http"
	_ "net/http/pprof"
	"os"
	"os/signal"
	"syscall"
	"time"

	"github.com/joho/godotenv"
)

func StartServer(s *http.Server) {
	if err := s.ListenAndServeTLS("cert.pem", "key.pem"); err != nil && err != http.ErrServerClosed {
		log.Fatalf("server: %v", err)
	}
}

func noStore(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cache-Control", "no-store")
		next.ServeHTTP(w, r)
	})
}

func main() {
	if err := godotenv.Load(); err != nil {
		log.Fatalf("Error loading .env file: %v", err)
	}

	database.InitDB()
	defer database.DB.Close()

	rootCAPEM, err := os.ReadFile("rootCA.pem")
	if err != nil {
		log.Fatalf("read rootCA.pem: %v — run `go run ./CA/cmd` to generate certificates", err)
	}
	clientCAs := x509.NewCertPool()
	if !clientCAs.AppendCertsFromPEM(rootCAPEM) {
		log.Fatal("failed to parse rootCA.pem")
	}

	mux := http.NewServeMux()
	mux.Handle("POST /put/{name}", middleware.IdentityMiddleware(http.HandlerFunc(handlers.PutHandler)))
	mux.Handle("GET /get/{name}", middleware.IdentityMiddleware(noStore(http.HandlerFunc(handlers.GetHandler))))
	mux.Handle("DESTROY /delete/{name}", middleware.IdentityMiddleware(http.HandlerFunc(handlers.DestroyHandler)))
	mux.Handle("DELETE /delete/{name}", middleware.IdentityMiddleware(http.HandlerFunc(handlers.DeleteHandler)))

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	s := &http.Server{
		Addr:           "127.0.0.1:8080",
		Handler:        mux,
		ReadTimeout:    10 * time.Second,
		WriteTimeout:   10 * time.Second,
		MaxHeaderBytes: 1 << 20,
		TLSConfig: &tls.Config{
			MinVersion: tls.VersionTLS13,

			ClientAuth: tls.RequireAndVerifyClientCert,
			ClientCAs:  clientCAs,
		},
	}

	go func() {
		pprofSrv := &http.Server{
			Addr:    "127.0.0.1:6060",
			Handler: http.DefaultServeMux,
		}
		log.Printf("pprof listening on %s", pprofSrv.Addr)
		if err := pprofSrv.ListenAndServe(); err != nil && err != http.ErrServerClosed {
			log.Printf("pprof server: %v", err)
		}
	}()

	go StartServer(s)
	log.Printf("Heimdall listening on %s (mTLS)", s.Addr)

	<-ctx.Done()

	shutdownCtx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	if err := s.Shutdown(shutdownCtx); err != nil {
		log.Printf("shutdown: %v", err)
	}
}
