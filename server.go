package main

import (
	database "Heimdall/bbolt_db"
	"Heimdall/handlers"
	"context"
	"log"
	"net/http"
	"os"
	"os/signal"
	"syscall"
	"time"

	"github.com/joho/godotenv"
)

func StartServer(s *http.Server) {
	s.ListenAndServe()
}

func main() {
	err := godotenv.Load()
	if err != nil {
		log.Fatalf("Error loading .env file: %v", err)
	}

	database.InitDB()
	defer database.DB.Close()

	mux := http.NewServeMux()
	mux.HandleFunc("POST /put/{name}", func(w http.ResponseWriter, r *http.Request) {
		KEK := []byte(os.Getenv("KEK"))
		handlers.PutHandler(w, r, KEK)
	})

	mux.HandleFunc("GET /get/{name}", func(w http.ResponseWriter, r *http.Request) {
		KEK := []byte(os.Getenv("KEK"))
		handlers.GetHandler(w, r, KEK)
	})

	mux.HandleFunc("DESTROY /delete/{name}", handlers.DestroyHandler)
	mux.HandleFunc("DELETE /delete/{name}", handlers.DeleteHandler)

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	s := &http.Server{
		Addr:           "127.0.0.1:8080",
		Handler:        mux,
		ReadTimeout:    10 * time.Second,
		WriteTimeout:   10 * time.Second,
		MaxHeaderBytes: 1 << 20,
	}

	go StartServer(s)

	<-ctx.Done()

	shutdownCtx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	if err := s.Shutdown(shutdownCtx); err != nil {
		log.Print(err)
	}
}
