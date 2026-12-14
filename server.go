package main

import (
	database "Heimdall/bbolt_db"
	"Heimdall/handlers"
	"log"
	"net/http"
	"os"
	"time"

	"github.com/joho/godotenv"
)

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

	s := &http.Server{
		Addr:           "127.0.0.1:8080",
		Handler:        mux,
		ReadTimeout:    10 * time.Second,
		WriteTimeout:   10 * time.Second,
		MaxHeaderBytes: 1 << 20,
	}

	log.Fatal(s.ListenAndServe())
}
