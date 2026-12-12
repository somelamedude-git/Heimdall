package main

import (
	"Heimdall/handlers"
	"Heimdall/utils"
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
	store := handlers.MakeStore(utils.GenerateRandom(32))

	mux := http.NewServeMux()
	mux.HandleFunc("POST /put/{name}", func(w http.ResponseWriter, r *http.Request) {
		KEK := []byte(os.Getenv("KEK"))
		store.PutHandler(w, r, KEK)
	})

	mux.HandleFunc("GET /get/{name}", func(w http.ResponseWriter, r *http.Request) {
		KEK := []byte(os.Getenv("KEK"))
		store.GetHandler(w, r, KEK)
	})

	s := &http.Server{
		Addr:           ":8080",
		Handler:        mux,
		ReadTimeout:    10 * time.Second,
		WriteTimeout:   10 * time.Second,
		MaxHeaderBytes: 1 << 20,
	}

	log.Fatal(s.ListenAndServe())
}
