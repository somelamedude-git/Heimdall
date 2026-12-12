package main

import (
	"Heimdall/handlers"
	"log"
	"net/http"
	"time"

	"github.com/joho/godotenv"
)

func main() {
	err := godotenv.Load()
	if err != nil {
		log.Fatalf("Error loading .env file: %v", err)
	}
	store := handlers.MakeStore([]byte("your-32-byte-key-here-16-bytes-more-more-more"))

	mux := http.NewServeMux()
	mux.HandleFunc("PUT /put/{name}", store.PutHandler)
	mux.HandleFunc("GET /get/{name}", store.GetHandler)

	s := &http.Server{
		Addr:           ":8080",
		Handler:        mux,
		ReadTimeout:    10 * time.Second,
		WriteTimeout:   10 * time.Second,
		MaxHeaderBytes: 1 << 20,
	}

	log.Fatal(s.ListenAndServe())
}
