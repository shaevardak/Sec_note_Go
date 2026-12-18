package main

import (
	"embed"
	"io/fs"
	"log"
	"net/http"
	"os"
	"time"
	"unicode/utf8"
)

//go:embed web
var webFS embed.FS

func main() {
	password := os.Getenv("LAB12_PASSWORD")
	if utf8.RuneCountInString(password) < 12 {
		log.Fatal("Задай переменную LAB12_PASSWORD (минимум 12 символов)")
	}
	if err := os.MkdirAll("data", 0o700); err != nil {
		log.Fatal(err)
	}
	repo, err := OpenStore("file:data/notes.db")
	if err != nil {
		log.Fatal(err)
	}
	defer repo.Close()

	static, err := fs.Sub(webFS, "web")
	if err != nil {
		log.Fatal(err)
	}
	app, err := NewApp(repo, "student", password, static)
	if err != nil {
		log.Fatal(err)
	}

	srv := &http.Server{
		Addr:              "127.0.0.1:8082", // только локальный интерфейс
		Handler:           app.Handler(),
		ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout:       10 * time.Second,
		WriteTimeout:      10 * time.Second,
		IdleTimeout:       60 * time.Second,
	}
	log.Println("Открой http://127.0.0.1:8082  (логин: student)")
	log.Fatal(srv.ListenAndServe())
}
