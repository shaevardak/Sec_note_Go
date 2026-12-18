package main

import (
	"crypto/subtle"
	"encoding/json"
	"io/fs"
	"net/http"
	"strconv"
	"strings"
	"unicode/utf8"

	"golang.org/x/crypto/bcrypt"
)

const (
	maxTitle   = 100
	maxContent = 2000
	maxQuery   = 100
	maxBody    = 64 << 10 // 64 КБ
)

type App struct {
	repo     *NotesRepository
	sessions *Sessions
	username string
	passHash []byte
	static   fs.FS
}

func NewApp(repo *NotesRepository, username, password string, static fs.FS) (*App, error) {
	hash, err := bcrypt.GenerateFromPassword([]byte(password), bcrypt.DefaultCost)
	if err != nil {
		return nil, err
	}
	return &App{repo: repo, sessions: NewSessions(), username: username, passHash: hash, static: static}, nil
}

func (a *App) Handler() http.Handler {
	mux := http.NewServeMux()
	mux.Handle("GET /", http.FileServerFS(a.static))
	mux.HandleFunc("GET /csrf", a.handleCSRF)
	mux.Handle("POST /login", a.requireCSRF(http.HandlerFunc(a.handleLogin)))
	mux.Handle("POST /logout", a.requireCSRF(http.HandlerFunc(a.handleLogout)))
	mux.Handle("GET /api/notes", a.requireLogin(a.handleList))
	mux.Handle("POST /api/notes", a.requireCSRF(a.requireLogin(a.handleCreate)))
	mux.Handle("DELETE /api/notes/{id}", a.requireCSRF(a.requireLogin(a.handleDelete)))
	return securityHeaders(mux)
}

func securityHeaders(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		h := w.Header()
		// Скрипты и стили только с нашего сайта: инлайновый <script> не выполнится.
		h.Set("Content-Security-Policy",
			"default-src 'none'; script-src 'self'; style-src 'self'; connect-src 'self'; "+
				"img-src 'self'; base-uri 'none'; form-action 'self'; frame-ancestors 'none'")
		h.Set("X-Content-Type-Options", "nosniff")
		h.Set("X-Frame-Options", "DENY")
		h.Set("Referrer-Policy", "no-referrer")
		next.ServeHTTP(w, r)
	})
}

// ---------- helpers ----------

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(status)
	json.NewEncoder(w).Encode(v)
}

func writeError(w http.ResponseWriter, status int, msg string) {
	writeJSON(w, status, map[string]string{"error": msg})
}

// Лимит размера тела + запрет неизвестных полей (например, "owner" от клиента).
func readJSON(w http.ResponseWriter, r *http.Request, dst any) bool {
	r.Body = http.MaxBytesReader(w, r.Body, maxBody)
	dec := json.NewDecoder(r.Body)
	dec.DisallowUnknownFields()
	if err := dec.Decode(dst); err != nil {
		writeError(w, http.StatusBadRequest, "invalid json")
		return false
	}
	return true
}

// ---------- handlers ----------

func (a *App) handleCSRF(w http.ResponseWriter, r *http.Request) {
	_, ss, ok := a.currentSession(r)
	if !ok { // гостю создаём пустую сессию, чтобы у неё был свой токен
		var id string
		id, ss = a.sessions.Create("")
		setSessionCookie(w, id)
	}
	writeJSON(w, http.StatusOK, map[string]string{"token": ss.csrf})
}

func (a *App) handleLogin(w http.ResponseWriter, r *http.Request) {
	var in struct {
		Username string `json:"username"`
		Password string `json:"password"`
	}
	if !readJSON(w, r, &in) {
		return
	}
	// bcrypt считаем всегда, чтобы по времени ответа нельзя было угадать логин
	passOK := bcrypt.CompareHashAndPassword(a.passHash, []byte(in.Password)) == nil
	userOK := subtle.ConstantTimeCompare([]byte(in.Username), []byte(a.username)) == 1
	if !passOK || !userOK {
		writeError(w, http.StatusUnauthorized, "wrong username or password")
		return
	}
	// Новый id сессии после входа (защита от session fixation)
	if oldID, _, ok := a.currentSession(r); ok {
		a.sessions.Delete(oldID)
	}
	id, ss := a.sessions.Create(a.username)
	setSessionCookie(w, id)
	writeJSON(w, http.StatusOK, map[string]string{"user": ss.user, "csrfToken": ss.csrf})
}

func (a *App) handleLogout(w http.ResponseWriter, r *http.Request) {
	if id, _, ok := a.currentSession(r); ok {
		a.sessions.Delete(id)
	}
	clearSessionCookie(w)
	w.WriteHeader(http.StatusNoContent)
}

func (a *App) handleList(w http.ResponseWriter, r *http.Request, user string) {
	q := r.URL.Query().Get("q")
	if utf8.RuneCountInString(q) > maxQuery || !utf8.ValidString(q) {
		writeError(w, http.StatusBadRequest, "query too long")
		return
	}
	notes, err := a.repo.List(user, q)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "server error")
		return
	}
	writeJSON(w, http.StatusOK, notes)
}

func (a *App) handleCreate(w http.ResponseWriter, r *http.Request, user string) {
	var in struct {
		Title   string `json:"title"`
		Content string `json:"content"`
	}
	if !readJSON(w, r, &in) {
		return
	}
	title := strings.TrimSpace(in.Title)
	switch {
	case !utf8.ValidString(in.Title) || !utf8.ValidString(in.Content):
		writeError(w, http.StatusBadRequest, "invalid text")
		return
	case title == "":
		writeError(w, http.StatusBadRequest, "title is required")
		return
	case strings.TrimSpace(in.Content) == "":
		writeError(w, http.StatusBadRequest, "content is required")
		return
	case utf8.RuneCountInString(title) > maxTitle:
		writeError(w, http.StatusBadRequest, "title too long")
		return
	case utf8.RuneCountInString(in.Content) > maxContent:
		writeError(w, http.StatusBadRequest, "content too long")
		return
	}
	n, err := a.repo.Add(user, title, in.Content)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "server error")
		return
	}
	writeJSON(w, http.StatusCreated, n)
}

func (a *App) handleDelete(w http.ResponseWriter, r *http.Request, user string) {
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil {
		writeError(w, http.StatusBadRequest, "bad id")
		return
	}
	found, err := a.repo.Delete(user, id)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "server error")
		return
	}
	if !found {
		writeError(w, http.StatusNotFound, "not found")
		return
	}
	w.WriteHeader(http.StatusNoContent)
}
