package main

import (
	"crypto/rand"
	"crypto/subtle"
	"encoding/base64"
	"net/http"
	"sync"
	"time"
)

const (
	cookieName = "SESSION"
	sessionTTL = 30 * time.Minute
)

type session struct {
	user     string // пусто — гость (сессия нужна только ради CSRF-токена)
	csrf     string
	lastSeen time.Time
}

type Sessions struct {
	mu sync.Mutex
	m  map[string]session
}

func NewSessions() *Sessions { return &Sessions{m: map[string]session{}} }

func randToken() string {
	b := make([]byte, 32)
	if _, err := rand.Read(b); err != nil {
		panic(err)
	}
	return base64.RawURLEncoding.EncodeToString(b)
}

func (s *Sessions) Create(user string) (string, session) {
	id := randToken()
	ss := session{user: user, csrf: randToken(), lastSeen: time.Now()}
	s.mu.Lock()
	defer s.mu.Unlock()
	s.m[id] = ss
	return id, ss
}

func (s *Sessions) Get(id string) (session, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	ss, ok := s.m[id]
	if !ok {
		return session{}, false
	}
	if time.Since(ss.lastSeen) > sessionTTL {
		delete(s.m, id)
		return session{}, false
	}
	ss.lastSeen = time.Now()
	s.m[id] = ss
	return ss, true
}

func (s *Sessions) Delete(id string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	delete(s.m, id)
}

func setSessionCookie(w http.ResponseWriter, id string) {
	http.SetCookie(w, &http.Cookie{
		Name:     cookieName,
		Value:    id,
		Path:     "/",
		HttpOnly: true,                 // JS не видит cookie
		SameSite: http.SameSiteLaxMode, // чужие сайты не шлют её в POST
		MaxAge:   int(sessionTTL.Seconds()),
		// Secure: true — включить, когда будет HTTPS (локально http, поэтому нет)
	})
}

func clearSessionCookie(w http.ResponseWriter) {
	http.SetCookie(w, &http.Cookie{
		Name: cookieName, Value: "", Path: "/", HttpOnly: true,
		SameSite: http.SameSiteLaxMode, MaxAge: -1,
	})
}

func (a *App) currentSession(r *http.Request) (string, session, bool) {
	c, err := r.Cookie(cookieName)
	if err != nil {
		return "", session{}, false
	}
	ss, ok := a.sessions.Get(c.Value)
	return c.Value, ss, ok
}

// requireCSRF: токен из заголовка должен совпасть с токеном ЭТОЙ сессии.
// Нет сессии, нет заголовка, чужой или неверный токен — 403.
func (a *App) requireCSRF(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, ss, ok := a.currentSession(r)
		got := r.Header.Get("X-CSRF-Token")
		if !ok || got == "" || subtle.ConstantTimeCompare([]byte(got), []byte(ss.csrf)) != 1 {
			writeError(w, http.StatusForbidden, "bad csrf token")
			return
		}
		next.ServeHTTP(w, r)
	})
}

// requireLogin: владелец берётся из серверной сессии, а не из запроса.
func (a *App) requireLogin(next func(w http.ResponseWriter, r *http.Request, user string)) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, ss, ok := a.currentSession(r)
		if !ok || ss.user == "" {
			writeError(w, http.StatusUnauthorized, "login required")
			return
		}
		next(w, r, ss.user)
	})
}
