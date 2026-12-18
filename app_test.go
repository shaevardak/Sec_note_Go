package main

import (
	"bytes"
	"encoding/json"
	"io"
	"io/fs"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"
)

const testPassword = "correct horse battery"

func newServer(t *testing.T, dsn string) (*httptest.Server, *NotesRepository) {
	t.Helper()
	repo, err := OpenStore(dsn)
	if err != nil {
		t.Fatal(err)
	}
	static, _ := fs.Sub(webFS, "web")
	app, err := NewApp(repo, "student", testPassword, static)
	if err != nil {
		t.Fatal(err)
	}
	srv := httptest.NewServer(app.Handler())
	t.Cleanup(func() { srv.Close(); repo.Close() })
	return srv, repo
}

func tempDSN(t *testing.T) string {
	return "file:" + filepath.ToSlash(filepath.Join(t.TempDir(), "notes.db"))
}

// client — «браузер» со своими cookie.
type client struct {
	t    *testing.T
	c    *http.Client
	base string
	csrf string
}

func newClient(t *testing.T, srv *httptest.Server) *client {
	jar, _ := cookiejar.New(nil)
	return &client{t: t, c: &http.Client{Jar: jar}, base: srv.URL}
}

func (c *client) do(method, path string, body any, token string) (*http.Response, []byte) {
	c.t.Helper()
	var rd io.Reader
	if body != nil {
		b, _ := json.Marshal(body)
		rd = bytes.NewReader(b)
	}
	req, _ := http.NewRequest(method, c.base+path, rd)
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	if token != "" {
		req.Header.Set("X-CSRF-Token", token)
	}
	res, err := c.c.Do(req)
	if err != nil {
		c.t.Fatal(err)
	}
	defer res.Body.Close()
	data, _ := io.ReadAll(res.Body)
	return res, data
}

func (c *client) fetchCSRF() string {
	_, data := c.do("GET", "/csrf", nil, "")
	var out struct{ Token string }
	json.Unmarshal(data, &out)
	c.csrf = out.Token
	return out.Token
}

func (c *client) login() {
	c.t.Helper()
	c.fetchCSRF()
	res, data := c.do("POST", "/login", map[string]string{"username": "student", "password": testPassword}, c.csrf)
	if res.StatusCode != 200 {
		c.t.Fatalf("login: %d %s", res.StatusCode, data)
	}
	var out struct{ CsrfToken string }
	json.Unmarshal(data, &out)
	c.csrf = out.CsrfToken
}

func (c *client) add(title, content string) int {
	c.t.Helper()
	res, _ := c.do("POST", "/api/notes", map[string]string{"title": title, "content": content}, c.csrf)
	return res.StatusCode
}

func (c *client) list(q string) []Note {
	c.t.Helper()
	res, data := c.do("GET", "/api/notes?q="+urlEscape(q), nil, "")
	if res.StatusCode != 200 {
		c.t.Fatalf("list: %d %s", res.StatusCode, data)
	}
	var notes []Note
	json.Unmarshal(data, &notes)
	return notes
}

func urlEscape(s string) string {
	r := strings.NewReplacer("%", "%25", "'", "%27", " ", "%20", "&", "%26", "#", "%23", "+", "%2B")
	return r.Replace(s)
}

// ---------- tests ----------

func TestRequiresLogin(t *testing.T) {
	srv, _ := newServer(t, tempDSN(t))
	c := newClient(t, srv)
	if res, _ := c.do("GET", "/api/notes", nil, ""); res.StatusCode != 401 {
		t.Fatalf("want 401, got %d", res.StatusCode)
	}
}

func TestWrongPassword(t *testing.T) {
	srv, _ := newServer(t, tempDSN(t))
	c := newClient(t, srv)
	c.fetchCSRF()
	res, _ := c.do("POST", "/login", map[string]string{"username": "student", "password": "nope"}, c.csrf)
	if res.StatusCode != 401 {
		t.Fatalf("want 401, got %d", res.StatusCode)
	}
}

func TestSessionCookieFlags(t *testing.T) {
	srv, _ := newServer(t, tempDSN(t))
	c := newClient(t, srv)
	c.fetchCSRF()
	res, _ := c.do("POST", "/login", map[string]string{"username": "student", "password": testPassword}, c.csrf)
	var found bool
	for _, ck := range res.Cookies() {
		if ck.Name == cookieName {
			found = true
			if !ck.HttpOnly || ck.SameSite != http.SameSiteLaxMode {
				t.Fatalf("cookie flags wrong: %+v", ck)
			}
		}
	}
	if !found {
		t.Fatal("no session cookie")
	}
}

func TestRequiresMatchingSessionCsrfTokenToCreateAndDelete(t *testing.T) {
	srv, _ := newServer(t, tempDSN(t))
	a := newClient(t, srv)
	a.login()

	other := newClient(t, srv) // другая сессия, свой токен
	foreign := other.fetchCSRF()

	body := map[string]string{"title": "t", "content": "c"}
	for name, tok := range map[string]string{"missing": "", "wrong": "garbage", "foreign": foreign} {
		if res, _ := a.do("POST", "/api/notes", body, tok); res.StatusCode != 403 {
			t.Fatalf("%s token on create: want 403, got %d", name, res.StatusCode)
		}
	}
	res, data := a.do("POST", "/api/notes", body, a.csrf)
	if res.StatusCode != 201 {
		t.Fatalf("valid create: want 201, got %d", res.StatusCode)
	}
	var n Note
	json.Unmarshal(data, &n)

	path := "/api/notes/" + itoa(n.ID)
	if res, _ := a.do("DELETE", path, nil, ""); res.StatusCode != 403 {
		t.Fatalf("delete without token: want 403, got %d", res.StatusCode)
	}
	if res, _ := a.do("DELETE", path, nil, foreign); res.StatusCode != 403 {
		t.Fatalf("delete foreign token: want 403, got %d", res.StatusCode)
	}
	if res, _ := a.do("DELETE", path, nil, a.csrf); res.StatusCode != 204 {
		t.Fatalf("valid delete: want 204, got %d", res.StatusCode)
	}
}

func itoa(n int64) string { b, _ := json.Marshal(n); return string(b) }

func TestSearchTreatsSpecialCharsAsText(t *testing.T) {
	srv, _ := newServer(t, tempDSN(t))
	c := newClient(t, srv)
	c.login()
	c.add("O'Connor 100%_notes", "special")
	c.add("Other", "plain text")
	c.add("100 percent", "abc")

	if got := c.list("%_"); len(got) != 1 || got[0].Title != "O'Connor 100%_notes" {
		t.Fatalf("'%%_' search: %+v", got)
	}
	if got := c.list("O'Connor 100%_notes"); len(got) != 1 {
		t.Fatalf("exact search: %+v", got)
	}
	if got := c.list("' OR 1=1 --"); len(got) != 0 {
		t.Fatalf("injection string must match nothing, got %+v", got)
	}
	if got := c.list(""); len(got) != 3 {
		t.Fatalf("empty query should list all, got %d", len(got))
	}
}

func TestHTMLStoredAsTextAndCSPPresent(t *testing.T) {
	srv, _ := newServer(t, tempDSN(t))
	c := newClient(t, srv)
	c.login()
	c.add("<em>Мысал</em>", "<strong>Сынақ мәтіні</strong>")

	res, data := c.do("GET", "/api/notes", nil, "")
	if ct := res.Header.Get("Content-Type"); !strings.HasPrefix(ct, "application/json") {
		t.Fatalf("content-type: %s", ct)
	}
	var notes []Note
	json.Unmarshal(data, &notes)
	if notes[0].Title != "<em>Мысал</em>" || notes[0].Content != "<strong>Сынақ мәтіні</strong>" {
		t.Fatalf("text must be returned unchanged: %+v", notes[0])
	}

	res, _ = c.do("GET", "/", nil, "")
	csp := res.Header.Get("Content-Security-Policy")
	if !strings.Contains(csp, "script-src 'self'") || strings.Contains(csp, "unsafe-inline") {
		t.Fatalf("bad CSP: %q", csp)
	}
}

func TestValidation(t *testing.T) {
	srv, _ := newServer(t, tempDSN(t))
	c := newClient(t, srv)
	c.login()
	cases := map[string]map[string]string{
		"empty title":    {"title": "", "content": "x"},
		"blank title":    {"title": "   ", "content": "x"},
		"empty content":  {"title": "x", "content": ""},
		"long title":     {"title": strings.Repeat("a", 101), "content": "x"},
		"long content":   {"title": "x", "content": strings.Repeat("a", 2001)},
		"client's owner": {"title": "x", "content": "y", "owner": "admin"},
	}
	for name, body := range cases {
		if res, _ := c.do("POST", "/api/notes", body, c.csrf); res.StatusCode != 400 {
			t.Errorf("%s: want 400, got %d", name, res.StatusCode)
		}
	}
	// граница: ровно 100 символов (кириллица считается по символам, не по байтам)
	if code := c.add(strings.Repeat("ә", 100), "ok"); code != 201 {
		t.Errorf("100-char title: want 201, got %d", code)
	}
	if res, _ := c.do("GET", "/api/notes?q="+strings.Repeat("a", 101), nil, ""); res.StatusCode != 400 {
		t.Errorf("long query: want 400, got %d", res.StatusCode)
	}
}

func TestLogoutKillsSession(t *testing.T) {
	srv, _ := newServer(t, tempDSN(t))
	c := newClient(t, srv)
	c.login()
	if res, _ := c.do("POST", "/logout", nil, c.csrf); res.StatusCode != 204 {
		t.Fatalf("logout: %d", res.StatusCode)
	}
	if res, _ := c.do("GET", "/api/notes", nil, ""); res.StatusCode != 401 {
		t.Fatalf("after logout want 401, got %d", res.StatusCode)
	}
}

func TestNotesSurviveRestart(t *testing.T) {
	dsn := tempDSN(t)
	repo, err := OpenStore(dsn)
	if err != nil {
		t.Fatal(err)
	}
	n, _ := repo.Add("student", "keep", "me")
	repo.Close()

	repo2, err := OpenStore(dsn)
	if err != nil {
		t.Fatal(err)
	}
	defer repo2.Close()
	got, _ := repo2.List("student", "")
	if len(got) != 1 || got[0].ID != n.ID {
		t.Fatalf("note lost after restart: %+v", got)
	}
}
