package qauth

import (
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"regexp"
	"strings"
	"sync"
)

// Helpers shared by the BFF kit (bff.go, bff_forward.go).

func randomToken(n int) string {
	b := make([]byte, n)
	if _, err := rand.Read(b); err != nil {
		panic("qauth: no randomness: " + err.Error()) // never continue without it
	}
	return base64.RawURLEncoding.EncodeToString(b)
}

func sha256Raw(s string) []byte {
	h := sha256.Sum256([]byte(s))
	return h[:]
}

func sha256Hex(s string) string { return hex.EncodeToString(sha256Raw(s)) }

// sameString compares two strings without stopping at the first difference.
func sameString(a, b string) bool { return subtle.ConstantTimeCompare([]byte(a), []byte(b)) == 1 }

// cookieSpec is how one cookie is written.
type cookieSpec struct {
	Name     string
	Path     string
	Secure   bool
	SameSite http.SameSite
}

func (c cookieSpec) set(w http.ResponseWriter, value string, maxAgeSeconds int) {
	if maxAgeSeconds < 1 {
		maxAgeSeconds = 1
	}
	http.SetCookie(w, &http.Cookie{Name: c.Name, Value: value, Path: c.Path, MaxAge: maxAgeSeconds, HttpOnly: true, Secure: c.Secure, SameSite: c.SameSite})
}

func (c cookieSpec) clear(w http.ResponseWriter) {
	http.SetCookie(w, &http.Cookie{Name: c.Name, Value: "", Path: c.Path, MaxAge: -1, HttpOnly: true, Secure: c.Secure, SameSite: c.SameSite})
}

var (
	cookieNameRe = regexp.MustCompile("^[A-Za-z0-9!#$%&'*+.^_`|~-]+$")
	cookiePathRe = regexp.MustCompile(`^/[A-Za-z0-9/._~-]*$`)
)

func (c cookieSpec) check(what string) error {
	if !cookieNameRe.MatchString(c.Name) {
		return fmt.Errorf("qauth: %s: the cookie name is not valid", what)
	}
	if !cookiePathRe.MatchString(c.Path) {
		return fmt.Errorf("qauth: %s: the cookie path is not valid", what)
	}
	if strings.HasPrefix(c.Name, "__Host-") && (!c.Secure || c.Path != "/") {
		return fmt.Errorf("qauth: %s: a __Host- cookie must be Secure with path \"/\"", what)
	}
	if strings.HasPrefix(c.Name, "__Secure-") && !c.Secure {
		return fmt.Errorf("qauth: %s: a __Secure- cookie must be Secure", what)
	}
	return nil
}

// bffEnvelope writes qAuth's error envelope: {success:false, status, message: code, error:{code, message}}.
func bffEnvelope(w http.ResponseWriter, status int, code, message string, headers map[string]string) {
	for k, v := range headers {
		w.Header().Set(k, v)
	}
	writeJSON(w, status, map[string]any{
		"success": false, "status": status, "message": code,
		"error": map[string]any{"code": code, "message": message},
	})
}

func writeJSON(w http.ResponseWriter, status int, body any) {
	h := w.Header()
	h.Set("Content-Type", "application/json; charset=utf-8")
	h.Set("Cache-Control", "no-store")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(body)
}

// errTooLarge says a body is longer than allowed.
var errTooLarge = errors.New("qauth: the body is too large")

// readCapped reads at most max bytes; errTooLarge when the body is longer (the rest is never read).
func readCapped(r *http.Request, max int64) ([]byte, error) {
	if r.ContentLength > max {
		return nil, errTooLarge
	}
	if r.Body == nil || r.Body == http.NoBody {
		return nil, nil
	}
	b, err := io.ReadAll(io.LimitReader(r.Body, max+1))
	if err != nil {
		return nil, err
	}
	if int64(len(b)) > max {
		return nil, errTooLarge
	}
	return b, nil
}

// SafeReturnTo is a "return to" address that is safe to redirect to: a path on
// this same site ("/reports?x=1#top"). Anything else (another site, "//host",
// "/\host", a scheme, control characters, a path that normalizes to "//...")
// gives fallback, so a sign-in can never become an open redirect.
func SafeReturnTo(value, fallback string) string {
	if value == "" || len(value) > 2048 || !strings.HasPrefix(value, "/") || strings.HasPrefix(value, "//") || strings.HasPrefix(value, "/\\") {
		return fallback
	}
	for _, c := range value {
		if c < 0x20 || (c >= 0x7f && c <= 0x9f) || c == '\\' {
			return fallback
		}
	}
	u, err := url.Parse(value)
	if err != nil || u.Scheme != "" || u.Host != "" || u.User != nil {
		return fallback
	}
	out := cleanPath(u.EscapedPath())
	if u.RawQuery != "" || strings.Contains(value, "?") {
		out += "?" + u.RawQuery
	}
	if u.Fragment != "" {
		out += "#" + u.EscapedFragment()
	}
	if !strings.HasPrefix(out, "/") || strings.HasPrefix(out, "//") {
		return fallback
	}
	return out
}

// cleanPath removes "." and ".." segments like a browser's URL parser does.
func cleanPath(p string) string {
	if p == "" {
		return "/"
	}
	segs := strings.Split(p, "/")[1:]
	var out []string
	for i, s := range segs {
		switch s {
		case ".":
			if i == len(segs)-1 {
				out = append(out, "")
			}
		case "..":
			if len(out) > 0 {
				out = out[:len(out)-1]
			}
			if i == len(segs)-1 {
				out = append(out, "")
			}
		default:
			out = append(out, s)
		}
	}
	return "/" + strings.Join(out, "/")
}

// keyedMutex runs functions one after another per key (in this process).
type keyedMutex struct {
	mu sync.Mutex
	m  map[string]*keyedEntry
}

type keyedEntry struct {
	mu   sync.Mutex
	refs int
}

func (k *keyedMutex) do(key string, fn func() error) error {
	k.mu.Lock()
	if k.m == nil {
		k.m = map[string]*keyedEntry{}
	}
	e := k.m[key]
	if e == nil {
		e = &keyedEntry{}
		k.m[key] = e
	}
	e.refs++
	k.mu.Unlock()
	e.mu.Lock()
	defer func() {
		e.mu.Unlock()
		k.mu.Lock()
		e.refs--
		if e.refs == 0 {
			delete(k.m, key)
		}
		k.mu.Unlock()
	}()
	return fn()
}
