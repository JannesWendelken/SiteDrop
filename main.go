// SiteDrop puts a website folder online on a fresh Ubuntu or Debian server.
package main

import (
	"crypto/rand"
	_ "embed"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

//go:embed ui.html
var uiHTML string

func main() {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		alert("SiteDrop couldn't start: " + err.Error())
		os.Exit(1)
	}
	b := make([]byte, 24)
	rand.Read(b)
	a := &app{cfg: loadConfig(), token: hex.EncodeToString(b), host: ln.Addr().String(), last: time.Now()}
	go func() {
		if err := (&http.Server{Handler: a, ReadHeaderTimeout: 10 * time.Second}).Serve(ln); err != nil {
			alert("SiteDrop stopped: " + err.Error())
			os.Exit(1)
		}
	}()
	link := "http://" + a.host + "/?t=" + a.token
	if len(os.Args) > 1 && os.Args[1] == "--no-window" {
		fmt.Println(link)
		if len(os.Args) > 2 {
			os.WriteFile(os.Args[2], []byte(link), 0600)
		}
	} else if err := openWindow(link); err != nil {
		alert("SiteDrop couldn't open its window: " + err.Error())
		os.Exit(1)
	}
	// Quit once the window is closed and no deploy is running.
	for {
		time.Sleep(time.Second)
		a.mu.Lock()
		grace := 8 * time.Second
		if !a.seen {
			grace = 2 * time.Minute
		}
		idle := a.open == 0 && !a.busy.Load() && time.Since(a.last) > grace
		a.mu.Unlock()
		if idle {
			return
		}
	}
}

type app struct {
	cfg         *Config
	token, host string
	busy        atomic.Bool
	picking     atomic.Bool
	mu          sync.Mutex
	open        int
	seen        bool
	last        time.Time
}

func (a *app) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	h := w.Header()
	h.Set("Cache-Control", "no-store")
	h.Set("X-Content-Type-Options", "nosniff")
	h.Set("Referrer-Policy", "no-referrer")
	h.Set("X-Frame-Options", "DENY")
	// Only our own window may talk to this server.
	if r.Host != a.host {
		http.Error(w, "forbidden", 403)
		return
	}
	if r.URL.Path == "/" && r.Method == "GET" {
		if r.URL.Query().Get("t") != a.token {
			http.Error(w, "Open SiteDrop.exe again to get a new window.", 403)
			return
		}
		h.Set("Content-Type", "text/html; charset=utf-8")
		h.Set("Content-Security-Policy", "default-src 'none'; style-src 'unsafe-inline'; script-src 'unsafe-inline'; connect-src 'self'; img-src data:")
		fmt.Fprint(w, uiHTML)
		return
	}
	if r.Method != "POST" || r.Header.Get("X-Token") != a.token {
		http.Error(w, "forbidden", 403)
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, 1<<16)
	switch r.URL.Path {
	case "/api/alive":
		io.Copy(io.Discard, r.Body) // the disconnect is only noticed once the body is read
		a.mu.Lock()
		a.open++
		a.seen = true
		a.mu.Unlock()
		w.WriteHeader(200)
		w.(http.Flusher).Flush()
		<-r.Context().Done()
		a.mu.Lock()
		a.open--
		a.last = time.Now()
		a.mu.Unlock()
	case "/api/config":
		a.cfg.mu.Lock()
		defer a.cfg.mu.Unlock()
		reply(w, map[string]string{"host": a.cfg.Host, "folder": a.cfg.Folder, "domain": a.cfg.Domain})
	case "/api/pick":
		if !a.picking.CompareAndSwap(false, true) {
			reply(w, map[string]string{})
			return
		}
		defer a.picking.Store(false)
		p, err := pickFolder()
		if err != nil {
			reply(w, map[string]string{"error": err.Error()})
			return
		}
		reply(w, map[string]string{"folder": p})
	case "/api/inspect":
		var q struct{ Folder string }
		json.NewDecoder(r.Body).Decode(&q)
		s, err := Inspect(q.Folder)
		if err != nil {
			reply(w, map[string]string{"error": err.Error()})
			return
		}
		reply(w, map[string]any{"site": s, "size": human(s.Bytes)})
	case "/api/open":
		var q struct{ URL string }
		json.NewDecoder(r.Body).Decode(&q)
		if u, err := url.Parse(q.URL); err == nil && (u.Scheme == "http" || u.Scheme == "https") && u.Host != "" && !strings.ContainsAny(q.URL, "\" \r\n") {
			openBrowser(u.String())
		}
		reply(w, map[string]string{})
	case "/api/deploy":
		var q Request
		if err := json.NewDecoder(r.Body).Decode(&q); err != nil {
			http.Error(w, "bad request", 400)
			return
		}
		if !a.busy.CompareAndSwap(false, true) {
			http.Error(w, "a deploy is already running", 409)
			return
		}
		defer a.busy.Store(false)
		h.Set("Content-Type", "application/x-ndjson")
		var mu sync.Mutex
		enc := json.NewEncoder(w)
		enc.SetEscapeHTML(false)
		// If the window closes the writes fail quietly and the deploy still finishes.
		Deploy(q, a.cfg, func(e Event) {
			mu.Lock()
			defer mu.Unlock()
			enc.Encode(e)
			w.(http.Flusher).Flush()
		})
	default:
		http.NotFound(w, r)
	}
}

func reply(w http.ResponseWriter, v any) {
	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(v)
}
