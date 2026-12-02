package test

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/url"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/gorilla/websocket"

	"github.com/viveksupe/Trident/internal/backend"
	"github.com/viveksupe/Trident/internal/config"
	"github.com/viveksupe/Trident/internal/facade"
	"github.com/viveksupe/Trident/internal/model"
	"github.com/viveksupe/Trident/internal/pool"
)

// fakeBackend implements backend.Backend over an in-process HTTP target,
// standing in for an actor.
type fakeBackend struct {
	mu       sync.Mutex
	targets  map[string]*httptest.Server // actor name -> target server
	created  []string
	failNext atomic.Bool
}

func newFakeBackend() *fakeBackend { return &fakeBackend{targets: map[string]*httptest.Server{}} }

func (f *fakeBackend) targetServer(handler http.HandlerFunc) *httptest.Server {
	s := httptest.NewServer(handler)
	f.mu.Lock()
	defer f.mu.Unlock()
	f.targets["srv"] = s
	return s
}

func (f *fakeBackend) EnsureReady(ctx context.Context, key model.RouteKey) (*backend.Handle, backend.Dialer, error) {
	f.mu.Lock()
	f.created = append(f.created, key.LogString())
	f.mu.Unlock()
	u, err := url.Parse(f.targetServerDefault().URL)
	if err != nil {
		return nil, nil, err
	}
	addr := strings.TrimPrefix(u.Host, "127.0.0.1:")
	return &backend.Handle{Key: key, Name: "fake-" + key.ActorName("ot-"), CreatedAt: time.Now()},
		backend.TCPDialer{Addr: "127.0.0.1:" + addr}, nil
}

var srvOnce sync.Once
var srvDefault *httptest.Server
var srvOwner *fakeBackend

// actorHandler overrides the default actor responder for one test (the
// WebSocket tests need a real upgrade endpoint behind the facade). Tests
// restore the default with defer.
var actorHandler atomic.Value // http.HandlerFunc

func (f *fakeBackend) setActorHandler(h http.HandlerFunc) { actorHandler.Store(h) }

func (f *fakeBackend) targetServerDefault() *httptest.Server {
	srvOnce.Do(func() {
		srvDefault = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if h, ok := actorHandler.Load().(http.HandlerFunc); ok && h != nil {
				h(w, r)
				return
			}
			w.Header().Set("X-Actor-Path", r.URL.Path)
			w.Header().Add("X-Forwarded-User", "")
			w.WriteHeader(http.StatusOK)
			_, _ = fmt.Fprintf(w, `{"path":%q,"method":%q}`, r.URL.Path, r.Method)
		}))
	})
	return srvDefault
}

func (f *fakeBackend) Get(ctx context.Context, key model.RouteKey) (*backend.Handle, error) {
	return &backend.Handle{Key: key, Name: "fake-" + key.ActorName("ot-")}, nil
}
func (f *fakeBackend) Suspend(ctx context.Context, h *backend.Handle) error { return nil }
func (f *fakeBackend) Delete(ctx context.Context, h *backend.Handle) error  { return nil }
func (f *fakeBackend) ListReady(ctx context.Context) ([]backend.Handle, error) {
	return nil, nil
}

func newTestConfig(t *testing.T) *config.Config {
	t.Helper()
	return &config.Config{
		APIKey: "test-key", ActorAPIKey: "test-key", Features: config.DefaultFeatures(),
		// Isolated dir: the spec cache persists per template next to the DB.
		StateDB: filepath.Join(t.TempDir(), "sessions.db"),
	}
}

func newFacade(t *testing.T) (*fakeBackend, *httptest.Server) {
	t.Helper()
	backendImpl := newFakeBackend()
	log := slog.New(slog.NewTextHandler(io.Discard, nil))
	pl := pool.New(backendImpl, nil, log, time.Minute, time.Hour, time.Hour)
	pl.AllowSuspend = false
	s := facade.New(newTestConfig(t), pl, log)
	srv := httptest.NewServer(s.Handler())
	t.Cleanup(srv.Close)
	return backendImpl, srv
}

func do(t *testing.T, srv *httptest.Server, method, path, key string, hdr map[string]string) (*http.Response, string) {
	t.Helper()
	req, err := http.NewRequest(method, srv.URL+path, nil)
	if err != nil {
		t.Fatal(err)
	}
	if key != "" {
		req.Header.Set("Authorization", "Bearer "+key)
	}
	for k, v := range hdr {
		req.Header.Set(k, v)
	}
	resp, err := srv.Client().Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	return resp, string(body)
}

func TestFacadeAuthRequired(t *testing.T) {
	_, srv := newFacade(t)
	resp, body := do(t, srv, http.MethodGet, "/files/cwd", "", nil)
	if resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("want 401 without key, got %d (%s)", resp.StatusCode, body)
	}
	if !strings.Contains(body, "Invalid API key") {
		t.Fatalf("body %s lacks open-terminal error shape", body)
	}
}

func TestFacadeConfigIsPublicAndUnproxied(t *testing.T) {
	_, srv := newFacade(t)
	resp, body := do(t, srv, http.MethodGet, "/api/config", "", nil)
	if resp.StatusCode != 200 {
		t.Fatalf("/api/config must be public, got %d", resp.StatusCode)
	}
	var parsed struct {
		Features map[string]bool `json:"features"`
	}
	if err := json.Unmarshal([]byte(body), &parsed); err != nil {
		t.Fatalf("features not JSON: %s", body)
	}
	if !parsed.Features["terminal"] || !parsed.Features["agents"] {
		t.Fatalf("features missing core flags: %v", parsed.Features)
	}
	if parsed.Features["browser"] || parsed.Features["desktop"] {
		t.Fatalf("browser/desktop must be off in v1: %v", parsed.Features)
	}
}

func TestFacadeTemplatesIs404JSON(t *testing.T) {
	_, srv := newFacade(t)
	resp, body := do(t, srv, http.MethodGet, "/api/v1/terminals/templates", "", nil)
	if resp.StatusCode != http.StatusNotFound {
		t.Fatalf("templates must 404, got %d", resp.StatusCode)
	}
	if !strings.Contains(body, "\"detail\"") {
		t.Fatalf("404 must be JSON detail shape: %s", body)
	}
}

func TestFacadeHealthz(t *testing.T) {
	_, srv := newFacade(t)
	resp, _ := do(t, srv, http.MethodGet, "/healthz", "", nil)
	if resp.StatusCode != 200 {
		t.Fatalf("healthz: %d", resp.StatusCode)
	}
}

func TestFacadeProxiesToActorAndRoutesByChat(t *testing.T) {
	backendImpl, srv := newFacade(t)
	hdr := map[string]string{"X-User-Id": "user-1", "X-Session-Id": "chat-1"}
	resp, body := do(t, srv, http.MethodGet, "/files/list?directory=.", "test-key", hdr)
	if resp.StatusCode != 200 {
		t.Fatalf("proxy failed: %d %s", resp.StatusCode, body)
	}
	if !strings.Contains(body, `"/files/list"`) {
		t.Fatalf("actor did not see the path: %s", body)
	}
	// Same chat twice must hit the singleflight/created list once.
	_, _ = do(t, srv, http.MethodGet, "/files/cwd", "test-key", hdr)
	created := len(backendImpl.created)
	if created != 1 {
		t.Fatalf("route chats must map to one actor; creates=%d", created)
	}
}

func TestFacadeOpenAPIIsKeylessAndProxied(t *testing.T) {
	backendImpl, srv := newFacade(t)
	// Open WebUI fetches specs with no Authorization header at all.
	resp, body := do(t, srv, http.MethodGet, "/openapi.json", "", map[string]string{"X-User-Id": "u1"})
	if resp.StatusCode != 200 {
		t.Fatalf("keyless /openapi.json must proxy without auth, got %d (%s)", resp.StatusCode, body)
	}
	if !strings.Contains(body, `"path":"/openapi.json"`) {
		t.Fatalf("actor did not serve the path: %s", body)
	}
	if len(backendImpl.created) != 1 {
		t.Fatalf("expected one actor create for the adhoc route, got %d", len(backendImpl.created))
	}
}

func TestFacadeBadKeyVariants(t *testing.T) {
	_, srv := newFacade(t)
	resp, _ := do(t, srv, http.MethodGet, "/execute", "wrong-key", nil)
	if resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("wrong key must 401, got %d", resp.StatusCode)
	}
}

// newFacadeCapped mirrors newFacade on a pool with actor-creation caps (R3).
func newFacadeCapped(t *testing.T, maxActors, maxActorsPerUser int) *httptest.Server {
	t.Helper()
	backendImpl := newFakeBackend()
	log := slog.New(slog.NewTextHandler(io.Discard, nil))
	pl := pool.New(backendImpl, nil, log, time.Minute, time.Hour, time.Hour)
	pl.AllowSuspend = false
	pl.MaxActors = maxActors
	pl.MaxActorsPerUser = maxActorsPerUser
	s := facade.New(newTestConfig(t), pl, log)
	srv := httptest.NewServer(s.Handler())
	t.Cleanup(srv.Close)
	return srv
}

// TestFacadeActorCapServes429 covers the R3 route-level contract: creates
// admit up to the cap, the next new header pair gets 429 with a STATIC
// detail (no caps, counts or identities leak), sessions at the cap keep
// working, and the per-user cap isolates one user's flood from everyone
// else.
func TestFacadeActorCapServes429(t *testing.T) {
	t.Run("global cap", func(t *testing.T) {
		srv := newFacadeCapped(t, 1, 0)
		u1c1 := map[string]string{"X-User-Id": "u1", "X-Session-Id": "c1"}

		resp, _ := do(t, srv, http.MethodGet, "/probe", "test-key", u1c1)
		if resp.StatusCode != http.StatusOK {
			t.Fatalf("first create: status = %d, want 200", resp.StatusCode)
		}
		resp, body := do(t, srv, http.MethodGet, "/probe", "test-key",
			map[string]string{"X-User-Id": "u1", "X-Session-Id": "c2"})
		if resp.StatusCode != http.StatusTooManyRequests {
			t.Fatalf("create past cap: status = %d body = %s, want 429", resp.StatusCode, body)
		}
		if !strings.Contains(body, `"detail":"actor capacity reached"`) {
			t.Fatalf("429 body must carry the static detail, got %s", body)
		}
		for _, leak := range []string{"TRI_MAX_ACTORS", "would exceed", `"u1"`} {
			if strings.Contains(body, leak) {
				t.Fatalf("429 detail leaks internals (%q): %s", leak, body)
			}
		}
		// The session at the cap keeps serving.
		resp, _ = do(t, srv, http.MethodGet, "/probe", "test-key", u1c1)
		if resp.StatusCode != http.StatusOK {
			t.Fatalf("session at the cap must keep working, status = %d", resp.StatusCode)
		}
	})

	t.Run("per-user cap isolates users", func(t *testing.T) {
		srv := newFacadeCapped(t, 10, 1) // headroom: only the per-user cap fires
		resp, _ := do(t, srv, http.MethodGet, "/probe", "test-key",
			map[string]string{"X-User-Id": "user-a", "X-Session-Id": "c1"})
		if resp.StatusCode != http.StatusOK {
			t.Fatalf("user A first create: status = %d, want 200", resp.StatusCode)
		}
		resp, body := do(t, srv, http.MethodGet, "/probe", "test-key",
			map[string]string{"X-User-Id": "user-a", "X-Session-Id": "c2"})
		if resp.StatusCode != http.StatusTooManyRequests {
			t.Fatalf("user A past per-user cap: status = %d body = %s, want 429", resp.StatusCode, body)
		}
		// User A's cap must not block user B.
		resp, _ = do(t, srv, http.MethodGet, "/probe", "test-key",
			map[string]string{"X-User-Id": "user-b", "X-Session-Id": "c1"})
		if resp.StatusCode != http.StatusOK {
			t.Fatalf("user B must be unaffected by user A's cap, status = %d", resp.StatusCode)
		}
	})
}

// newFacadeWSKeys builds a facade whose front and actor keys DIFFER, so the
// credential-translation paths (spliceWS / spliceBrowserWS) actually run —
// equal keys silently fall back to the plain proxy.
func newFacadeWSKeys(t *testing.T) (*fakeBackend, *httptest.Server) {
	t.Helper()
	backendImpl := newFakeBackend()
	log := slog.New(slog.NewTextHandler(io.Discard, nil))
	pl := pool.New(backendImpl, nil, log, time.Minute, time.Hour, time.Hour)
	pl.AllowSuspend = false
	cfg := newTestConfig(t)
	cfg.APIKey = "front-key"
	cfg.ActorAPIKey = "actor-key"
	s := facade.New(cfg, pl, log)
	srv := httptest.NewServer(s.Handler())
	t.Cleanup(srv.Close)
	return backendImpl, srv
}

// TestFacadeBrowserWSFirstFrameAuth covers the Open WebUI relay contract: a
// WebSocket upgrade WITHOUT an Authorization header (the relay — and any
// browser — cannot send one on new WebSocket()) must authenticate in the
// first frame with the FRONT key, while the actor receives the ACTOR key and
// the routing headers. Frames must flow both ways through the splice.
func TestFacadeBrowserWSFirstFrameAuth(t *testing.T) {
	backendImpl, srv := newFacadeWSKeys(t)

	const (
		frontKey = "front-key"
		actorKey = "actor-key"
	)
	gotToken := make(chan string, 1)
	gotUser := make(chan string, 1)
	upgrader := websocket.Upgrader{}
	backendImpl.setActorHandler(func(w http.ResponseWriter, r *http.Request) {
		// The actor insists on its own key, on the header too.
		if r.Header.Get("Authorization") != "Bearer "+actorKey {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		ws, err := upgrader.Upgrade(w, r, nil)
		if err != nil {
			return
		}
		defer ws.Close()
		// Routing headers must survive the splice (the relay's X-User-Id /
		// X-Session-Id choose the actor).
		gotUser <- r.Header.Get("X-User-Id") + "/" + r.Header.Get("X-Session-Id")
		// The credential frame must arrive rewritten to the actor key.
		_, auth, err := ws.ReadMessage()
		if err != nil {
			return
		}
		var af struct {
			Type  string `json:"type"`
			Token string `json:"token"`
		}
		_ = json.Unmarshal(auth, &af)
		gotToken <- af.Token
		// Both directions must carry frames verbatim.
		_ = ws.WriteMessage(websocket.TextMessage, []byte(`{"type":"output","sequence":0}`))
		_, msg, err := ws.ReadMessage()
		if err != nil {
			return
		}
		if !strings.Contains(string(msg), "browser-input") {
			t.Errorf("client frame mangled on the way in: %q", msg)
		}
	})
	t.Cleanup(func() { backendImpl.setActorHandler(nil) })

	// The relay dials with routing headers but NO Authorization header.
	h := http.Header{}
	h.Set("X-User-Id", "user-1")
	h.Set("X-Session-Id", "chat-1")
	conn, resp, err := websocket.DefaultDialer.Dial("ws"+strings.TrimPrefix(srv.URL, "http")+"/api/terminals/sess1", h)
	if err != nil {
		t.Fatalf("header-less WS dial (the relay's shape) failed: %v (resp %v)", err, resp)
	}
	defer conn.Close()

	// First frame carries the FRONT key, plus fields that must survive the
	// rewrite (openMachineSocket sends chat_id, cursor, resume...).
	_ = conn.WriteMessage(websocket.TextMessage,
		[]byte(`{"type":"auth","token":"`+frontKey+`","chat_id":"chat-1","cursor":7,"resume":true}`))
	_ = conn.WriteMessage(websocket.TextMessage,
		[]byte(`{"type":"input","data":"browser-input"}`))

	select {
	case tok := <-gotToken:
		if tok != actorKey {
			t.Fatalf("actor saw token %q, want the actor key (rewrite missing)", tok)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("auth frame never reached the actor")
	}
	select {
	case u := <-gotUser:
		if u != "user-1/chat-1" {
			t.Fatalf("routing headers lost across the splice: %q", u)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("upgrade never reached the actor")
	}
	// The actor's pushed output must reach the client.
	_ = conn.SetReadDeadline(time.Now().Add(5 * time.Second))
	if _, _, err := conn.ReadMessage(); err != nil {
		t.Fatalf("actor output never reached the client: %v", err)
	}
}

// TestFacadeBrowserWSWrongTokenCloses4001: a wrong first-frame token must
// close with open-terminal's own code (4001 — what Open WebUI's panel maps
// to "Terminal access denied") and must NOT wake or create any actor. A
// wrong-but-present bearer header on an upgrade stays a plain 401.
func TestFacadeBrowserWSWrongTokenCloses4001(t *testing.T) {
	backendImpl, srv := newFacadeWSKeys(t)

	// Wrong first-frame token → close 4001, no actor work.
	h := http.Header{}
	h.Set("X-User-Id", "user-1")
	h.Set("X-Session-Id", "chat-1")
	conn, resp, err := websocket.DefaultDialer.Dial("ws"+strings.TrimPrefix(srv.URL, "http")+"/api/terminals/sess1", h)
	if err != nil {
		t.Fatalf("dial: %v (resp %v)", err, resp)
	}
	_ = conn.WriteMessage(websocket.TextMessage,
		[]byte(`{"type":"auth","token":"wrong-key","chat_id":"chat-1"}`))
	_ = conn.SetReadDeadline(time.Now().Add(5 * time.Second))
	_, _, err = conn.ReadMessage()
	closeErr, ok := err.(*websocket.CloseError)
	if !ok || closeErr.Code != 4001 {
		t.Fatalf("wrong token must close 4001 (open-terminal's own code), got %v", err)
	}
	_ = conn.Close()
	if n := len(backendImpl.created); n != 0 {
		t.Fatalf("a refused credential must not wake actors; %d created", n)
	}

	// Wrong bearer header on an upgrade is a handshake 401, not frame auth.
	h2 := http.Header{}
	h2.Set("Authorization", "Bearer wrong")
	h2.Set("X-User-Id", "user-1")
	_, resp2, err := websocket.DefaultDialer.Dial("ws"+strings.TrimPrefix(srv.URL, "http")+"/api/terminals/sess1", h2)
	if err == nil || resp2 == nil || resp2.StatusCode != http.StatusUnauthorized {
		t.Fatalf("wrong bearer must stay a 401, got err=%v resp=%v", err, resp2)
	}
	if n := len(backendImpl.created); n != 0 {
		t.Fatalf("a refused credential must not wake actors; %d created", n)
	}
}
