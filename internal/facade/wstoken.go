// WebSocket credential translation. When the front-side API key and the
// actor key differ, terminal and agent WebSocket upgrades cannot ride
// httputil.ReverseProxy: they authenticate inside their first JSON frame
// ({"type":"auth","token":...}), and the 101 response carries the whole
// connection from then on. spliceWS hijacks the client connection, performs
// the upgrade against the actor itself, rewrites the token in the first auth
// frame, then mirrors frames in both directions byte-for-byte.
//
// spliceBrowserWS covers the clients that cannot present a bearer header at
// all: Open WebUI's backend relay connects machine WebSockets with routing
// headers only and authenticates in the first frame (open-terminal's own WS
// contract — a browser cannot set headers on new WebSocket()). There the
// credential frame is read and validated BEFORE any actor is woken.
package facade

import (
	"bufio"
	"bytes"
	"crypto/rand"
	"crypto/sha1"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"strings"
	"sync"
	"time"

	"github.com/viveksupe/Trident/internal/model"
	"github.com/viveksupe/Trident/internal/pool"
)

// frameAuthTimeout is the window a frame-authenticated client has to deliver
// its first auth frame — the same 10s open-terminal's _authenticate_websocket
// allows before closing 4001.
const frameAuthTimeout = 10 * time.Second

// opcodeClose is RFC 6455's close opcode.
const opcodeClose = 0x8

// wsGUID is the fixed GUID RFC 6455 appends to the client key when computing
// Sec-WebSocket-Accept.
const wsGUID = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11"

// acceptKey computes the Sec-WebSocket-Accept value for a client key.
func acceptKey(clientKey string) string {
	h := sha1.Sum([]byte(clientKey + wsGUID))
	return base64.StdEncoding.EncodeToString(h[:])
}

// handshakeKey returns the client's Sec-Websocket-Key, or a freshly
// generated one when the client upgraded without it. The key is not a
// credential — it only proves the peer speaks WebSocket — but every real
// client sends its own random value, so a fallback must never be a shared
// constant either: one 16-byte value is generated per handshake (RFC 6455's
// required key shape), exactly as a real WS client would.
func handshakeKey(r *http.Request) string {
	if k := r.Header.Get("Sec-Websocket-Key"); k != "" {
		return k
	}
	var b [16]byte
	_, _ = rand.Read(b[:]) // never errors on Go 1.24+: always fills b
	return base64.StdEncoding.EncodeToString(b[:])
}

// isWebSocketUpgrade reports a WebSocket upgrade request.
func isWebSocketUpgrade(r *http.Request) bool {
	if !strings.EqualFold(r.Header.Get("Upgrade"), "websocket") {
		return false
	}
	for _, v := range r.Header.Values("Connection") {
		for _, tok := range strings.Split(v, ",") {
			if strings.EqualFold(strings.TrimSpace(tok), "upgrade") {
				return true
			}
		}
	}
	return false
}

// spliceWS performs the upgrade + token rewrite + frame mirror. It returns
// true when the request is fully handled: either the connection was spliced
// for its lifetime, or an error response was already delivered — through w
// before the hijack, raw on clientConn after it. It returns false only when it
// took no action and w was never hijacked, so the caller may fall through to
// the plain proxy. After Hijack the ResponseWriter is dead: every failure must
// go raw on clientConn, and none may fall through — routeNoAuth would
// otherwise re-run the upgrade against a closed writer.
func (s *Server) spliceWS(w http.ResponseWriter, r *http.Request, ready pool.Ready) bool {
	hj, ok := w.(http.Hijacker)
	if !ok {
		return false
	}

	// Dial the actor BEFORE hijacking: a failure here is answered through the
	// normal ResponseWriter, and r.Context() ties the dial to the client's
	// liveness (a background context let a dead client's dial run on).
	actorConn, err := ready.Dialer.DialConn(r.Context(), "tcp")
	if err != nil {
		writeJSON(w, http.StatusBadGateway, detail{"actor connection failed"})
		return true
	}
	defer actorConn.Close()

	clientConn, clientBuf, err := hj.Hijack()
	if err != nil {
		// The takeover failed before w was consumed: the caller's plain
		// proxy can still attempt the upgrade through the live writer.
		return false
	}
	defer clientConn.Close()

	actorBuf := bufio.NewReader(actorConn)

	if _, err := actorConn.Write([]byte(s.actorUpgradeRequest(r))); err != nil {
		writeSpliceError(clientConn, "actor connection failed")
		return true
	}

	resp, err := http.ReadResponse(actorBuf, r)
	if err != nil || resp.StatusCode != http.StatusSwitchingProtocols {
		writeSpliceError(clientConn, "actor refused the terminal upgrade")
		return true
	}

	// Mirror the 101 (status line + WS response headers: Sec-WebSocket-Accept,
	// protocol, extensions) verbatim, then splice. Extensions are the one
	// exception: none were offered toward the actor, so none may be
	// negotiated back — a client compressing against a splice that speaks no
	// extensions would corrupt every frame after the handshake.
	var out strings.Builder
	fmt.Fprintf(&out, "HTTP/1.1 101 Switching Protocols\r\n")
	for k, vs := range resp.Header {
		if normalHeader(k) == "Sec-Websocket-Extensions" {
			continue
		}
		for _, v := range vs {
			fmt.Fprintf(&out, "%s: %s\r\n", k, v)
		}
	}
	out.WriteString("\r\n")
	if _, err := clientConn.Write([]byte(out.String())); err != nil {
		// The client connection already failed mid-response: nothing more
		// can be delivered on it, but the request was handled — falling
		// through would run a second upgrade on the hijacked writer.
		return true
	}

	// Frames the client already had in flight beyond the upgrade request ride
	// clientBuf; splice them through the same path so an early auth frame is
	// still rewritten.
	s.mirrorFrames(clientBuf.Reader, clientConn, actorBuf, actorConn)
	return true
}

// actorUpgradeRequest builds the upgrade request the actor sees: same path +
// WS headers, but the actor API key instead of the front-side key. The
// client's Sec-Websocket-Extensions offer is dropped: the splice speaks no
// extensions, and a negotiated permessage-deflate would put the first auth
// frame on the wire compressed — unreadable to the rewrite scan. Browsers
// always offer it, so the offer must die here.
func (s *Server) actorUpgradeRequest(r *http.Request) string {
	var req strings.Builder
	fmt.Fprintf(&req, "%s %s HTTP/1.1\r\n", r.Method, r.URL.RequestURI())
	req.WriteString("Connection: Upgrade\r\nUpgrade: websocket\r\n")
	fmt.Fprintf(&req, "Host: %s\r\n", r.Host)
	for k, vs := range r.Header {
		switch normalHeader(k) {
		case "Authorization", "Connection", "Upgrade", "Sec-Websocket-Key",
			"Sec-Websocket-Version", "Sec-Websocket-Extensions": // set below or rewritten
		default:
			for _, v := range vs {
				fmt.Fprintf(&req, "%s: %s\r\n", k, v)
			}
		}
	}
	fmt.Fprintf(&req, "Sec-Websocket-Key: %s\r\n", handshakeKey(r))
	req.WriteString("Sec-Websocket-Version: 13\r\n")
	fmt.Fprintf(&req, "Authorization: Bearer %s\r\n", s.cfg.ActorAPIKey)
	req.WriteString("\r\n")
	return req.String()
}

// spliceBrowserWS serves a WebSocket upgrade that cannot present a bearer
// header. Open WebUI's backend relay (and any browser dialing the machine
// directly) authenticates in the FIRST frame — open-terminal's own WS
// contract — so the upgrade carries routing headers only. The credential
// frame is read and validated BEFORE any actor is woken: trident answers the
// client's handshake itself, reads the frame (10s window, open-terminal's
// own), checks the front-side key, rewrites it to the actor key, and only
// then acquires the actor, performs the upgrade toward it and splices the
// connection byte-for-byte. Failures close with open-terminal's own codes so
// Open WebUI's relay maps them unchanged: 4001 for a refused credential,
// 1011 (retryable) for an unreachable actor.
//
// The call owns the connection for its lifetime: it returns only after both
// directions have ended and the inflight refcount it took from Acquire is
// released (same contract as spliceWS for routeNoAuth).
func (s *Server) spliceBrowserWS(w http.ResponseWriter, r *http.Request) {
	hj, ok := w.(http.Hijacker)
	if !ok {
		// The writer was never touched: answer as any other auth failure.
		writeJSON(w, http.StatusUnauthorized, detail{"Invalid API key"})
		return
	}
	clientConn, clientBuf, err := hj.Hijack()
	if err != nil {
		// Hijack failed before anything was written: same as above.
		writeJSON(w, http.StatusUnauthorized, detail{"Invalid API key"})
		return
	}
	defer clientConn.Close()

	// Answer the handshake ourselves — the client will not send its
	// credential until the upgrade completes. No extensions are negotiated:
	// the splice below speaks none, so every frame stays raw and the rewrite
	// scan can read them.
	clientKey := handshakeKey(r)
	var resp strings.Builder
	resp.WriteString("HTTP/1.1 101 Switching Protocols\r\n")
	resp.WriteString("Upgrade: websocket\r\nConnection: Upgrade\r\n")
	fmt.Fprintf(&resp, "Sec-WebSocket-Accept: %s\r\n\r\n", acceptKey(clientKey))
	if _, err := clientConn.Write([]byte(resp.String())); err != nil {
		return
	}

	// Validate the credential before any actor work: a wrong key must not
	// wake (or create) an actor, exactly as a wrong bearer header never does.
	frame, ok := s.readBrowserAuthFrame(clientConn, clientBuf.Reader)
	if !ok {
		return // client answered with 4001 (or it closed) — teardown
	}

	// The routing identity rides the same headers as every other proxied
	// request (the relay sends X-User-Id / X-Session-Id on the upgrade).
	key := model.NewRouteKey(r.Header.Get("X-User-Id"), r.Header.Get("X-Session-Id"))
	ready, inflight, err := s.pl.Acquire(r.Context(), key)
	if err != nil {
		// The handshake is already answered with a 101, so the failure is
		// delivered as a close frame. 1011 stays retryable in Open WebUI's
		// relay mapping — 4001 would tell the user their key is wrong.
		s.log.Warn("acquire failed", "key", key.LogString(), "path", r.URL.Path, "err", err)
		writeWSClose(clientConn, 1011, "actor not ready")
		return
	}
	defer inflight.Done()

	actorConn, err := ready.Dialer.DialConn(r.Context(), "tcp")
	if err != nil {
		writeWSClose(clientConn, 1011, "actor connection failed")
		return
	}
	defer actorConn.Close()
	actorBuf := bufio.NewReader(actorConn)

	if _, err := actorConn.Write([]byte(s.actorUpgradeRequest(r))); err != nil {
		writeWSClose(clientConn, 1011, "actor connection failed")
		return
	}
	actorResp, err := http.ReadResponse(actorBuf, r)
	if err != nil || actorResp.StatusCode != http.StatusSwitchingProtocols {
		// Consumed, not mirrored: the client already holds trident's 101.
		writeWSClose(clientConn, 1011, "actor refused the terminal upgrade")
		return
	}

	// Forward the validated (and already rewritten) credential frame, then
	// raw-splice both directions — frames the client sent beyond the auth
	// frame ride clientBuf and are drained first by rawSplice.
	if err := writeMaskedFrame(actorConn, frame.head, frame.payload); err != nil {
		writeWSClose(clientConn, 1011, "actor connection failed")
		return
	}
	rawSplice(clientBuf.Reader, clientConn, actorBuf, actorConn)
}

// readBrowserAuthFrame reads and validates the first frame — the credential —
// of a frame-authenticated connection. On success the frame is returned with
// its token rewritten to the actor key, ready to forward; on failure the
// client has been answered with open-terminal's own close code (4001) and
// the caller only has to tear the connection down.
func (s *Server) readBrowserAuthFrame(clientConn net.Conn, clientBuf *bufio.Reader) (wsFrame, bool) {
	// The same auth window open-terminal gives its own WS clients. The
	// deadline also bounds this read — without it a silent client would pin
	// the hijacked connection (and its goroutine) forever.
	_ = clientConn.SetReadDeadline(time.Now().Add(frameAuthTimeout))
	defer func() { _ = clientConn.SetReadDeadline(time.Time{}) }()

	f, err := readWSFrame(clientBuf)
	if err != nil {
		if errors.Is(err, os.ErrDeadlineExceeded) {
			writeWSClose(clientConn, 4001, "Auth timeout or invalid payload")
			return wsFrame{}, false
		}
		var big oversizeFrame
		if errors.As(err, &big) {
			// The auth frame is a small JSON object; an oversized first
			// frame cannot be it.
			writeWSClose(clientConn, 4001, "Invalid API key")
		}
		return wsFrame{}, false // EOF or RFC 6455 violation: teardown
	}
	if f.opcode == opcodeClose {
		return wsFrame{}, false // the client closed before authenticating
	}
	token, ok := authToken(f.payload)
	if !ok || !s.cfg.KeyMatches(token) {
		writeWSClose(clientConn, 4001, "Invalid API key")
		return wsFrame{}, false
	}
	if rewritten, ok := rewriteAuthToken(f.payload, s.cfg.ActorAPIKey); ok {
		f.payload = rewritten
	}
	return f, true
}

// authToken extracts the token of an auth frame payload ("" when the payload
// is not one).
func authToken(payload []byte) (string, bool) {
	var f wsAuthFrame
	if json.Unmarshal(payload, &f) != nil || f.Type != "auth" {
		return "", false
	}
	return f.Token, true
}

// writeWSClose sends a close frame carrying code and reason. Server frames
// are unmasked (RFC 6455); the reason is truncated to keep code+reason
// within the 125-byte control-frame limit. The close code is mirrored from
// open-terminal's own WS semantics so Open WebUI's terminal panel maps it
// to its intended error screen (4001 → "Terminal access denied").
func writeWSClose(conn net.Conn, code int, reason string) {
	if len(reason) > 123 {
		reason = reason[:123]
	}
	frame := make([]byte, 2, 4+len(reason))
	frame[0] = 0x88 // FIN + close opcode
	frame[1] = byte(2 + len(reason))
	frame = append(frame, byte(code>>8), byte(code))
	frame = append(frame, reason...)
	_, _ = conn.Write(frame)
}

// rawSplice mirrors both directions until either side closes. Whichever
// direction finishes closes BOTH connections so the other side's blocked
// read unblocks; the call returns only after both directions have ended (the
// same teardown contract as mirrorFrames — see its note on refcounts).
func rawSplice(clientBuf *bufio.Reader, clientConn net.Conn, actorBuf *bufio.Reader, actorConn net.Conn) {
	var wg sync.WaitGroup
	wg.Add(2)
	go func() {
		defer wg.Done()
		defer actorConn.Close()
		defer clientConn.Close()
		_, _ = io.Copy(actorConn, bufioFirstThen{r: clientBuf, c: clientConn})
	}()
	go func() {
		defer wg.Done()
		defer actorConn.Close()
		defer clientConn.Close()
		_, _ = io.Copy(clientConn, bufioFirstThen{r: actorBuf, c: actorConn})
	}()
	wg.Wait()
}

// writeSpliceError delivers an open_terminal-shaped error (502 +
// {"detail": ...}) directly on a hijacked client connection: after Hijack the
// ResponseWriter can no longer carry bytes, and routeNoAuth must not fall
// through to the reverse proxy's second upgrade attempt.
func writeSpliceError(conn net.Conn, msg string) {
	body, err := json.Marshal(detail{msg})
	if err != nil {
		return // detail is a plain string field; cannot fail in practice
	}
	_, _ = fmt.Fprintf(conn, "HTTP/1.1 502 Bad Gateway\r\n"+
		"Content-Type: application/json\r\n"+
		"Content-Length: %d\r\n"+
		"Connection: close\r\n\r\n%s", len(body), body)
}

// mirrorFrames rewrites the first client auth frame, then mirrors both
// directions until either side closes. Whichever direction finishes closes
// BOTH connections so the other side's blocked read unblocks, and the call
// returns only after both directions have ended: spliceWS must never outlive
// either socket, because routeNoAuth releases its inflight refcount only when
// spliceWS returns (a one-directional teardown — a client dying while the
// actor stays silent — pins the pool session forever: the sweep skips
// sessions with inflight > 0).
func (s *Server) mirrorFrames(clientBuf *bufio.Reader, clientConn net.Conn, actorBuf *bufio.Reader, actorConn net.Conn) {
	var wg sync.WaitGroup
	wg.Add(2)
	// Client → actor with first-frame rewrite, bounded scan: the protocol
	// places the auth frame first; a hostile client sending non-auth frames
	// still gets through after this loop gives up rewriting.
	go func() {
		defer wg.Done()
		// A dead client tears the session down from here: without these
		// closes the actor→client copy below stays blocked on a silent actor
		// and leaks the goroutine, both fds and the inflight refcount.
		defer actorConn.Close()
		defer clientConn.Close()
		for i := 0; i < 8; i++ {
			f, err := readWSFrame(clientBuf)
			if err != nil {
				var big oversizeFrame
				if errors.As(err, &big) {
					// Not the auth frame (that is a small JSON object):
					// replay every header byte consumed so far and let the
					// raw splice below carry the payload — it is never
					// buffered, so the client-declared 64-bit length can
					// neither OOM nor panic the process.
					if _, werr := actorConn.Write(big.raw); werr != nil {
						return
					}
					break
				}
				// EOF or RFC 6455 violation (control frames carry at most
				// 125 bytes): drop the connection — the teardown closes
				// both sides.
				return
			}
			if f.opcode == 0x1 && isAuthFrame(f.payload) {
				if rewritten, ok := rewriteAuthToken(f.payload, s.cfg.ActorAPIKey); ok {
					f.payload = rewritten
				}
				if err := writeMaskedFrame(actorConn, f.head, f.payload); err != nil {
					return
				}
				break
			}
			if err := writeMaskedFrame(actorConn, f.head, f.payload); err != nil {
				return
			}
		}
		// Raw splice for everything after the (rewritten) auth frame.
		_, _ = io.Copy(actorConn, bufioFirstThen{r: clientBuf, c: clientConn})
	}()
	// Actor → client: any buffered bytes first (the 101 was read through
	// actorBuf), then raw copy. Its exit closes both conns too, so a finished
	// actor never strands the client→actor reader.
	go func() {
		defer wg.Done()
		defer actorConn.Close()
		defer clientConn.Close()
		_, _ = io.Copy(clientConn, bufioFirstThen{r: actorBuf, c: actorConn})
	}()
	// Every exit path above closed both connections, which unblocks the peer
	// direction — so this wait can only end with neither socket in use.
	wg.Wait()
}

// bufioFirstThen reads the bufio.Reader to exhaustion, then the raw conn.
type bufioFirstThen struct {
	r *bufio.Reader
	c net.Conn
}

func (b bufioFirstThen) Read(p []byte) (int, error) {
	if n := b.r.Buffered(); n > 0 {
		return b.r.Read(p)
	}
	return b.c.Read(p)
}

func normalHeader(k string) string {
	return http.CanonicalHeaderKey(k)
}

// wsFrame is one fully-read WebSocket frame (payload unmasked).
type wsFrame struct {
	head    byte // FIN/RSV/opcode byte, forwarded verbatim
	opcode  byte
	payload []byte
}

// maxScanPayload bounds what the pre-auth frame scan will buffer. The auth
// frame is a few hundred bytes of JSON; the length field it would otherwise
// allocate from is a client-controlled 64-bit value, and readWSFrame runs in
// a goroutine that net/http does not recover — a huge make([]byte, ln) would
// OOM or panic the whole process, and several small frames could smuggle
// gigabytes through the unconstrained budget first.
const maxScanPayload = 64 << 10

// errControlPayload reports an RFC 6455 violation: control frames (opcode
// >= 0x8, e.g. ping/close) must carry at most 125 bytes. The splice drops
// the connection when the scan sees one.
var errControlPayload = errors.New("ws: control frame payload exceeds 125 bytes")

// errInvalidLength reports a 64-bit length whose reserved most-significant
// bit is set (RFC 6455 forbids it). As int64 such a value decodes negative,
// slipping past every upper-bound check straight into make([]byte, ln) — an
// attacker-controlled process kill. The connection is dropped.
var errInvalidLength = errors.New("ws: frame length sets the reserved most-significant bit")

// oversizeFrame reports a data frame whose declared payload exceeds
// maxScanPayload. raw holds every header byte consumed so far — head,
// extended length and mask key — for byte-exact replay before the raw splice
// resumes; the payload itself is streamed, never buffered.
type oversizeFrame struct {
	raw []byte
	ln  int64
}

func (e oversizeFrame) Error() string {
	return fmt.Sprintf("ws: declared payload %d exceeds the %d-byte scan cap", e.ln, maxScanPayload)
}

// readWSFrame reads one frame header (and, within the scan cap, its payload)
// from r. Control frames obey RFC 6455's 125-byte rule — violations return
// errControlPayload so the caller drops the connection. Oversized data frames
// return oversizeFrame carrying the consumed header bytes instead of ever
// allocating from a client-declared 64-bit length; the shim speaks no
// extensions.
func readWSFrame(r *bufio.Reader) (wsFrame, error) {
	var consumed bytes.Buffer
	head, err := r.ReadByte()
	if err != nil {
		return wsFrame{}, err
	}
	consumed.WriteByte(head)
	h2, err := r.ReadByte()
	if err != nil {
		return wsFrame{}, err
	}
	consumed.WriteByte(h2)
	opcode := head & 0x0f
	masked := h2&0x80 != 0
	ln := int64(h2 & 0x7f)
	switch ln {
	case 126:
		var b [2]byte
		if _, err := io.ReadFull(r, b[:]); err != nil {
			return wsFrame{}, err
		}
		consumed.Write(b[:])
		ln = int64(b[0])<<8 | int64(b[1])
	case 127:
		var b [8]byte
		if _, err := io.ReadFull(r, b[:]); err != nil {
			return wsFrame{}, err
		}
		consumed.Write(b[:])
		ln = 0
		for _, c := range b {
			ln = ln<<8 | int64(c)
		}
	}
	if ln < 0 {
		return wsFrame{}, errInvalidLength
	}
	if opcode&0x8 != 0 && ln > 125 {
		return wsFrame{}, errControlPayload
	}
	mask := [4]byte{}
	if masked {
		if _, err := io.ReadFull(r, mask[:]); err != nil {
			return wsFrame{}, err
		}
		consumed.Write(mask[:])
	}
	if ln > maxScanPayload {
		return wsFrame{}, oversizeFrame{raw: consumed.Bytes(), ln: ln}
	}
	payload := make([]byte, ln)
	if _, err := io.ReadFull(r, payload); err != nil {
		return wsFrame{}, err
	}
	for i := range payload {
		payload[i] ^= mask[i%4]
	}
	return wsFrame{head: head, opcode: opcode, payload: payload}, nil
}

// writeMaskedFrame writes a frame with a fresh client mask (the actor side
// expects masked client frames).
func writeMaskedFrame(w io.Writer, head byte, payload []byte) error {
	var hdr [14]byte
	n := 0
	hdr[0] = head
	n = 1
	mask := [4]byte{0x51, 0x88, 0x2B, 0xEF}
	l := len(payload)
	masked := head&0x80 != 0
	switch {
	case l < 126:
		if masked {
			hdr[n] = 0x80 | byte(l)
		} else {
			hdr[n] = byte(l)
		}
		n++
	case l < 65536:
		if masked {
			hdr[n] = 0x80 | 126
		} else {
			hdr[n] = 126
		}
		n++
		hdr[n] = byte(l >> 8)
		hdr[n+1] = byte(l)
		n += 2
	default:
		if masked {
			hdr[n] = 0x80 | 127
		} else {
			hdr[n] = 127
		}
		n++
		v := uint64(l)
		for i := 7; i >= 0; i-- {
			hdr[n] = byte(v >> (8 * i))
			n++
		}
	}
	if masked {
		copy(hdr[n:], mask[:])
		n += 4
	}
	// Mask into a scratch buffer: payload may be modified in place; write a
	// copy so retry-after-error stays consistent.
	maskedPayload := make([]byte, len(payload))
	for i := range payload {
		maskedPayload[i] = payload[i]
	}
	if masked {
		for i := range maskedPayload {
			maskedPayload[i] ^= mask[i%4]
		}
	}
	if _, err := w.Write(hdr[:n]); err != nil {
		return err
	}
	_, err := w.Write(maskedPayload)
	return err
}

// wsAuthFrame is the subset of the first frame the shim rewrites.
type wsAuthFrame struct {
	Type  string `json:"type"`
	Token string `json:"token"`
}

func isAuthFrame(payload []byte) bool {
	var f wsAuthFrame
	return json.Unmarshal(payload, &f) == nil && f.Type == "auth"
}

// rewriteAuthToken replaces ONLY the token field of an auth frame, mapping
// the JSON object so every other field survives verbatim (Open WebUI's auth
// frames carry cursor, resume, flow_control, chat_id… — the agent protocol
// aborts turns on cursor gaps, so a {type,token}-only re-marshal would break
// them even though authentication itself passes).
func rewriteAuthToken(payload []byte, token string) ([]byte, bool) {
	var f map[string]any
	if json.Unmarshal(payload, &f) != nil || f["type"] != "auth" {
		return nil, false
	}
	f["token"] = token
	out, err := json.Marshal(f)
	if err != nil {
		return nil, false
	}
	return out, true
}
