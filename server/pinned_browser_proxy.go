package server

// A server-owned, loopback-only proxy that checks exact operator origins and
// ARTEX native DNS/IP target pins at every *new TCP connection*. A normal
// HTTP request additionally consumes one shared task quota reservation;
// HTTPS CONNECT is charged at tunnel establishment. This by itself is not a
// universal HTTP quota: TLS tunnels can carry multiple encrypted requests,
// and a child that can dial around the proxy needs OS egress confinement.
import (
	"context"
	"errors"
	"io"
	"net"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/Autumn-27/artex/intercept"
	"github.com/Autumn-27/artex/networkquota"
)

const (
	maxPinnedBrowserTunnels       = 12
	maxPinnedTunnelBytes    int64 = 64 << 20
	maxPinnedTunnelLifetime       = 2 * time.Minute
)

type pinnedBrowserProxy struct {
	server        *http.Server
	listener      net.Listener
	scope         intercept.TargetScope
	allowed       map[string]bool
	taskID        int64
	mu            sync.Mutex
	tunnels       map[net.Conn]bool
	activeTunnels int
}

func newPinnedBrowserProxy(scope intercept.TargetScope, origins []string) (*pinnedBrowserProxy, error) {
	id, err := strconv.ParseInt(scope.TaskID, 10, 64)
	if err != nil || id <= 0 || scope.Interceptor == nil ||
		scope.Enabled == nil || !scope.Enabled() {
		return nil, errors.New("native target gate and task identity required")
	}
	_, _, quotaEnabled, quotaErr := networkquota.Config()
	if quotaErr != nil || !quotaEnabled {
		return nil, errors.New("shared network quota required for pinned browser proxy")
	}
	if len(origins) == 0 || len(origins) > 40 {
		return nil, errors.New("invalid operator origins")
	}
	approved := make(map[string]bool, len(origins))
	for _, raw := range origins {
		o, ok := exactManagedOrigin(raw)
		if !ok || approved[o] {
			return nil, errors.New("ambiguous operator origin")
		}
		approved[o] = true
	}
	return &pinnedBrowserProxy{
		scope: scope, allowed: approved, taskID: id,
		tunnels: make(map[net.Conn]bool),
	}, nil
}

func (p *pinnedBrowserProxy) start(ctx context.Context) (string, error) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return "", err
	}
	p.listener = ln
	p.server = &http.Server{
		Handler:           p,
		ReadHeaderTimeout: 5 * time.Second,
		IdleTimeout:       15 * time.Second,
		MaxHeaderBytes:    1 << 16,
	}
	go func() { _ = p.server.Serve(ln) }()
	go func() {
		ticker := time.NewTicker(time.Second)
		defer ticker.Stop()
		for {
			select {
			case <-ctx.Done():
				p.close()
				return
			case <-ticker.C:
				// Immediately shut down all live tunnels if the operator turns
				// off the task's native target gate while a browser is running.
				// Individual target pin revocations still require new-dial checks.
				if p.scope.Enabled == nil || !p.scope.Enabled() {
					p.close()
					return
				}
			}
		}
	}()
	return "http://" + ln.Addr().String(), nil
}

func (p *pinnedBrowserProxy) close() {
	if p.server != nil {
		_ = p.server.Close()
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	for conn := range p.tunnels {
		_ = conn.Close()
	}
}

func (p *pinnedBrowserProxy) originAllowed(scheme, authority string) bool {
	parsed, err := url.Parse(scheme + "://" + authority)
	if err != nil || parsed.User != nil || parsed.Hostname() == "" {
		return false
	}
	// CONNECT always includes a port, even when the page URL omitted the
	// scheme's default port; accept either exact default-port spelling.
	canonical, ok := exactManagedOrigin(scheme + "://" + authority)
	if !ok {
		return false
	}
	if p.allowed[canonical] {
		return true
	}
	port := parsed.Port()
	if scheme == "https" && port == "443" ||
		scheme == "http" && port == "80" {
		host := parsed.Hostname()
		if strings.Contains(host, ":") {
			host = "[" + host + "]"
		}
		return p.allowed[scheme+"://"+strings.ToLower(host)]
	}
	return false
}

func (p *pinnedBrowserProxy) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if p.scope.Enabled == nil || !p.scope.Enabled() {
		http.Error(w, "native target gate unavailable", http.StatusForbidden)
		return
	}
	if r.Method == http.MethodConnect {
		p.connect(w, r)
		return
	}
	if r.URL == nil || r.URL.Scheme != "http" ||
		!p.originAllowed(r.URL.Scheme, r.URL.Host) {
		http.Error(w, "origin not approved", http.StatusForbidden)
		return
	}
	ctx := intercept.WithTargetScope(r.Context(), p.scope)
	if err := networkquota.Reserve(ctx, p.taskID); err != nil {
		http.Error(w, "shared request budget unavailable or exhausted", http.StatusTooManyRequests)
		return
	}
	upstream := &http.Transport{
		Proxy:             nil,
		DialContext:       intercept.PinnedDialer("run_managed_browser_plan", true),
		DisableKeepAlives: true,
		ForceAttemptHTTP2: false,
	}
	defer upstream.CloseIdleConnections()
	request := r.Clone(ctx)
	request.RequestURI = ""
	// Do not let an HTTP proxy client inject an alternate virtual host while
	// the native pin dialer validates only the explicit URL authority.
	request.Host = request.URL.Host
	request.Header.Del("Proxy-Authorization")
	request.Header.Del("Proxy-Connection")
	response, err := upstream.RoundTrip(request)
	if err != nil {
		http.Error(w, "native target pin denied or target unavailable", http.StatusBadGateway)
		return
	}
	defer response.Body.Close()
	for k, values := range response.Header {
		if strings.EqualFold(k, "Connection") || strings.EqualFold(k, "Transfer-Encoding") {
			continue
		}
		for _, value := range values {
			w.Header().Add(k, value)
		}
	}
	w.WriteHeader(response.StatusCode)
	_, _ = io.Copy(w, io.LimitReader(response.Body, 32<<20))
}

func (p *pinnedBrowserProxy) connect(w http.ResponseWriter, r *http.Request) {
	host, port, err := net.SplitHostPort(r.Host)
	if err != nil || host == "" || port == "" ||
		!p.originAllowed("https", net.JoinHostPort(host, port)) {
		http.Error(w, "HTTPS destination not approved", http.StatusForbidden)
		return
	}
	ctx := intercept.WithTargetScope(r.Context(), p.scope)
	// HTTPS hides individual HTTP exchanges from this proxy. Bound tunnel
	// concurrency and total transfer separately from the shared request
	// budget, preventing one CONNECT from creating an unbounded stream.
	p.mu.Lock()
	if p.activeTunnels >= maxPinnedBrowserTunnels {
		p.mu.Unlock()
		http.Error(w, "pinned tunnel concurrency quota exceeded", http.StatusTooManyRequests)
		return
	}
	p.activeTunnels++
	p.mu.Unlock()
	defer func() {
		p.mu.Lock()
		p.activeTunnels--
		p.mu.Unlock()
	}()
	if err := networkquota.Reserve(ctx, p.taskID); err != nil {
		http.Error(w, "shared tunnel budget exhausted", http.StatusTooManyRequests)
		return
	}
	upstream, err := intercept.PinnedDialer("run_managed_browser_plan", true)(ctx, "tcp", r.Host)
	if err != nil {
		http.Error(w, "native IP target pin denied or target unavailable", http.StatusForbidden)
		return
	}
	hijacker, ok := w.(http.Hijacker)
	if !ok {
		_ = upstream.Close()
		http.Error(w, "HTTP CONNECT unsupported on this connection", http.StatusInternalServerError)
		return
	}
	conn, _, err := hijacker.Hijack()
	if err != nil {
		_ = upstream.Close()
		return
	}
	// A stale or hung tunnel must not outlive its bounded assessment.
	limit := time.Now().Add(maxPinnedTunnelLifetime)
	if err := upstream.SetDeadline(limit); err != nil {
		_ = upstream.Close()
		_ = conn.Close()
		return
	}
	if err := conn.SetDeadline(limit); err != nil {
		_ = upstream.Close()
		_ = conn.Close()
		return
	}
	p.mu.Lock()
	p.tunnels[conn] = true
	p.tunnels[upstream] = true
	p.mu.Unlock()
	defer func() {
		p.mu.Lock()
		delete(p.tunnels, conn)
		delete(p.tunnels, upstream)
		p.mu.Unlock()
		_ = conn.Close()
		_ = upstream.Close()
	}()
	if _, err := io.WriteString(conn, "HTTP/1.1 200 Connection Established\r\n\r\n"); err != nil {
		return
	}
	finished := make(chan struct{}, 1)
	go func() {
		_, _ = io.CopyN(upstream, conn, maxPinnedTunnelBytes+1)
		_ = upstream.Close()
		finished <- struct{}{}
	}()
	_, _ = io.CopyN(conn, upstream, maxPinnedTunnelBytes+1)
	_ = conn.Close()
	<-finished
}
