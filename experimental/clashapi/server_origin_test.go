package clashapi

import (
	"bufio"
	"context"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/sagernet/sing-box/common/trafficcontrol"
	"github.com/sagernet/sing-box/common/urltest"
	"github.com/sagernet/sing-box/experimental/clashmode"
	"github.com/sagernet/sing-box/log"
	"github.com/sagernet/sing-box/option"
	"github.com/sagernet/sing/service"

	"github.com/stretchr/testify/require"
)

// newOriginTestServer serves the API as it is configured with the pages that access_control_allow_origin
// allows, and returns its address.
func newOriginTestServer(t *testing.T, secret string, allowed ...string) string {
	t.Helper()
	logFactory := log.NewDefaultFactory(context.Background(), log.Formatter{}, io.Discard, "", nil, true)
	require.NoError(t, logFactory.Start()) // it is what /logs subscribes to
	t.Cleanup(func() { logFactory.Close() })
	ctx, cancel := context.WithCancel(service.ContextWithDefaultRegistry(context.Background()))
	t.Cleanup(cancel)
	ctx = service.ContextWithPtr(ctx, trafficcontrol.NewManager())
	ctx = service.ContextWithPtr(ctx, urltest.NewHistoryStorage())
	ctx = service.ContextWithPtr(ctx, clashmode.NewManager(ctx, logFactory.Logger(), "", nil))
	created, err := NewServer(ctx, logFactory, option.ClashAPIOptions{
		ExternalController: "127.0.0.1:9090", Secret: secret, AccessControlAllowOrigin: allowed,
	})
	require.NoError(t, err)
	site := httptest.NewServer(created.(*Server).httpServer.Handler)
	t.Cleanup(site.Close)
	return site.Listener.Addr().String()
}

// webSocketStatus is the answer to a request for a WebSocket at path, from a page of origin ("": a
// program, which sends no Origin) that reached the API under the name host ("": its address).
func webSocketStatus(t *testing.T, address, path, origin, host string) int {
	t.Helper()
	conn, err := net.DialTimeout("tcp", address, 5*time.Second)
	require.NoError(t, err)
	defer conn.Close()
	require.NoError(t, conn.SetDeadline(time.Now().Add(5*time.Second)))
	request, err := http.NewRequest(http.MethodGet, "http://"+address+path, nil)
	require.NoError(t, err)
	request.Host = host
	request.Header.Set("Connection", "Upgrade")
	request.Header.Set("Upgrade", "websocket")
	request.Header.Set("Sec-WebSocket-Version", "13")
	request.Header.Set("Sec-WebSocket-Key", "dGhlIHNhbXBsZSBub25jZQ==")
	if origin != "" {
		request.Header.Set("Origin", origin)
	}
	require.NoError(t, request.Write(conn))
	response, err := http.ReadResponse(bufio.NewReader(conn), request)
	require.NoError(t, err)
	return response.StatusCode
}

// Since sing-box 1.14.12 a WebSocket is refused to a page that access_control_allow_origin does not
// name. What a router needs goes on: the dashboard the API serves itself, a dashboard at another
// address that is named, and programs, which send no Origin. Without the option every page is
// allowed, as before.
func TestWebSocketOrigins(t *testing.T) {
	const (
		opened  = http.StatusSwitchingProtocols
		refused = http.StatusForbidden
		router  = "192.168.1.1:9090"
	)
	for _, testCase := range []struct {
		name    string
		allowed []string
		origin  string
		host    string
		status  int
	}{
		{"no list, another page", nil, "http://other.example", router, opened},
		{"no list, a page of the router at another port", nil, "http://192.168.1.1", router, opened},
		{"no list, a program", nil, "", router, opened},
		{"list, the page of the API itself", []string{"https://dash.example"}, "http://" + router, router, opened},
		{"list, the page of the API itself by its name in capitals", []string{"https://dash.example"}, "http://openwrt.lan:9090", "OpenWrt.lan:9090", opened},
		{"list, the page that is named", []string{"https://dash.example"}, "https://dash.example", router, opened},
		{"list, a program", []string{"https://dash.example"}, "", router, opened},
		{"list, another page", []string{"https://dash.example"}, "http://other.example", router, refused},
		{"list, a page of the router at another port", []string{"https://dash.example"}, "http://192.168.1.1", router, refused},
		{"list, a file or a sandboxed frame", []string{"https://dash.example"}, "null", router, refused},
	} {
		t.Run(testCase.name, func(t *testing.T) {
			t.Parallel()
			address := newOriginTestServer(t, "", testCase.allowed...)
			for _, path := range []string{"/connections", "/traffic", "/logs", "/memory"} {
				require.Equal(t, testCase.status, webSocketStatus(t, address, path, testCase.origin, testCase.host), path)
			}
		})
	}
}

// The secret is asked for as before, of the pages that are allowed.
func TestWebSocketOriginAndSecret(t *testing.T) {
	t.Parallel()
	address := newOriginTestServer(t, "word", "https://dash.example")
	require.Equal(t, http.StatusSwitchingProtocols, webSocketStatus(t, address, "/traffic?token=word", "https://dash.example", ""))
	require.Equal(t, http.StatusUnauthorized, webSocketStatus(t, address, "/traffic?token=other", "https://dash.example", ""))
	require.Equal(t, http.StatusForbidden, webSocketStatus(t, address, "/traffic?token=word", "http://other.example", ""))
}
