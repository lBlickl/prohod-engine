//go:build unix

package main

import (
	"context"
	"fmt"
	"net"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/sagernet/sing-box/experimental/deprecated"
	"github.com/sagernet/sing-box/include"
	"github.com/sagernet/sing-box/log"
	"github.com/sagernet/sing-box/option"
	"github.com/sagernet/sing/common/json"
	"github.com/sagernet/sing/service"

	"github.com/stretchr/testify/require"
)

// A signal that comes when the start is all but over gives the start up as any other does: an
// instance whose context is cancelled goes on listening and fails every connection.
func TestSignalAtTheEndOfAStart(t *testing.T) {
	registry := include.Context(service.ContextWith(context.Background(), deprecated.NewStderrManager(log.StdLogger())))
	listener, err := net.Listen("tcp4", "127.0.0.1:0")
	require.NoError(t, err)
	defer listener.Close()
	go func() {
		for {
			conn, err := listener.Accept()
			if err != nil {
				return
			}
			conn.Write([]byte("hello"))
			conn.Close()
		}
	}()
	free, err := net.Listen("tcp4", "127.0.0.1:0")
	require.NoError(t, err)
	port := free.Addr().(*net.TCPAddr).Port
	free.Close()
	var inbounds []string
	for i := range 40 {
		inbounds = append(inbounds, fmt.Sprintf(`{"type": "direct", "tag": "in%d", "listen": "127.0.0.1", "listen_port": %d, "network": "tcp", "override_address": "127.0.0.1", "override_port": %d}`, i, map[bool]int{true: port}[i == 0], listener.Addr().(*net.TCPAddr).Port))
	}
	content := []byte(`{"log": {"disabled": true}, "inbounds": [` + strings.Join(inbounds, ",") + `]}`)
	signals := make(chan os.Signal, 1)
	signal.Notify(signals, syscall.SIGHUP)
	defer signal.Stop(signals)

	start := func(delay time.Duration) (took time.Duration, signalled bool, serves bool, started bool) {
		ctx := service.ExtendContext(registry)
		options, err := json.UnmarshalExtendedContext[option.Options](ctx, content)
		require.NoError(t, err)
		since := time.Now()
		if delay > 0 {
			timer := time.AfterFunc(delay, func() { syscall.Kill(syscall.Getpid(), syscall.SIGHUP) })
			defer timer.Stop()
		}
		instance, cancel, err := create(ctx, options)
		took = time.Since(since)
		select {
		case <-signals:
			signalled = true
		default:
		}
		if err != nil {
			return
		}
		conn, err := net.Dial("tcp4", fmt.Sprintf("127.0.0.1:%d", port))
		if err == nil {
			conn.SetDeadline(time.Now().Add(5 * time.Second))
			n, _ := conn.Read(make([]byte, 5))
			serves = n == 5
			conn.Close()
		}
		cancel()
		require.NoError(t, instance.Close())
		return took, signalled, serves, true
	}
	var usual time.Duration
	for range 5 {
		took, _, serves, started := start(0)
		require.True(t, started && serves)
		usual = max(usual, took)
	}
	var during, dead int
	const tries = 300
	for i := range tries {
		_, signalled, serves, started := start(usual * time.Duration(i+1) / tries)
		if signalled {
			during++
		} else {
			// it comes after the start: not for this one
			select {
			case <-signals:
			case <-time.After(usual):
			}
		}
		if signalled && started && !serves {
			dead++
		}
	}
	t.Logf("a start takes %s; %d of %d signals came during one, %d of these left an instance that serves nothing", usual, during, tries, dead)
	require.NotZero(t, during)
	require.Zero(t, dead)
}
