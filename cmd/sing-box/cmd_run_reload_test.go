//go:build unix

package main

import (
	"bytes"
	"context"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"

	"github.com/sagernet/sing-box/experimental/deprecated"
	"github.com/sagernet/sing-box/include"
	"github.com/sagernet/sing-box/log"
	"github.com/sagernet/sing/service"

	"github.com/stretchr/testify/require"
)

type testOutput struct {
	access  sync.Mutex
	content bytes.Buffer
}

func (o *testOutput) Write(p []byte) (int, error) {
	o.access.Lock()
	defer o.access.Unlock()
	return o.content.Write(p)
}

func (o *testOutput) String() string {
	o.access.Lock()
	defer o.access.Unlock()
	return o.content.String()
}

// A reload with a configuration that passes the check and does not start leaves the old one
// running; the next good one is taken as ever, and a stop is a stop.
func TestReloadKeepsOldConfiguration(t *testing.T) {
	ctx, paths, logger := globalCtx, configPaths, log.StdLogger()
	t.Cleanup(func() {
		globalCtx, configPaths = ctx, paths
		log.SetStdLogger(logger)
	})
	output := &testOutput{}
	factory := log.NewDefaultFactory(context.Background(), log.Formatter{DisableColors: true}, output, "", nil, false)
	require.NoError(t, factory.Start())
	log.SetStdLogger(factory.Logger())
	path := filepath.Join(t.TempDir(), "config.json")
	configPaths = []string{path}
	globalCtx = include.Context(service.ContextWith(context.Background(), deprecated.NewStderrManager(log.StdLogger())))

	free := func() int {
		listener, err := net.Listen("tcp4", "127.0.0.1:0")
		require.NoError(t, err)
		defer listener.Close()
		return listener.Addr().(*net.TCPAddr).Port
	}
	const missing = `, "route": {"rules": [{"rule_set": "missing", "outbound": "direct-out"}]}`
	write := func(port int, more string) {
		require.NoError(t, os.WriteFile(path, []byte(fmt.Sprintf(`{"log": {"disabled": true}, "inbounds": [{"type": "mixed", "tag": "in", "listen": "127.0.0.1", "listen_port": %d}], "outbounds": [{"type": "direct", "tag": "direct-out"}]%s}`, port, more)), 0o600))
	}
	listens := func(port int) bool {
		conn, err := net.DialTimeout("tcp4", fmt.Sprintf("127.0.0.1:%d", port), time.Second)
		if err != nil {
			return false
		}
		conn.Close()
		return true
	}
	const wait = 10 * time.Second

	// nothing to go back to at the first start
	first, second, third := free(), free(), free()
	write(first, missing)
	require.ErrorContains(t, run(), "missing")

	write(first, "")
	ended := make(chan error, 1)
	go func() {
		ended <- run()
	}()
	alive := func() {
		select {
		case err := <-ended:
			t.Fatal("the program ended: ", err)
		default:
		}
	}
	// signals during a start, the first one and those after it: it is given up for the next
	require.Eventually(t, func() bool { alive(); return listens(first) }, wait, time.Millisecond)
	for range 30 {
		require.NoError(t, syscall.Kill(syscall.Getpid(), syscall.SIGHUP))
		time.Sleep(3 * time.Millisecond)
	}
	// started for good: the port answers for longer than a start takes
	settles := func() {
		since := time.Now()
		require.Eventually(t, func() bool {
			alive()
			if !listens(first) {
				since = time.Now()
			}
			return time.Since(since) > time.Second
		}, wait, 10*time.Millisecond)
	}
	settles()
	require.NotContains(t, output.String(), "reload service")

	// refused by the check: nothing is closed
	require.NoError(t, os.WriteFile(path, []byte("{"), 0o600))
	require.NoError(t, syscall.Kill(syscall.Getpid(), syscall.SIGHUP))
	require.Eventually(t, func() bool { alive(); return strings.Contains(output.String(), "reload service") }, wait, 10*time.Millisecond)
	require.True(t, listens(first))
	require.NotContains(t, output.String(), "going back")

	// passes the check, does not start: twice, the way back is there each time
	for count := 1; count <= 2; count++ {
		write(second, missing)
		require.NoError(t, syscall.Kill(syscall.Getpid(), syscall.SIGHUP))
		require.Eventually(t, func() bool { alive(); return strings.Count(output.String(), "going back to the old one") == count }, wait, 10*time.Millisecond)
		require.Eventually(t, func() bool { alive(); return listens(first) }, wait, 10*time.Millisecond)
		require.False(t, listens(second))
	}

	// more reloads while the old one is started again, each start of it given up: it is the way
	// back all the same
	require.NoError(t, syscall.Kill(syscall.Getpid(), syscall.SIGHUP))
	require.Eventually(t, func() bool { alive(); return strings.Count(output.String(), "going back to the old one") > 2 }, wait, time.Millisecond)
	for range 30 {
		require.NoError(t, syscall.Kill(syscall.Getpid(), syscall.SIGHUP))
		time.Sleep(3 * time.Millisecond)
	}
	settles()
	require.False(t, listens(second))

	write(third, "")
	require.NoError(t, syscall.Kill(syscall.Getpid(), syscall.SIGHUP))
	require.Eventually(t, func() bool { alive(); return listens(third) }, wait, 10*time.Millisecond)
	require.False(t, listens(first))

	// a stop right behind a reload is not lost; one that meets the start is its error
	require.NoError(t, syscall.Kill(syscall.Getpid(), syscall.SIGHUP))
	require.NoError(t, syscall.Kill(syscall.Getpid(), syscall.SIGTERM))
	select {
	case <-ended:
	case <-time.After(wait):
		t.Fatal("the program did not end")
	}
}
