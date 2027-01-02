// SPDX-License-Identifier: Apache-2.0
// Copyright Authors of Cilium

package api

import (
	"context"
	"io"
	"net"
	"net/http"
	"path/filepath"
	"strconv"
	"testing"
	"time"

	"github.com/cilium/hive/hivetest"
	"github.com/stretchr/testify/require"

	"github.com/cilium/cilium/pkg/safeio"
)

func helloHandler(body string) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		io.WriteString(w, body)
	})
}

func get(t *testing.T, client *http.Client, url string) string {
	t.Helper()

	resp, err := client.Get(url)
	require.NoError(t, err)
	defer resp.Body.Close()

	body, err := safeio.ReadAllLimit(resp.Body, safeio.KB)
	require.NoError(t, err)
	return string(body)
}

func unixClient(path string) *http.Client {
	return &http.Client{Transport: &http.Transport{
		DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
			var d net.Dialer
			return d.DialContext(ctx, "unix", path)
		},
	}}
}

func TestServerUnix(t *testing.T) {
	var calls []string
	s := NewServer(hivetest.Logger(t), "test", ServerHooks{
		ConfigureServer: func(_ *http.Server, scheme, addr string) {
			calls = append(calls, "configure "+scheme)
		},
		PreShutdown: func() { calls = append(calls, "pre-shutdown") },
		Shutdown:    func() { calls = append(calls, "shutdown") },
	})
	s.EnabledListeners = []string{SchemeUnix}
	s.SocketPath = filepath.Join(t.TempDir(), "test.sock")
	s.SetHandler(helloHandler("unix"))

	require.NoError(t, s.Start(t.Context()))
	require.Equal(t, "unix", get(t, unixClient(s.SocketPath), "http://unix/"))

	require.ErrorContains(t, s.Start(t.Context()), "already started")

	require.NoError(t, s.Stop(t.Context()))
	require.Equal(t, []string{"configure unix", "pre-shutdown", "shutdown"}, calls)
}

func TestServerHTTP(t *testing.T) {
	s := NewServer(hivetest.Logger(t), "test", ServerHooks{
		Handler: func() http.Handler { return helloHandler("default") },
	})
	s.EnabledListeners = []string{SchemeHTTP}
	s.Host = "127.0.0.1"

	require.NoError(t, s.Start(t.Context()))
	t.Cleanup(func() { s.Stop(context.Background()) })

	// Port 0 picks a free port, which the server reports back.
	require.NotZero(t, s.Port)
	url := "http://" + net.JoinHostPort(s.Host, strconv.Itoa(s.Port)) + "/"
	require.Equal(t, "default", get(t, http.DefaultClient, url))
}

func TestServerServeShutdown(t *testing.T) {
	s := NewServer(hivetest.Logger(t), "test", ServerHooks{})
	s.EnabledListeners = []string{SchemeUnix}
	s.SocketPath = filepath.Join(t.TempDir(), "test.sock")
	s.SetHandler(helloHandler("serve"))

	done := make(chan error)
	go func() { done <- s.Serve() }()

	client := unixClient(s.SocketPath)
	require.Eventually(t, func() bool {
		resp, err := client.Get("http://unix/")
		if err != nil {
			return false
		}
		resp.Body.Close()
		return true
	}, 5*time.Second, 10*time.Millisecond)

	require.NoError(t, s.Shutdown())
	require.NoError(t, <-done)
}

func TestServerErrors(t *testing.T) {
	s := NewServer(hivetest.Logger(t), "test", ServerHooks{})
	require.ErrorContains(t, s.Start(t.Context()), "no supported listener")

	s.EnabledListeners = []string{SchemeUnix}
	s.SocketPath = filepath.Join(t.TempDir(), "test.sock")
	require.ErrorContains(t, s.Start(t.Context()), "no handler set")
}
