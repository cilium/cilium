// SPDX-License-Identifier: Apache-2.0
// Copyright Authors of Cilium

package api

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"os"
	"slices"
	"strconv"
	"sync"
	"time"

	"github.com/cilium/hive"
	"github.com/cilium/hive/cell"
	"github.com/go-openapi/swag/netutils"

	"github.com/cilium/cilium/pkg/lock"
	"github.com/cilium/cilium/pkg/logging"
	"github.com/cilium/cilium/pkg/logging/logfields"
)

// Listener schemes supported by Server.
const (
	SchemeHTTP = "http"
	SchemeUnix = "unix"
)

// ServerHooks are the callbacks through which a generated API server plugs
// its API into Server.
type ServerHooks struct {
	// Handler returns the handler to serve when none was set with SetHandler
	// before Start.
	Handler func() http.Handler

	// ConfigureServer is called on each http.Server before it starts serving.
	ConfigureServer func(s *http.Server, scheme, addr string)

	// PreShutdown is called before the listeners are shut down.
	PreShutdown func()

	// Shutdown is called once all listeners have shut down gracefully.
	Shutdown func()
}

// Server serves an HTTP handler on a unix socket and/or a TCP address. It
// implements cell.HookInterface, so that it can be appended to a hive
// lifecycle, and can also be run standalone with Serve and Shutdown.
//
// The generated REST API servers under api/v1 embed it, so that only the
// API-specific glue is generated.
type Server struct {
	// EnabledListeners lists the schemes to serve on, among SchemeUnix and
	// SchemeHTTP.
	EnabledListeners []string

	// GracefulTimeout bounds how long Shutdown waits for in-flight requests
	// before closing the remaining connections.
	GracefulTimeout time.Duration

	// SocketPath is the path of the unix socket.
	SocketPath string

	// Host and Port are the TCP address to listen on. After the listener is
	// created, they hold its actual address, so that Port 0 picks a free port.
	Host string
	Port int

	// KeepAlive enables HTTP keep-alives on the TCP listener when positive.
	KeepAlive time.Duration

	// ReadTimeout and WriteTimeout apply to the TCP listener only.
	ReadTimeout  time.Duration
	WriteTimeout time.Duration

	// Shutdowner, when set, is used to stop the hive on a fatal serving
	// error. Without it, a fatal serving error exits the process.
	Shutdowner hive.Shutdowner

	logger  *slog.Logger
	name    string
	hooks   ServerHooks
	handler http.Handler

	hasListeners  bool
	domainSocketL *net.UnixListener
	httpServerL   net.Listener

	// mu protects servers: Serve and Shutdown may run on different
	// goroutines.
	mu      lock.Mutex
	servers []*http.Server
	wg      sync.WaitGroup
}

// NewServer creates a server for the API with the given name, as used in log
// messages. It does not listen until Start or Serve is called.
func NewServer(logger *slog.Logger, name string, hooks ServerHooks) *Server {
	return &Server{
		logger: logger,
		name:   name,
		hooks:  hooks,
	}
}

// GetHandler returns the handler served by the server.
func (s *Server) GetHandler() http.Handler {
	return s.handler
}

// SetHandler sets the handler served by the server. It must be called before
// the server is started.
func (s *Server) SetHandler(handler http.Handler) {
	s.handler = handler
}

// Serve starts the server and blocks until it is stopped.
func (s *Server) Serve() error {
	if err := s.Start(context.TODO()); err != nil {
		return err
	}
	s.wg.Wait()
	return nil
}

// Shutdown stops the server, waiting up to GracefulTimeout for in-flight
// requests.
func (s *Server) Shutdown() error {
	ctx, cancel := context.WithTimeout(context.TODO(), s.GracefulTimeout)
	defer cancel()
	return s.Stop(ctx)
}

// Start creates the listeners and starts serving on them.
func (s *Server) Start(cell.HookContext) error {
	s.mu.Lock()
	defer s.mu.Unlock()

	if err := s.listen(); err != nil {
		return err
	}

	if len(s.servers) != 0 {
		return errors.New("already started")
	}

	if s.handler == nil {
		if s.hooks.Handler == nil {
			return errors.New("no handler set")
		}
		s.handler = s.hooks.Handler()
	}

	if s.hasScheme(SchemeUnix) {
		srv := &http.Server{Handler: s.handler}
		s.configureServer(srv, SchemeUnix, s.SocketPath)

		if os.Getuid() == 0 {
			if err := SetDefaultPermissions(s.logger.Debug, s.SocketPath); err != nil {
				return err
			}
		}

		s.serve(srv, s.domainSocketL, "unix://"+s.SocketPath)
	}

	if s.hasScheme(SchemeHTTP) {
		srv := &http.Server{
			Handler:      s.handler,
			ReadTimeout:  s.ReadTimeout,
			WriteTimeout: s.WriteTimeout,
		}
		srv.SetKeepAlivesEnabled(s.KeepAlive > 0)
		s.configureServer(srv, SchemeHTTP, s.httpServerL.Addr().String())

		s.serve(srv, s.httpServerL, "http://"+s.httpServerL.Addr().String())
	}

	return nil
}

// Stop shuts the listeners down, waiting for in-flight requests until ctx is
// done, then closing the remaining connections.
func (s *Server) Stop(ctx cell.HookContext) error {
	if s.hooks.PreShutdown != nil {
		s.hooks.PreShutdown()
	}

	s.mu.Lock()
	servers := s.servers
	s.servers = nil
	s.mu.Unlock()

	results := make(chan bool)
	for _, srv := range servers {
		go func() {
			if err := srv.Shutdown(ctx); err != nil {
				s.logger.Info("HTTP server shutdown failed",
					logfields.Name, s.name,
					logfields.Error, err,
				)
				// Forcefully close the remaining connections.
				srv.Close()
				results <- false
				return
			}
			results <- true
		}()
	}

	// Wait for all listeners to shut down before calling the Shutdown hook.
	success := true
	for range servers {
		success = <-results && success
	}
	if success && s.hooks.Shutdown != nil {
		s.hooks.Shutdown()
	}

	s.wg.Wait()

	return nil
}

func (s *Server) hasScheme(scheme string) bool {
	return slices.Contains(s.EnabledListeners, scheme)
}

func (s *Server) listen() error {
	if s.hasListeners {
		return nil
	}

	if !s.hasScheme(SchemeUnix) && !s.hasScheme(SchemeHTTP) {
		return fmt.Errorf("no supported listener enabled in %v", s.EnabledListeners)
	}

	if s.hasScheme(SchemeUnix) {
		addr, err := net.ResolveUnixAddr("unix", s.SocketPath)
		if err != nil {
			return err
		}
		l, err := net.ListenUnix("unix", addr)
		if err != nil {
			return err
		}
		s.domainSocketL = l
	}

	if s.hasScheme(SchemeHTTP) {
		l, err := net.Listen("tcp", net.JoinHostPort(s.Host, strconv.Itoa(s.Port)))
		if err != nil {
			return err
		}

		host, port, err := netutils.SplitHostPort(l.Addr().String())
		if err != nil {
			return err
		}
		s.Host = host
		s.Port = port
		s.httpServerL = l
	}

	s.hasListeners = true
	return nil
}

func (s *Server) configureServer(srv *http.Server, scheme, addr string) {
	if s.hooks.ConfigureServer != nil {
		s.hooks.ConfigureServer(srv, scheme, addr)
	}
}

func (s *Server) serve(srv *http.Server, l net.Listener, url string) {
	s.servers = append(s.servers, srv)
	s.wg.Add(1)
	s.logger.Info("Serving API",
		logfields.Name, s.name,
		logfields.URL, url,
	)
	go func() {
		defer s.wg.Done()
		if err := srv.Serve(l); err != nil && !errors.Is(err, http.ErrServerClosed) {
			s.fatal(err)
		}
		s.logger.Info("Stopped serving API",
			logfields.Name, s.name,
			logfields.URL, url,
		)
	}()
}

func (s *Server) fatal(err error) {
	err = fmt.Errorf("serving %s: %w", s.name, err)
	if s.Shutdowner != nil {
		s.Shutdowner.Shutdown(hive.ShutdownWithError(err))
		return
	}
	logging.Fatal(s.logger, err.Error())
}
