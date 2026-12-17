// SPDX-License-Identifier: Apache-2.0
// Copyright Authors of Cilium

package pprof

import (
	"errors"
	"log/slog"
	"net"
	"net/http"
	"net/http/pprof"
	"runtime"
	"strconv"

	"github.com/cilium/hive/cell"
	"github.com/spf13/pflag"

	"github.com/cilium/cilium/pkg/logging/logfields"
	"github.com/cilium/cilium/pkg/time"
)

const (
	// Pprof is the flag to enable the registration of pprof HTTP handlers
	Pprof = "pprof"

	// PprofAddress is the flag to set the address that pprof listens on
	PprofAddress = "pprof-address"

	// PprofPort is the flag to set the port that pprof listens on
	PprofPort = "pprof-port"

	// PprofMutexProfileFraction is the flag to enable mutex contention profiling and set the fraction of sampled events.
	// Set to 1 to sample all events.
	PprofMutexProfileFraction = "pprof-mutex-profile-fraction"

	// PprofBlockProfileRate is the flag to enable goroutine blocking profiling and set the rate of sampled events in nanoseconds.
	// Set to 1 to sample all events.
	// This setting is not recommended for production due to performance overhead.
	PprofBlockProfileRate = "pprof-block-profile-rate"
)

type Server interface {
	// Port returns the port at which the server is listening
	Port() int
}

// Cell creates the cell for pprof, that registers its HTTP handlers to serve
// profiling data in the format expected by the pprof visualization tool.
func Cell[Cfg cell.Flagger](cfg Cfg) cell.Cell {
	return cell.Module(
		"pprof",
		"pprof HTTP server to expose runtime profiling data",

		// Provide coupled with Invoke is used to improve cell testability,
		// namely to allow taking a reference to the Server and call Port() on it.
		cell.Config(cfg),
		cell.Provide(newServer),
		cell.Invoke(func(srv Server) {}))
}

// Config contains the configuration for the pprof cell.
type Config struct {
	Pprof                     bool
	PprofAddress              string
	PprofPort                 uint16
	PprofMutexProfileFraction int
	PprofBlockProfileRate     int
}

func (def Config) Flags(flags *pflag.FlagSet) {
	flags.Bool(Pprof, def.Pprof, "Enable serving pprof debugging API")
	flags.String(PprofAddress, def.PprofAddress, "Address that pprof listens on")
	flags.Uint16(PprofPort, def.PprofPort, "Port that pprof listens on")
	flags.Int(PprofMutexProfileFraction, def.PprofMutexProfileFraction, "Enable mutex contention profiling and set the fraction of sampled events (set to 1 to sample all events)")
	flags.Int(PprofBlockProfileRate, def.PprofBlockProfileRate, "Enable goroutine blocking profiling and set the rate of sampled events in nanoseconds (set to 1 to sample all events [warning: performance overhead])")
}

func newServer(lc cell.Lifecycle, log *slog.Logger, cfg Config) Server {
	if !cfg.Pprof {
		return nil
	}

	// Configure runtime profiling settings
	if cfg.PprofMutexProfileFraction > 0 {
		runtime.SetMutexProfileFraction(cfg.PprofMutexProfileFraction)
		log.Info("Enabled mutex contention profiling", logfields.Fraction, cfg.PprofMutexProfileFraction)
	}
	if cfg.PprofBlockProfileRate > 0 {
		runtime.SetBlockProfileRate(cfg.PprofBlockProfileRate)
		log.Info("Enabled goroutine block profiling", logfields.Rate, cfg.PprofBlockProfileRate)
	}

	srv := &server{
		logger:  log,
		address: cfg.PprofAddress,
		port:    cfg.PprofPort,
	}
	lc.Append(srv)

	return srv
}

type server struct {
	logger *slog.Logger

	address string
	port    uint16

	httpSrv  *http.Server
	listener net.Listener
}

func (s *server) Start(ctx cell.HookContext) error {
	listener, err := net.Listen("tcp", net.JoinHostPort(s.address, strconv.FormatUint(uint64(s.port), 10)))
	if err != nil {
		return err
	}
	s.listener = listener

	s.logger = s.logger.With(
		logfields.IPAddr, s.listener.Addr().(*net.TCPAddr).IP,
		logfields.Port, s.listener.Addr().(*net.TCPAddr).Port,
	)

	mux := http.NewServeMux()
	mux.HandleFunc("/debug/pprof/", pprof.Index)
	mux.HandleFunc("/debug/pprof/cmdline", pprof.Cmdline)
	mux.HandleFunc("/debug/pprof/profile", pprof.Profile)
	mux.HandleFunc("/debug/pprof/symbol", pprof.Symbol)
	mux.HandleFunc("/debug/pprof/trace", pprof.Trace)

	s.httpSrv = &http.Server{
		Handler:           mux,
		ReadHeaderTimeout: 5 * time.Second,
		WriteTimeout:      60 * time.Second,
		IdleTimeout:       60 * time.Second,
		MaxHeaderBytes:    64 << 10,
	}
	go func() {
		if err := s.httpSrv.Serve(s.listener); !errors.Is(err, http.ErrServerClosed) {
			s.logger.Error("server stopped unexpectedly", logfields.Error, err)
		}
	}()
	s.logger.Info("Started pprof server")

	return nil
}

func (s *server) Stop(ctx cell.HookContext) error {
	s.logger.Info("Stopped pprof server")
	return s.httpSrv.Shutdown(ctx)
}

func (s *server) Port() int {
	return s.listener.Addr().(*net.TCPAddr).Port
}
