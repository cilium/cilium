// SPDX-License-Identifier: Apache-2.0
// Copyright Authors of Cilium

package cni

import (
	"context"
	"os"
	"path"
	"path/filepath"
	"testing"
	"time"

	"github.com/cilium/hive/hivetest"
	"github.com/stretchr/testify/assert"
	"github.com/tidwall/gjson"

	"github.com/cilium/cilium/daemon/cmd/cni/config"
)

func TestInstallCNIConfFile(t *testing.T) {
	workdir := t.TempDir()
	cfg := config.Config{
		CNILogFile:            `/opt"/cni.log`,
		CNIChainingMode:       "none",
		CNIExclusive:          true,
		WriteCNIConfWhenReady: path.Join(workdir, "05-cilium.conflist"),
	}
	c := newConfigManager(hivetest.Logger(t), cfg, false)

	touch(t, workdir, "other.conflist")
	touch(t, workdir, "05-cilium.conf") // older config file we no longer create

	err := c.setupCNIConfFile()
	assert.NoError(t, err)

	filenames := ls(t, workdir)

	assert.ElementsMatch(t, filenames, []string{
		"05-cilium.conflist",
		"05-cilium.conf.cilium_bak",
		"other.conflist.cilium_bak",
	})

	data, err := os.ReadFile(path.Join(workdir, "05-cilium.conflist"))
	assert.NoError(t, err)
	val := gjson.GetBytes(data, "plugins.0.type")
	assert.Equal(t, "cilium-cni", val.String())

}

func TestRenderCNIConfUnchained(t *testing.T) {
	cfg := config.Config{
		CNILogFile: `/opt"/cni.log`,
	}
	c := newConfigManager(hivetest.Logger(t), cfg, false)
	// check that all templates compile
	for mode := range cniConfigs {
		c.config.CNIChainingMode = mode
		conf, err := c.renderCNIConf()
		assert.NoError(t, err)
		res := gjson.GetBytes(conf, `plugins.#(type=="cilium-cni").log-file`)
		assert.True(t, res.Exists(), mode)
		assert.Equal(t, `/opt"/cni.log`, res.String(), mode)
	}
}

func TestRenderCNIConfHostPortConflictCheck(t *testing.T) {
	for _, tc := range []struct {
		name     string
		enabled  bool
		kpr      bool
		expected bool
	}{
		{"enabled with KPR", true, true, true},
		{"disabled with KPR", false, true, false},
		{"enabled without KPR", true, false, false},
		{"disabled without KPR", false, false, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cfg := config.Config{
				CNIChainingMode:          "none",
				CNICheckHostPortConflict: tc.enabled,
			}
			c := newConfigManager(hivetest.Logger(t), cfg, false)
			c.kubeProxyReplacement = tc.kpr
			for mode := range cniConfigs {
				c.config.CNIChainingMode = mode
				conf, err := c.renderCNIConf()
				assert.NoError(t, err)
				assert.Equal(t, tc.expected,
					gjson.GetBytes(conf, `plugins.#(type=="cilium-cni").capabilities.portMappings`).Bool(), mode)
				if mode == "portmap" || mode == "flannel" {
					assert.True(t, gjson.GetBytes(conf,
						`plugins.#(type=="portmap").capabilities.portMappings`).Bool(), mode)
				}
			}
			assert.Equal(t, tc.expected,
				gjson.GetBytes(c.renderCNITemplate(chainedCNIEntry), "capabilities.portMappings").Bool())
		})
	}
}

func TestRenderCNIConfChained(t *testing.T) {
	cfg := config.Config{
		CNILogFile:        `/opt"/cni.log`,
		CNIChainingMode:   "testing",
		CNIChainingTarget: "another-network",
	}

	c := newConfigManager(hivetest.Logger(t), cfg, false)
	for _, tc := range []struct {
		name            string
		cniConf         string
		cniConfFilename string // filename to write
		expected        string
	}{
		// Test that we return error when no network is found
		{
			name: "empty",
		},

		// Test on a sample AWS configuration
		{
			name: "aws",
			cniConf: `
{
  "cniVersion": "0.4.0",
  "name": "another-network",
  "disableCheck": true,
  "plugins": [
    {
      "type": "aws-cni"
    },
    {
      "type": "egress-v4-cni"
    },
    {
      "type": "portmap"
    }
  ]
}
`,
			cniConfFilename: "10-aws.conflist",
			expected: `
{
  "cniVersion": "0.4.0",
  "name": "another-network",
  "disableCheck": true,
  "plugins": [
    {
      "type": "aws-cni"
    },
    {
      "type": "egress-v4-cni"
    },
    {
      "type": "portmap"
    },
	{
		"type": "cilium-cni",
		"chaining-mode": "testing",
		"enable-debug": false,
		"log-file": "/opt\"/cni.log"

	}
  ]
}
`,
		},

		// Test that we can upgrade a .conf to a .conflist
		{
			name: "cni-conf",
			cniConf: `
{
  "cniVersion": "0.4.0",
  "name": "another-network",
  "type": "sample",
  "foo": "bar"
}
`,
			cniConfFilename: "10-another.conf",
			expected: `
{
  "cniVersion": "0.4.0",
  "name": "another-network",
  "plugins": [
    {
	  "cniVersion": "0.4.0",
	  "name": "another-network",
      "type": "sample",
	  "foo": "bar"
    },
	{
		"type": "cilium-cni",
		"chaining-mode": "testing",
		"enable-debug": false,
		"log-file": "/opt\"/cni.log"

	}
  ]
}
`,
		},
		// Test that we handle the (unlikely) case that we're already injected
		{
			name: "already-existing",
			cniConf: `
{
  "cniVersion": "0.4.0",
  "name": "another-network",
  "disableCheck": true,
  "plugins": [
    {
      "type": "aws-cni"
    },
    {
      "type": "cilium-cni"
    },
    {
      "type": "portmap"
    }
  ]
}
`,
			cniConfFilename: "10-existing.conflist",
			expected: `
{
  "cniVersion": "0.4.0",
  "name": "another-network",
  "disableCheck": true,
  "plugins": [
    {
      "type": "aws-cni"
    },
    {
		"type": "cilium-cni",
		"chaining-mode": "testing",
		"enable-debug": false,
		"log-file": "/opt\"/cni.log"

	},
	{
      "type": "portmap"
    }
  ]
}
`,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			workDir := t.TempDir()
			c.cniConfDir = workDir

			if tc.cniConf != "" {
				err := os.WriteFile(filepath.Join(workDir, tc.cniConfFilename), []byte(tc.cniConf), 0o644)
				assert.NoError(t, err)
			}

			result, err := c.renderCNIConf()
			if tc.expected == "" {
				assert.Error(t, err)
				return
			}
			assert.NoError(t, err)
			assert.JSONEq(t, tc.expected, string(result))
		})
	}
}

func TestCleanupOtherCNI(t *testing.T) {
	workdir := t.TempDir()
	cfg := config.Config{
		CNIExclusive:          true,
		WriteCNIConfWhenReady: path.Join(workdir, "42-keep.json"),
	}
	c := newConfigManager(hivetest.Logger(t), cfg, false)

	for _, name := range []string{
		"01-someoneelse.conf",
		"99-test.conflist",
		"42-keep.json",
		"44-dontkeep.json",
	} {
		touch(t, workdir, name)
	}

	err := c.cleanupOtherCNI()
	assert.NoError(t, err)

	filenames := ls(t, workdir)
	assert.ElementsMatch(t, filenames, []string{
		"01-someoneelse.conf.cilium_bak",
		"99-test.conflist.cilium_bak",
		"42-keep.json",
		"44-dontkeep.json.cilium_bak",
	})
}

// TestCNIUninstallOnStop covers the removal of the CNI configurations that
// replaced the cni-uninstall.sh preStop hook.
func TestCNIUninstallOnStop(t *testing.T) {
	const (
		ciliumConf = "05-cilium.conflist"
		otherConf  = "00-other.conflist"
		backupConf = "42-cilium.conflist.cilium_bak"
	)

	for _, tt := range []struct {
		name      string
		uninstall bool
		// managed tells whether the agent writes the CNI configuration on
		// this node, i.e. whether write-cni-conf-when-ready is set.
		managed  bool
		expected []string
	}{
		{
			name:      "Cilium configurations are removed on shutdown",
			uninstall: true,
			managed:   true,
			// Backups of other CNI implementations are left for
			// 'cilium-dbg post-uninstall-cleanup' to restore.
			expected: []string{otherConf, backupConf},
		},
		{
			name:     "configurations are kept unless cni-uninstall is set",
			managed:  true,
			expected: []string{ciliumConf, otherConf, backupConf},
		},
		{
			name:      "nothing is removed if the agent does not manage the CNI configuration",
			uninstall: true,
			expected:  []string{ciliumConf, otherConf, backupConf},
		},
	} {
		t.Run(tt.name, func(t *testing.T) {
			workdir := t.TempDir()
			writeTo := ""
			if tt.managed {
				writeTo = path.Join(workdir, ciliumConf)
			}
			cfg := config.Config{
				CNIChainingMode:       "none",
				CNIUninstall:          tt.uninstall,
				WriteCNIConfWhenReady: writeTo,
			}
			c := newConfigManager(hivetest.Logger(t), cfg, false)

			touch(t, workdir, otherConf)
			touch(t, workdir, backupConf)
			if tt.managed {
				assert.NoError(t, c.setupCNIConfFile())
			} else {
				// Written by someone else, e.g. a chained CNI plugin.
				touch(t, workdir, ciliumConf)
			}

			assert.NoError(t, c.Stop(context.Background()))

			assert.ElementsMatch(t, tt.expected, ls(t, workdir))
		})
	}
}

// TestCNIUninstallOnStopMissingDir covers a CNI configuration directory that
// is gone by the time the agent shuts down: there is nothing left to remove,
// which is not a shutdown error.
func TestCNIUninstallOnStopMissingDir(t *testing.T) {
	confDir := filepath.Join(t.TempDir(), "gone")
	cfg := config.Config{
		CNIChainingMode:       "none",
		CNIUninstall:          true,
		WriteCNIConfWhenReady: filepath.Join(confDir, "05-cilium.conflist"),
	}
	c := newConfigManager(hivetest.Logger(t), cfg, false)

	assert.NoError(t, c.Stop(context.Background()))
}

// TestCNIUninstallOnStopDoesNotRewrite is a regression test for
// https://github.com/cilium/cilium/issues/49694: the fsnotify watcher and the
// write-cni-file controller regenerate a removed configuration file, so both
// have to be stopped before the configuration is removed.
func TestCNIUninstallOnStopDoesNotRewrite(t *testing.T) {
	workdir := t.TempDir()
	conf := path.Join(workdir, "05-cilium.conflist")
	cfg := config.Config{
		CNIChainingMode:       "none",
		CNIExclusive:          true, // turns on the watcher that regenerates the file
		CNIUninstall:          true,
		WriteCNIConfWhenReady: conf,
	}
	c := newConfigManager(hivetest.Logger(t), cfg, false)

	assert.NoError(t, c.Start(t.Context()))

	written := func() bool {
		_, err := os.Stat(conf)
		return err == nil
	}
	assert.Eventually(t, written, 5*time.Second, 10*time.Millisecond)

	assert.NoError(t, c.Stop(context.Background()))

	_, err := os.Stat(conf)
	assert.True(t, os.IsNotExist(err), "the CNI configuration must be gone after shutdown")
	assert.Nil(t, c.watcher, "the watcher must not be running anymore")
	assert.Empty(t, c.controller.GetStatusModel(), "the write-cni-file controller must be gone")
	assert.Never(t, written, 500*time.Millisecond, 50*time.Millisecond, "the removed configuration must not be written back")
}

func touch(t *testing.T, dir, name string) {
	f, err := os.Create(path.Join(dir, name))
	assert.NoError(t, err)
	f.Close()
}

func ls(t *testing.T, dir string) []string {
	files, err := os.ReadDir(dir)
	assert.NoError(t, err)

	filenames := []string{}
	for _, f := range files {
		filenames = append(filenames, f.Name())
	}
	return filenames
}
