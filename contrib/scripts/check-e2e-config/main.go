// SPDX-License-Identifier: Apache-2.0
// Copyright Authors of Cilium

package main

import (
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"slices"

	"go.yaml.in/yaml/v4"
)

// These settings configure the E2E workflows rather than the Cilium installation.
var workflowKeys = []string{
	"name", "kernel", "kube-proxy", "key-one", "key-two", "kvstore",
	"node-local-dns", "secondary-network", "skip-upgrade", "test-l7",
}

var (
	expression = regexp.MustCompile(`\$\{\{[\s\S]*?\}\}`)
	matrixRef  = regexp.MustCompile(`\bmatrix(?:\.([\w-]+)|\[\s*'([\w-]+)'\s*\])`)
)

type step struct {
	Name string
	Uses string
	With map[string]string
}

func main() {
	if err := check(); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}

func check() error {
	const actionPath = "./.github/actions/cilium-config"
	var action struct{ Inputs map[string]any }
	if err := readYAML(actionPath+"/action.yml", &action); err != nil {
		return err
	}
	for _, target := range []struct{ workflow, matrix string }{
		{"tests-e2e-upgrade.yaml", "*.yaml"},
		{"conformance-ipsec-e2e.yaml", "ipsec.yaml"},
	} {
		var workflow struct {
			Jobs map[string]struct{ Steps []step }
		}
		if err := readYAML(filepath.Join(".github/workflows", target.workflow), &workflow); err != nil {
			return err
		}
		calls := slices.DeleteFunc(workflow.Jobs["setup-and-test"].Steps, func(step step) bool {
			return step.Uses != actionPath
		})
		if len(calls) == 0 {
			return fmt.Errorf("%s: setup-and-test has no cilium-config step", target.workflow)
		}
		for _, call := range calls {
			for key := range call.With {
				if _, ok := action.Inputs[key]; !ok {
					return fmt.Errorf("%s / %s: unknown cilium-config input %q", target.workflow, call.Name, key)
				}
			}
		}
		paths, err := filepath.Glob(filepath.Join(".github/actions/e2e", target.matrix))
		if err != nil {
			return err
		}
		if len(paths) == 0 {
			return fmt.Errorf("%s: no E2E matrix files found", target.workflow)
		}
		for _, path := range paths {
			var rows []map[string]string
			if err := readYAML(path, &rows); err != nil {
				return err
			}
			for _, row := range rows {
				if err := checkRow(action.Inputs, row, calls); err != nil {
					return fmt.Errorf("%s / %s (%s): %w", path, row["name"], target.workflow, err)
				}
			}
		}
	}
	return nil
}

func readYAML(path string, dst any) error {
	data, err := os.ReadFile(path)
	if err != nil {
		return err
	}
	if err := yaml.Unmarshal(data, dst); err != nil {
		return fmt.Errorf("%s: %w", path, err)
	}
	return nil
}

func checkRow(inputs map[string]any, row map[string]string, calls []step) error {
	for key, value := range row {
		if _, ok := inputs[key]; !ok {
			if !slices.Contains(workflowKeys, key) {
				return fmt.Errorf("unknown E2E setting %q", key)
			}
			continue
		}
		for _, call := range calls {
			arg, ok := call.With[key]
			if !ok || (arg != value && !referencesMatrixKey(arg, key)) {
				return fmt.Errorf("%s: E2E setting %q is not passed to cilium-config", call.Name, key)
			}
		}
	}
	return nil
}

func referencesMatrixKey(arg, key string) bool {
	for _, expr := range expression.FindAllString(arg, -1) {
		for _, match := range matrixRef.FindAllStringSubmatch(expr, -1) {
			if match[1] == key || match[2] == key {
				return true
			}
		}
	}
	return false
}
