// SPDX-License-Identifier: Apache-2.0
// Copyright Authors of Cilium

package main

import (
	"fmt"
	"io"
	"maps"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"slices"
	"strings"

	"go.yaml.in/yaml/v3"
)

const (
	actionsDir   = ".github/actions"
	workflowsDir = ".github/workflows"
)

type workflowSettings struct {
	Include string `yaml:"paths-regex"`
	Ignore  string `yaml:"paths-ignore-regex"`
}

type step struct {
	Uses string `yaml:"uses"`
}

type document struct {
	Jobs map[string]struct {
		Uses  string `yaml:"uses"`
		Steps []step `yaml:"steps"`
	} `yaml:"jobs"`
	Runs struct {
		Steps []step `yaml:"steps"`
	} `yaml:"runs"`
}

// references returns all action references in the document, including those in jobs and steps
func (d document) references() []string {
	var references []string
	for _, job := range d.Jobs {
		references = append(references, job.Uses)
		for _, step := range job.Steps {
			references = append(references, step.Uses)
		}
	}
	for _, step := range d.Runs.Steps {
		references = append(references, step.Uses)
	}
	return references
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

func isRegularFile(path string) (bool, error) {
	info, err := os.Stat(path)
	if os.IsNotExist(err) {
		return false, nil
	}
	return err == nil && info.Mode().IsRegular(), err
}

func collectActions(path string, visited, actions map[string]struct{}) error {
	if _, ok := visited[path]; ok {
		return nil
	}
	visited[path] = struct{}{}

	var doc document
	if err := readYAML(path, &doc); err != nil {
		return err
	}
	for _, reference := range doc.references() {
		switch {
		case strings.HasPrefix(reference, "./"+actionsDir+"/"):
			dir := filepath.Clean(reference)
			actions[filepath.ToSlash(dir)] = struct{}{}
			found := false
			for _, name := range []string{"action.yml", "action.yaml"} {
				manifest := filepath.Join(dir, name)
				regular, err := isRegularFile(manifest)
				if err != nil {
					return err
				}
				if regular {
					found = true
					if err := collectActions(manifest, visited, actions); err != nil {
						return err
					}
				}
			}
			if !found {
				return fmt.Errorf("%s: missing action metadata for %s", path, reference)
			}
		case strings.HasPrefix(reference, "./"+workflowsDir+"/"):
			if err := collectActions(filepath.Clean(reference), visited, actions); err != nil {
				return err
			}
		}
	}
	return nil
}

func trackedActionFiles() ([]string, error) {
	cmd := exec.Command("git", "ls-files", "-z", "--", actionsDir)
	cmd.Stderr = os.Stderr
	output, err := cmd.Output()
	if err != nil {
		return nil, fmt.Errorf("list tracked action files: %w", err)
	}
	var files []string
	for filename := range strings.SplitSeq(string(output), "\x00") {
		switch filepath.Ext(filename) {
		case ".yml", ".yaml", ".sh":
			files = append(files, filename)
		}
	}
	return files, nil
}

func compileFilter(pattern, field, workflow string) (*regexp.Regexp, error) {
	if pattern == "" {
		return nil, nil
	}
	// Ariane prepends ^ to each configured regex.
	filter, err := regexp.Compile("^" + pattern)
	if err != nil {
		return nil, fmt.Errorf("%s: invalid %s: %w", workflow, field, err)
	}
	return filter, nil
}

func reportBlockedFiles(out io.Writer, workflow, action string, files []string, include, ignore *regexp.Regexp) bool {
	// An ignore filter takes precedence when both filters are configured.
	filter, blockOnMatch := include, false
	if ignore != nil {
		filter, blockOnMatch = ignore, true
	}
	var blocked []string
	for _, file := range files {
		if strings.HasPrefix(file, action+"/") && filter.MatchString(file) == blockOnMatch {
			blocked = append(blocked, file)
		}
	}
	return len(blocked) > 0
}

func checkActionPaths(out io.Writer) (int, error) {
	var config struct {
		Workflows map[string]workflowSettings `yaml:"workflows"`
	}
	if err := readYAML(".github/ariane-config.yaml", &config); err != nil {
		return 0, err
	}
	files, err := trackedActionFiles()
	if err != nil {
		return 0, err
	}
	workflows, err := os.ReadDir(workflowsDir)
	if err != nil {
		return 0, err
	}

	checked := 0
	allowedByWorkflow := make(map[string]bool)
	var actionOrder []string
	for _, entry := range workflows {
		workflow := entry.Name()
		if ext := filepath.Ext(workflow); ext != ".yml" && ext != ".yaml" {
			continue
		}
		settings := config.Workflows[workflow]
		if settings.Include == "" && settings.Ignore == "" {
			continue
		}
		path := filepath.Join(workflowsDir, workflow)
		regular, err := isRegularFile(path)
		if err != nil {
			return 0, err
		}
		if !regular {
			continue
		}
		include, err := compileFilter(settings.Include, "paths-regex", workflow)
		if err != nil {
			return 0, err
		}
		ignore, err := compileFilter(settings.Ignore, "paths-ignore-regex", workflow)
		if err != nil {
			return 0, err
		}
		actions := make(map[string]struct{})
		if err := collectActions(path, make(map[string]struct{}), actions); err != nil {
			return 0, err
		}
		for _, action := range slices.Sorted(maps.Keys(actions)) {
			checked++
			if _, seen := allowedByWorkflow[action]; !seen {
				allowedByWorkflow[action] = false
				actionOrder = append(actionOrder, action)
			}
			if !reportBlockedFiles(out, workflow, action, files, include, ignore) {
				allowedByWorkflow[action] = true
			}
		}
	}

	failures := 0
	for _, action := range actionOrder {
		if !allowedByWorkflow[action] {
			fmt.Fprintf(out, "Action %s is filtered out by all workflows that use it. Update these workflows' path filters.\n", action)
			failures++
		}
	}
	fmt.Fprintf(out, "Checked %d workflow/action dependencies; %d failed.\n", checked, failures)
	return failures, nil
}

func main() {
	failures, err := checkActionPaths(os.Stdout)
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
	if failures != 0 {
		os.Exit(1)
	}
}
