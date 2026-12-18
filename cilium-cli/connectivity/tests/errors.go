// SPDX-License-Identifier: Apache-2.0
// Copyright Authors of Cilium

package tests

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"maps"
	"path/filepath"
	"regexp"
	"runtime"
	"slices"
	"strings"
	"time"

	"github.com/blang/semver/v4"
	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/utils/ptr"

	"github.com/cilium/cilium/api/v1/models"
	"github.com/cilium/cilium/cilium-cli/connectivity/check"
	"github.com/cilium/cilium/cilium-cli/defaults"
	"github.com/cilium/cilium/cilium-cli/k8s"
	"github.com/cilium/cilium/cilium-cli/sysdump"
	"github.com/cilium/cilium/cilium-cli/utils/features"
	"github.com/cilium/cilium/pkg/crypto/certloader"
)

type logMatcher interface {
	IsMatch(log string) bool
}

type stringMatcher string

func (s stringMatcher) IsMatch(log string) bool {
	return strings.Contains(log, string(s))
}

type regexMatcher struct {
	*regexp.Regexp
}

func (r regexMatcher) IsMatch(log string) bool {
	return r.MatchString(log)
}

// thresholdException tolerates a bad log message while it affects no more than
// maxDistinct distinct values of the distinguishingField log field, used to
// tell otherwise-equal message lines apart, and fails beyond that. seen tracks
// the distinct values observed so far within a single pod's log stream.
type thresholdException struct {
	matcher             logMatcher
	distinguishingField string
	maxDistinct         int
	seen                map[string]struct{}
}

// thresholdExceptions is the set of threshold exceptions in effect, carrying
// their per-pod state. Create a fresh copy per pod with newTracker.
type thresholdExceptions []thresholdException

// newTracker returns a copy of the exceptions with empty per-pod state, ready
// to record the messages of a single pod's log stream.
func (tes thresholdExceptions) newTracker() thresholdExceptions {
	tracker := make(thresholdExceptions, len(tes))
	for i, te := range tes {
		te.seen = make(map[string]struct{})
		tracker[i] = te
	}
	return tracker
}

// recordFailure records an occurrence of a bad log message and reports whether
// it should count as a failure. A message not governed by any threshold
// exception always counts; a governed one counts only once it has been seen for
// more than maxDistinct distinct values of its field.
func (tes thresholdExceptions) recordFailure(justMsg, line string) bool {
	for i := range tes {
		te := &tes[i]
		if !te.matcher.IsMatch(line) {
			continue
		}
		value := extractValueFromLog(line, te.distinguishingField)
		if value == "" {
			// Missing field: key on the whole line so it can't collapse into one.
			value = line
		}
		te.seen[value] = struct{}{}
		return len(te.seen) > te.maxDistinct
	}
	return true
}

// NoErrorsInLogs checks whether there are no error messages in cilium-agent
// logs. The error messages are defined in badLogMsgs, which key
// is an error message, while values is a list of ignored messages.
func NoErrorsInLogs(ciliumVersion semver.Version, checkLevels []string, extraExceptions []string, externalTarget string, externalOtherTarget string, startTime time.Time) check.Scenario {
	// Exceptions for level=error should only be added as a last resort, if the
	// error cannot be fixed in Cilium or in the test.
	errorLogExceptions := []logMatcher{
		stringMatcher("Error in delegate stream, restarting"),
		failedToUpdateLock, failedToReleaseLock, failedToRetrieveLock, failedToRetrieveResourceLock,
		readingResponseBodyError, failedToListCRDs, knownIssueWireguardCollision, gobgpFailedCloseTCP,
		vendoredLeaderElectionLeaseLockError, getProgInfoCannotAllocateMemory}

	envoyExternalTargetTLSWarning := regexMatcher{regexp.MustCompile(fmt.Sprintf(envoyTLSWarningTemplate, externalTarget))}
	envoyExternalOtherTargetTLSWarning := regexMatcher{regexp.MustCompile(fmt.Sprintf(envoyTLSWarningTemplate, externalOtherTarget))}
	warningLogExceptions := []logMatcher{cantEnableJIT, podCIDRUnavailable,
		unableGetNode, sessionAffinitySocketLB, objectHasBeenModified, noBackendResponse,
		legacyBGPFeature, etcdTimeout,
		routerIPReallocated, cantFindIdentityInCache, keyAllocFailedFoundMaster,
		cantRecreateMasterKey, cantUpdateCRDIdentity, cantDeleteFromPolicyMap, failedToListCRDs,
		hubbleQueueFull, reflectPanic, gobgpv3Warnings, gobgpNotification, gobgpNoMatchingWithdrawPath,
		gobgpReceivedNotification, gobgpFailedToSend,
		endpointMapDeleteFailed, etcdReconnection, failedToRetrieveRemoteClusterCfg, epRestoreMissingState, mutationDetectorKlog,
		hubbleFailedCreatePeer, fqdnDpUpdatesTimeout, longNetpolUpdate, failedToGetEpLabels,
		failedCreategRPCClient, unableReallocateIngressIP, fqdnMaxIPPerHostname, failedGetMetricsAPI,
		envoyExternalTargetTLSWarning, envoyExternalOtherTargetTLSWarning,
		hubbleUIEnvVarFallback, k8sClientNetworkStatusError, bgpAlphaResourceDeprecation, ccgAlphaResourceDeprecation,
		k8sEndpointDeprecatedWarn, proxylibDeprecatedWarn, certloaderInitialLoadWarn, localKeyAlreadyAllocated,
		getSecurityGroupsForVpcUnauthorized, eniIPv6BetaWarn, lbMapCannotAllocateMemory,
		skipMasqPoolWarning}

	warningThresholdExceptions := thresholdExceptions{
		// Benign for one node at ENI capacity, a real IP-starvation signal for
		// several. cf. https://github.com/cilium/cilium/issues/42092
		{matcher: instanceOutOfInterfaces, distinguishingField: "name", maxDistinct: 1},
	}

	if ciliumVersion.LT(semver.MustParse("1.18.0")) {
		errorLogExceptions = append(errorLogExceptions, linkNotFound, removeInexistentID)
		warningLogExceptions = append(warningLogExceptions, linkNotFound, removeInexistentID)
	}

	if ciliumVersion.LT(semver.MustParse("1.19.0")) {
		warningLogExceptions = append(warningLogExceptions, kvstoreNodesGCWarn, kvstoreNodesGCWarn2, kvstoreNodesGCWarn3)
	}

	if ciliumVersion.LT(semver.MustParse("1.21.0")) {
		errorLogExceptions = append(errorLogExceptions, nilDetailsForService)
		warningLogExceptions = append(warningLogExceptions, svcNotFound)
	}

	if ciliumVersion.LT(semver.MustParse("1.21.0")) {
		warningLogExceptions = append(warningLogExceptions, endpointRestoreFailed, unableRestoreRouterIP)
	}

	for _, exception := range extraExceptions {
		errorLogExceptions = append(errorLogExceptions, stringMatcher(exception))
		warningLogExceptions = append(warningLogExceptions, stringMatcher(exception))
	}

	return &noErrorsInLogs{
		errorMsgsWithExceptions: badLogMsgs(ciliumVersion, checkLevels, errorLogExceptions, warningLogExceptions),
		thresholdExceptions:     warningThresholdExceptions,
		ScenarioBase:            check.NewScenarioBase(),
		ciliumVersion:           ciliumVersion,
		startTime:               startTime,
	}
}

// badLogMsgs maps each message that fails the check to the exceptions that
// still let a line with it pass.
func badLogMsgs(ciliumVersion semver.Version, checkLevels []string, errorLogExceptions, warningLogExceptions []logMatcher) map[string][]logMatcher {
	// The list is adopted from cilium/cilium/test/helper/utils.go
	var errorMsgsWithExceptions = map[string][]logMatcher{
		panicMessage:         nil,
		deadLockHeader:       nil,
		RunInitFailed:        nil,
		RemovingMapMsg:       {stringMatcher("globals/cilium_policy")},
		symbolSubstitution:   nil,
		uninitializedRegen:   nil,
		unstableStat:         nil,
		missingIptablesWait:  nil,
		localIDRestoreFail:   nil,
		routerIPMismatch:     nil,
		emptyIPNodeIDAlloc:   nil,
		"DATA RACE":          nil,
		envoyErrorMessage:    nil,
		envoyCriticalMessage: nil,
		// Slog's badkey
		"!BADKEY": nil,
	}
	if slices.Contains(checkLevels, defaults.LogLevelError) {
		errorMsgsWithExceptions["level=error"] = errorLogExceptions
	}
	if slices.Contains(checkLevels, defaults.LogLevelWarning) && ciliumVersion.GE(semver.MustParse("1.17.0")) {
		errorMsgsWithExceptions["level=warn"] = warningLogExceptions
	}
	return errorMsgsWithExceptions
}

// LogLineFilter reports whether the check can fail on a log line, so a log
// follower only needs to keep those lines.
func LogLineFilter(ciliumVersion semver.Version, checkLevels []string) func(line string) bool {
	msgs := slices.Collect(maps.Keys(badLogMsgs(ciliumVersion, checkLevels, nil, nil)))
	return func(line string) bool {
		return slices.ContainsFunc(msgs, func(msg string) bool { return strings.Contains(line, msg) })
	}
}

type noErrorsInLogs struct {
	check.ScenarioBase

	errorMsgsWithExceptions map[string][]logMatcher
	thresholdExceptions     thresholdExceptions
	ciliumVersion           semver.Version
	mostCommonFailureLog    string
	mostCommonFailureCount  int
	startTime               time.Time
}

func (n *noErrorsInLogs) FilePath() string {
	extractedPath := extractPathFromLog(n.mostCommonFailureLog)
	if extractedPath != "" {
		return extractedPath
	}
	// In case log did not contain the path,
	// we return the path of the test file.
	return n.ScenarioBase.FilePath()
}

func (n *noErrorsInLogs) Name() string {
	result := "no-errors-in-logs"
	extractedPath := extractPackageFromLog(n.mostCommonFailureLog)
	if extractedPath != "" {
		result = result + ":" + extractedPath
	}

	return result
}

type podID struct{ Cluster, Namespace, Name string }
type podContainers map[string]containerRestarts // Map container name to its restarts
type containerRestarts struct {
	count                uint
	replacedNeverStarted bool
	id                   string
	previousID           string
}
type podInfo struct {
	containers podContainers
	client     *k8s.Client
}

func (n *noErrorsInLogs) Run(ctx context.Context, t *check.Test) {
	pods, err := n.allCiliumPods(ctx, t)
	if err != nil {
		t.Fatalf("Error retrieving Cilium pods: %s", err)
	}

	// The "config" init-container restart exception below is only accepted on
	// GKE, where it has been observed on freshly-created clusters; we do not
	// want to blindly ignore restarts on other platforms.
	flavor, _ := t.Context().Feature(features.Flavor)
	isGKE := flavor.Enabled && flavor.Mode == "gke"

	opts := corev1.PodLogOptions{LimitBytes: ptr.To[int64](sysdump.DefaultLogsLimitBytes)}
	st := metav1.NewTime(n.startTime)
	t.Infof("Start time for the check: %s", st.UTC().String())
	opts.SinceTime = &st
	prevOpts := opts
	prevOpts.Previous = true
	for pod, info := range pods {
		client := info.client
		for container, cr := range info.containers {
			restarts := cr.count
			id := fmt.Sprintf("%s/%s/%s (%s)", pod.Cluster, pod.Namespace, pod.Name, container)
			t.NewGenericAction(n, id).Run(func(a *check.Action) {
				// Do not check for container restarts for Cilium v1.16 and earlier.
				ignore := n.ciliumVersion.LT(semver.MustParse("1.17.0"))

				// Ignore Cilium operator restarts for the moment, as they can
				// legitimately happen in case it loses the leader election due
				// to temporary control plane blips.
				ignore = ignore || container == "cilium-operator"

				// The hubble relay container can currently be restarted by the
				// startup probe if it fails to connect to Cilium. However, this
				// can legitimately happen when the certificates are generated
				// for the first time, as that they then need to be reloaded
				// by the agents. Given that we cannot configure the settings of
				// the startup probe, let's just accept one possible restart here.
				ignore = ignore || (restarts == 1 && container == "hubble-relay")

				// The "config" init container (cilium-dbg build-config) queries
				// the kube-apiserver during pod startup. On freshly-created GKE
				// clusters, whose control plane may still be warming up, it can
				// restart once before the API server is reachable. Accept one
				// such restart, but only on GKE where it has been observed.
				ignore = ignore || (isGKE && restarts == 1 && container == "config")

				// Each pod is associated with a single /etc/hosts file that is
				// mounted inside each container of the pod, and the kubelet
				// enforces its content again every time that a container is
				// started, through [os.WriteFile] [1]. However, this leaves a
				// tiny race condition window in which an already started
				// container may observe a truncated version of the hosts file.
				// No race condition is small enough to escape our CI, and we
				// witnessed the etcd container fail to resolve the localhost
				// hostname when configuring the peer listeners, and exit [2],
				// eventually tripping this restart check. Ideally, we'd not
				// rely on a hostname there, but that's easier said than done,
				// because a direct use of either 127.0.0.1 or [::1] would not
				// work if the corresponding IP family is disabled. For the
				// moment, let's tolerate a possible restart of this container.
				//
				// [1]: https://github.com/kubernetes/kubernetes/blob/65bca7cd12f0/pkg/kubelet/kubelet_pods.go#L491-L515
				// [2]: [...] "msg":"creating peer listener failed","error":"listen tcp: lookup localhost on 10.245.0.10:53: no such host"
				ignore = ignore || (restarts == 1 && container == "etcd")

				// A kubelet restart between creating a container and starting it,
				// such as the one node-init performs on GKE, makes the next kubelet
				// replace the never-started instance and count it as a restart.
				if !ignore && cr.replacedNeverStarted {
					a.Infof("Not counting the restart of %s, its previous instance never started", id)
					ignore = true
				}

				logs, err := n.readLogs(ctx, t.Context(), client, pod, container, cr.id, opts)
				if err != nil {
					a.Fatalf("Error reading Cilium logs: %s", err)
				}
				n.checkErrorsInLogs(id, logs, a, &opts)

				if restarts > 0 && !ignore {
					a.Failf("Non-zero (%d) restart count of %s must be investigated", restarts, id)

					logs, err := n.readLogs(ctx, t.Context(), client, pod, container, cr.previousID, prevOpts)
					if err == nil {
						n.checkErrorsInLogs(id, logs, a, &prevOpts)
					} else if strings.Contains(err.Error(), "previous terminated container") && strings.Contains(err.Error(), "not found") {
						// The previous container's logs may already have been
						// garbage-collected by the kubelet, in which case there
						// is nothing to inspect. Don't turn this race into a
						// hard failure.
						a.Infof("Previous container logs unavailable (already garbage-collected): %s", err)
					} else {
						a.Failf("Error reading Cilium logs: %s", err)
					}
				}
			})
		}
	}

}

// NoUnexpectedPacketDrops checks whether there were no drops due to expected
// packet drops.
func NoUnexpectedPacketDrops(expectedDrops []string) check.Scenario {
	return &noUnexpectedPacketDrops{
		expectedDrops: expectedDrops,
		ScenarioBase:  check.NewScenarioBase(),
	}
}

type noUnexpectedPacketDrops struct {
	check.ScenarioBase

	expectedDrops []string
}

func (n *noUnexpectedPacketDrops) Name() string {
	return "no-unexpected-packet-drops"
}

func (n *noUnexpectedPacketDrops) Run(ctx context.Context, t *check.Test) {
	ct := t.Context()

	expected := features.ComputeFailureExceptions(defaults.ExpectedDropReasons, n.expectedDrops)
	cmd := []string{"cilium", "metrics", "list", "-o", "json", "-p", dropCountMetric}

	for _, pod := range ct.CiliumPods() {
		t.NewGenericAction(n, fmt.Sprintf("%s/%s", pod.K8sClient.ClusterName(), pod.NodeName())).Run(func(a *check.Action) {
			stdout, err := pod.K8sClient.ExecInPod(ctx, pod.Pod.Namespace, pod.Pod.Name, defaults.AgentContainerName, cmd)
			if err != nil {
				a.Fatalf("Error fetching packet drop counts: %s", err)
			}
			var metrics []*models.Metric
			if err := json.Unmarshal(stdout.Bytes(), &metrics); err != nil {
				a.Fatalf("Error parsing packet drop counts: %s", err)
			}
			if drops := unexpectedDrops(metrics, expected); len(drops) > 0 {
				var b strings.Builder
				for _, d := range drops {
					fmt.Fprintf(&b, "%s %v %g\n", d.Name, d.Labels, d.Value)
				}
				a.Failf("Found unexpected packet drops:\n%s", b.String())
			}
		})
	}
}

const dropCountMetric = "cilium_drop_count_total"

// unexpectedDrops returns the drop count metrics whose reason is not in
// expectedReasons. The match pattern passed to 'cilium metrics list' is a
// regexp, so metrics with other names are filtered out here too.
func unexpectedDrops(metrics []*models.Metric, expectedReasons []string) []*models.Metric {
	var out []*models.Metric
	for _, m := range metrics {
		if m == nil || m.Name != dropCountMetric || slices.Contains(expectedReasons, m.Labels["reason"]) {
			continue
		}
		out = append(out, m)
	}
	return out
}

func (n *noErrorsInLogs) allCiliumPods(ctx context.Context, t *check.Test) (map[podID]podInfo, error) {
	ct := t.Context()
	output := make(map[podID]podInfo)

	// List all Cilium-related pods
	for _, client := range ct.Clients() {
		pods, err := client.ListPods(ctx, ct.Params().CiliumNamespace, metav1.ListOptions{LabelSelector: ct.Params().CiliumPodSelector})
		if err != nil {
			return nil, err
		}

		cluster := client.ClusterName()
		for _, pod := range pods.Items {
			// Such a pod never created a container, hence has no log stream to read.
			if k8s.IsRejectedBeforeStart(&pod) {
				t.Infof("Skipping pod %s/%s rejected before start (%s): it has no logs", pod.Namespace, pod.Name, pod.Status.Reason)
				continue
			}

			output[podID{Cluster: cluster, Namespace: pod.Namespace, Name: pod.Name}] = podInfo{
				client: client, containers: n.podContainers(&pod),
			}
		}
	}

	// Additionally add Cilium agent pods, if not already included in the previous
	// list. This prevents missing them in case the "all cilium pods" selector does
	// not match any pod (mainly in v1.12, as the app.kubernetes.io/part-of=cilium
	// label was not yet present at that time).
	for _, pod := range ct.CiliumPods() {
		id := podID{Cluster: pod.K8sClient.ClusterName(), Namespace: pod.Namespace(), Name: pod.NameWithoutNamespace()}
		if _, ok := output[id]; !ok {
			output[id] = podInfo{client: pod.K8sClient, containers: n.podContainers(pod.Pod)}
		}
	}

	return output, nil
}

func (n *noErrorsInLogs) podContainers(pod *corev1.Pod) podContainers {
	restarts := func(statuses []corev1.ContainerStatus, name string) containerRestarts {
		for _, status := range statuses {
			if status.Name == name {
				cr := containerRestarts{
					count:                uint(status.RestartCount),
					replacedNeverStarted: replacedNeverStarted(&status),
					id:                   status.ContainerID,
				}
				if status.LastTerminationState.Terminated != nil {
					cr.previousID = status.LastTerminationState.Terminated.ContainerID
				}
				return cr
			}
		}
		return containerRestarts{}
	}

	containers := make(podContainers, len(pod.Spec.Containers)+len(pod.Spec.InitContainers))

	for _, container := range pod.Spec.Containers {
		containers[container.Name] = restarts(pod.Status.ContainerStatuses, container.Name)
	}

	for _, container := range pod.Spec.InitContainers {
		containers[container.Name] = restarts(pod.Status.InitContainerStatuses, container.Name)
	}

	return containers
}

// The kubelet reports a previous instance that it created but never started as an empty waiting state.
func replacedNeverStarted(status *corev1.ContainerStatus) bool {
	current, last := status.State, status.LastTerminationState
	ranOrCompleted := current.Running != nil || (current.Terminated != nil && current.Terminated.ExitCode == 0)
	return status.RestartCount == 1 && ranOrCompleted && last.Waiting != nil && last.Terminated == nil && last.Running == nil
}

func (n *noErrorsInLogs) findUniqueFailures(logs []byte) (map[string]int, map[string]string) {
	uniqueFailures := make(map[string]int)
	exampleLogLine := make(map[string]string)
	// Per-pod threshold state, reset for each pod's log stream.
	thresholdExceptions := n.thresholdExceptions.newTracker()
	for chunk := range bytes.SplitSeq(logs, []byte("\n")) {
		msg := string(chunk)
		for fail, ignoreMsgs := range n.errorMsgsWithExceptions {
			if strings.Contains(msg, fail) {
				ok := false
				for _, ignore := range ignoreMsgs {
					if ignore.IsMatch(msg) {
						ok = true
						break
					}
				}
				if !ok {
					justMsg := extractValueFromLog(msg, "msg")
					if justMsg == "" {
						// Matching didn't work, fallback to previous behaviour
						justMsg = msg
					}
					if !thresholdExceptions.recordFailure(justMsg, msg) {
						continue
					}
					uniqueFailures[justMsg]++
					exampleLogLine[justMsg] = msg
				}
			}
		}
	}
	for f, c := range uniqueFailures {
		if c > n.mostCommonFailureCount {
			n.mostCommonFailureCount = c
			n.mostCommonFailureLog = exampleLogLine[f]
		}
	}
	return uniqueFailures, exampleLogLine
}

func extractValueFromLog(log string, key string) string {
	// Capture key="something" or key=something
	pattern := fmt.Sprintf(`\b%s=("[^"]*"|[^\s]*)`, key)
	re, err := regexp.Compile(pattern)
	if err != nil {
		return ""
	}
	matches := re.FindStringSubmatch(log)
	if len(matches) > 1 {
		return strings.Trim(matches[1], `"`)
	}
	return ""
}

func extractPathFromLog(log string) string {
	source := extractValueFromLog(log, "source")
	parts := strings.Split(source, ":")
	if len(parts) < 2 {
		return ""
	}
	source = strings.Split(source, ":")[0]
	_, thisPath, _, _ := runtime.Caller(0)
	repoDir, _ := filepath.Abs(filepath.Join(thisPath, "..", "..", "..", ".."))
	// We trim twice for cases when cilium and cilium-cli are built in a different ways.
	// For example, when cilium is built with make kind-image in Docker, but cilium-cli is built
	// on the local host.
	result := strings.TrimPrefix(source, repoDir+string(filepath.Separator))
	return strings.TrimPrefix(result, "/go/src/github.com/cilium/cilium/")
}

func extractPackageFromLog(log string) string {
	result := extractPathFromLog(log)
	if result == "" {
		return ""
	}
	result, _ = filepath.Split(result)
	return filepath.Clean(result)
}

func (n *noErrorsInLogs) checkErrorsInLogs(id string, logs []byte, a *check.Action, opts *corev1.PodLogOptions) {
	uniqueFailures, exampleLogLine := n.findUniqueFailures(logs)
	if len(uniqueFailures) > 0 {
		var failures strings.Builder
		for f, c := range uniqueFailures {
			failures.WriteRune('\n')
			failures.WriteString(exampleLogLine[f])
			failures.WriteString(fmt.Sprintf(" (%d occurrences)", c))

		}
		previous := ""
		if opts.Previous {
			previous = " from before pod restart"
		}
		a.Failf("Found %d logs in %s%s matching list of errors that must be investigated:%s", len(uniqueFailures), id, previous, failures.String())
	}
}

// readLogs reads the log of a container. For a container the follower read, it
// only asks for the lines after the last one the follower read, and puts the
// lines the follower kept in front of them.
func (n *noErrorsInLogs) readLogs(ctx context.Context, ct *check.ConnectivityTest, client *k8s.Client, pod podID, container, containerID string, opts corev1.PodLogOptions) ([]byte, error) {
	followed, last := ct.FollowedLog(containerID)
	if !last.IsZero() {
		opts = tailOptions(opts, last)
	}
	var logs bytes.Buffer
	if err := client.GetLogs(ctx, pod.Namespace, pod.Name, container, opts, &logs); err != nil {
		return nil, err
	}
	if last.IsZero() {
		return logs.Bytes(), nil
	}
	return withFollowedLines(followed, logs.Bytes(), n.startTime), nil
}

// tailOptions narrows opts to the lines from last on, with the timestamps that
// withFollowedLines needs to tell them apart from the followed ones.
func tailOptions(opts corev1.PodLogOptions, last time.Time) corev1.PodLogOptions {
	opts.Timestamps = true
	if opts.SinceTime == nil || last.After(opts.SinceTime.Time) {
		opts.SinceTime = &metav1.Time{Time: last}
	}
	return opts
}

// withFollowedLines strips the timestamps the kubelet prefixed to the lines of
// logs, and puts the followed lines from before the first of them, which the
// kubelet rotated away, back in front.
func withFollowedLines(followed []check.LogLine, logs []byte, since time.Time) []byte {
	var served bytes.Buffer
	var first time.Time
	for line := range bytes.Lines(logs) {
		ts, text, ok := bytes.Cut(line, []byte(" "))
		t, err := time.Parse(time.RFC3339Nano, string(ts))
		if !ok || err != nil {
			served.Write(line)
			continue
		}
		if first.IsZero() {
			first = t
		}
		served.Write(text)
	}

	var out bytes.Buffer
	for _, l := range followed {
		if l.Time.Before(since) || (!first.IsZero() && !l.Time.Before(first)) {
			continue
		}
		out.WriteString(l.Text)
		out.WriteByte('\n')
	}
	out.Write(served.Bytes())
	return out.Bytes()
}

const (
	// Logs messages that should not be in the cilium logs.
	//
	// Note: when adding a new exception, please also add a comment indicating
	// the reason why this exception is needed.

	// errors
	panicMessage                               = "panic:"
	deadLockHeader                             = "POTENTIAL DEADLOCK:"                        // from github.com/sasha-s/go-deadlock/deadlock.go:header
	RunInitFailed                              = "JoinEP: "                                   // from https://github.com/cilium/cilium/pull/5052
	RemovingMapMsg                             = "Removing map to allow for property upgrade" // from https://github.com/cilium/cilium/pull/10626
	symbolSubstitution                         = "Skipping symbol substitution"               //
	uninitializedRegen                         = "Uninitialized regeneration level"           // from https://github.com/cilium/cilium/pull/10949
	unstableStat                               = "BUG: stat() has unstable behavior"          // from https://github.com/cilium/cilium/pull/11028
	missingIptablesWait                        = "Missing iptables wait arg (-w):"
	localIDRestoreFail                         = "Could not restore all CIDR identities" // from https://github.com/cilium/cilium/pull/19556
	routerIPMismatch                           = "Mismatch of router IPs found during restoration"
	emptyIPNodeIDAlloc                         = "Attempt to allocate a node ID for an empty node IP address"
	failedToListCRDs             stringMatcher = "the server could not find the requested resource" // cf. https://github.com/cilium/cilium/issues/16425
	failedToUpdateLock           stringMatcher = "Failed to update lock:"
	failedToReleaseLock          stringMatcher = "Failed to release lock:"
	failedToRetrieveLock         stringMatcher = "Error retrieving lease lock"                                              // cf. https://github.com/cilium/cilium/issues/45426
	failedToRetrieveResourceLock stringMatcher = "error retrieving resource lock kube-system/cilium-operator-resource-lock" // cf. https://github.com/cilium/cilium/issues/47808
	nilDetailsForService         stringMatcher = "retrieved nil details for Service"                                        // from: https://github.com/cilium/cilium/issues/35595
	removeInexistentID           stringMatcher = "removing identity not added to the identity manager!"                     // from https://github.com/cilium/cilium/issues/16419
	gobgpFailedCloseTCP          stringMatcher = "failed to close existing tcp connection"                                  // Benign error during BGP peer teardown in ACTIVE state

	// warnings
	cantEnableJIT                    stringMatcher = "bpf_jit_enable: no such file or directory"                               // Because we run tests in Kind.
	podCIDRUnavailable               stringMatcher = " PodCIDR not available"                                                  // cf. https://github.com/cilium/cilium/issues/29680
	unableGetNode                    stringMatcher = "Unable to get node resource"                                             // cf. https://github.com/cilium/cilium/issues/29710
	sessionAffinitySocketLB          stringMatcher = "Session affinity for host reachable services needs kernel"               // cf. https://github.com/cilium/cilium/issues/29736
	objectHasBeenModified            stringMatcher = "the object has been modified; please apply your changes"                 // cf. https://github.com/cilium/cilium/issues/29712
	noBackendResponse                stringMatcher = "The kernel does not support --service-no-backend-response=reject"        // cf. https://github.com/cilium/cilium/issues/29733
	legacyBGPFeature                 stringMatcher = "You are using the legacy BGP feature"                                    // Expected when testing the legacy BGP feature.
	etcdTimeout                      stringMatcher = "etcd client timeout exceeded"                                            // cf. https://github.com/cilium/cilium/issues/29714
	endpointRestoreFailed            stringMatcher = "Unable to restore endpoint, ignoring"                                    // cf. https://github.com/cilium/cilium/issues/29716
	unableRestoreRouterIP            stringMatcher = "Unable to restore router IP from filesystem"                             // cf. https://github.com/cilium/cilium/issues/29715
	routerIPReallocated              stringMatcher = "Router IP could not be re-allocated"                                     // cf. https://github.com/cilium/cilium/issues/29715
	cantFindIdentityInCache          stringMatcher = "unable to find key in local cache"                                       // cf. https://github.com/cilium/cilium/issues/29732
	keyAllocFailedFoundMaster        stringMatcher = "Found master key after proceeding with new allocation"                   // cf. https://github.com/cilium/cilium/issues/29738
	cantRecreateMasterKey            stringMatcher = "unable to re-create missing master key"                                  // cf. https://github.com/cilium/cilium/issues/29738
	cantUpdateCRDIdentity            stringMatcher = "Unable update CRD identity information with a reference for this node"   // cf. https://github.com/cilium/cilium/issues/29739
	cantDeleteFromPolicyMap          stringMatcher = "cilium_call_policy: delete: key does not exist"                          // cf. https://github.com/cilium/cilium/issues/29754
	hubbleQueueFull                  stringMatcher = "hubble events queue is full"                                             // Because we run without monitor aggregation
	reflectPanic                     stringMatcher = "reflect.Value.SetUint using value obtained using unexported field"       // cf. https://github.com/cilium/cilium/issues/33766
	svcNotFound                      stringMatcher = "service not found"                                                       // cf. https://github.com/cilium/cilium/issues/35768
	gobgpv3Warnings                  stringMatcher = "component=gobgp.BgpServerInstance"                                       // cf. https://github.com/cilium/cilium/issues/35799
	gobgpNotification                stringMatcher = "sent notification"                                                       // cf. https://github.com/cilium/cilium/issues/35799
	gobgpNoMatchingWithdrawPath      stringMatcher = "No matching path for withdraw found"                                     // cf. https://github.com/cilium/cilium/issues/35799
	gobgpReceivedNotification        stringMatcher = "received notification"                                                   // cf. https://github.com/cilium/cilium/issues/35799
	etcdReconnection                 stringMatcher = "Error observed on etcd connection, reconnecting etcd"                    // cf. https://github.com/cilium/cilium/issues/35865
	failedToRetrieveRemoteClusterCfg stringMatcher = "failed to retrieve cluster configuration: not found"                     // Possible race condition in KVStoreMesh mode
	epRestoreMissingState            stringMatcher = "Couldn't find state, ignoring endpoint"                                  // cf. https://github.com/cilium/cilium/issues/35869
	mutationDetectorKlog             stringMatcher = "Mutation detector is enabled, this will result in memory leakage."       // cf. https://github.com/cilium/cilium/issues/35929
	hubbleFailedCreatePeer           stringMatcher = "Failed to create peer client for peers synchronization"                  // cf. https://github.com/cilium/cilium/issues/35930
	fqdnDpUpdatesTimeout             stringMatcher = "Timed out waiting for datapath updates of FQDN IP information"           // cf. https://github.com/cilium/cilium/issues/35931
	longNetpolUpdate                 stringMatcher = "onConfigUpdate(): Worker threads took longer than"                       // cf. https://github.com/cilium/cilium/issues/36067
	failedToGetEpLabels              stringMatcher = "Failed to get identity labels for endpoint"                              // cf. https://github.com/cilium/cilium/issues/36068
	failedCreategRPCClient           stringMatcher = "Failed to create gRPC client"                                            // cf. https://github.com/cilium/cilium/issues/36070
	unableReallocateIngressIP        stringMatcher = "unable to re-allocate ingress IPv6"                                      // cf. https://github.com/cilium/cilium/issues/36072
	fqdnMaxIPPerHostname             stringMatcher = "Raise tofqdns-endpoint-max-ip-per-hostname to mitigate this"             // cf. https://github.com/cilium/cilium/issues/36073
	failedGetMetricsAPI              stringMatcher = "retrieve the complete list of server APIs: metrics.k8s.io/v1beta1"       // cf. https://github.com/cilium/cilium/issues/36085
	hubbleUIEnvVarFallback           stringMatcher = "using fallback value for env var"                                        // cf. https://github.com/cilium/hubble-ui/pull/940
	k8sClientNetworkStatusError      stringMatcher = "Network status error received, restarting client connections"            // cf. https://github.com/cilium/cilium/issues/37712
	localKeyAlreadyAllocated         stringMatcher = "local key already allocated with different value"                        // cf. https://github.com/cilium/cilium/issues/41280
	eniIPv6BetaWarn                  stringMatcher = "(ipam.mode=eni, ipv6.enabled=true) is a beta feature"                    // Expected when running with IPv6 enabled in ENI IPAM mode.
	kvstoreNodesGCWarn               stringMatcher = "Preventing GC of nodes in the KVStore due the nonexistence of"           // Fixed in v1.19 and later by https://github.com/cilium/cilium/pull/41712
	kvstoreNodesGCWarn2              stringMatcher = "Received delete event for key which re-appeared within delay time"       // Fixed in v1.19 and later by https://github.com/cilium/cilium/pull/41712
	kvstoreNodesGCWarn3              stringMatcher = "Received delete event for local key. Re-creating the key in the kvstore" // Fixed in v1.19 and later by https://github.com/cilium/cilium/pull/41712

	k8sEndpointDeprecatedWarn stringMatcher = "v1 Endpoints is deprecated in v1.33+; use discovery.k8s.io/v1 EndpointSlice" // cf. https://github.com/cilium/cilium/issues/39105
	proxylibDeprecatedWarn    stringMatcher = "The support for Envoy Go Extensions (proxylib) has been deprecated"          // cf. https://github.com/cilium/cilium/issues/38224
	instanceOutOfInterfaces   stringMatcher = "Instance is out of interfaces"                                               // AWS ENI-at-capacity; benign for one node, fails if several nodes hit it. cf. https://github.com/cilium/cilium/issues/42092
	// Expected when the operator lacks the ec2:GetSecurityGroupsForVpc
	// privilege, as is the case for the default eksctl node role used by CI: the
	// fallback to DescribeSecurityGroups is a supported configuration, and the
	// warning is emitted at most once per operator process.
	getSecurityGroupsForVpcUnauthorized stringMatcher = "Not authorized to use the EC2 GetSecurityGroupsForVpc API, falling back to DescribeSecurityGroups"

	certloaderInitialLoadWarn stringMatcher = certloader.InitialLoadWarn // Expected when certificates are not yet mounted.

	// Expected when the multi-pool-skip-masquerade test deletes its pool: the operator warns about
	// the CIDRs that the nodes still hold of it, until the agents release them.
	skipMasqPoolWarning stringMatcher = skipMasqPoolName

	// Logs messages that should not be in the cilium-envoy DS logs
	envoyErrorMessage    = "[error]"
	envoyCriticalMessage = "[critical]"
)

var (
	// knownBugWireguardCollision is for a known issue: https://github.com/cilium/cilium/issues/31535.
	// In spite of this occurrence, fqdn connectivity tests still pass thus it should be ok to ignore these for a while
	// while we fix this issue.
	// TODO: Remove this after: #31535 has been fixed.
	knownIssueWireguardCollision = regexMatcher{regexp.MustCompile("Cannot forward proxied DNS lookup.*:51871.*bind: address already in use")} // from: https://github.com/cilium/cilium/issues/30901
	// This error originates from vendored client-go code and is retried by its leader election loop.
	vendoredLeaderElectionLeaseLockError = regexMatcher{regexp.MustCompile(`vendor/k8s\.io/client-go/tools/leaderelection/leaderelection\.go:\d+.*msg="Error retrieving lease lock"`)}
	// Cf. https://github.com/cilium/cilium/issues/35803
	endpointMapDeleteFailed = regexMatcher{regexp.MustCompile(`Ignoring error while deleting endpoint.*from map cilium_\w+: delete: key does not exist`)}
	// envoyTLSWarningTemplate is the legitimate warning log for negative TLS SNI test case
	// This is a template string as we need to replace %s for external target flag
	envoyTLSWarningTemplate = "cilium.tls_wrapper: Could not get server TLS context for pod.*on destination IP.*port 443 sni.*%s.*and raw socket is not allowed"
	// bgpV2alpha1ResourceDeprecation is expected when using deprecated BGP resource versions in a test, specifically when running the tests after a Cilium downgrade.
	bgpAlphaResourceDeprecation = regexMatcher{regexp.MustCompile(`cilium.io/v2alpha1 CiliumBGP\w+ is deprecated`)}
	// ccgAlphaResourceDeprecation is the same as bgpAlphaResourceDeprecation but for the CiliumCIDRGroup.
	ccgAlphaResourceDeprecation = regexMatcher{regexp.MustCompile(`cilium.io/v2alpha1 CiliumCIDRGroup is deprecated`)}
	// gobgpFailedToSend ignores GoBGPv4's "failed to send" warning, but only when the write
	// failed because the peer connection was torn down (closed connection or broken pipe);
	gobgpFailedToSend = regexMatcher{regexp.MustCompile(`osrg/gobgp/v4/pkg/server.*msg="failed to send".*(use of closed network connection|broken pipe)`)}
	// For https://github.com/cilium/cilium/issues/39370: Fixed only in cilium version >= 1.18
	linkNotFound = regexMatcher{regexp.MustCompile(`retrieving device .+\: Link not found`)}
	// This error originates from vendored client-go code, and it happens when the request is canceled, e.g., in the context of leader election.
	readingResponseBodyError = regexMatcher{regexp.MustCompile(`Unexpected error when reading response body.*(request canceled|context deadline exceeded|context canceled)`)}
	// it can happen under memory pressure if the Kernel cannot allocate a new chunk of memory at that point in time, and it is automatically retried.
	lbMapCannotAllocateMemory = regexMatcher{regexp.MustCompile(`Updating frontend failed.*update: cannot allocate memory`)}
	// Similarly to the toleration above, it can happen under memory pressure if the Kernel cannot allocate a new chunk of memory at that point in time.
	getProgInfoCannotAllocateMemory = regexMatcher{regexp.MustCompile(`retrieving BPF maps & programs usage.*get program info: cannot allocate memory`)}
)
