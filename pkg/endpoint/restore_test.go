// SPDX-License-Identifier: Apache-2.0
// Copyright Authors of Cilium

package endpoint

import (
	"context"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"sort"
	"testing"

	"github.com/cilium/hive/cell"
	"github.com/cilium/hive/hivetest"
	"github.com/stretchr/testify/require"

	cmtypes "github.com/cilium/cilium/pkg/clustermesh/types"
	"github.com/cilium/cilium/pkg/endpoint/regeneration"
	fqdnrestore "github.com/cilium/cilium/pkg/fqdn/restore"
	"github.com/cilium/cilium/pkg/identity"
	"github.com/cilium/cilium/pkg/labels"
	"github.com/cilium/cilium/pkg/labelsfilter"
	"github.com/cilium/cilium/pkg/mac"
	"github.com/cilium/cilium/pkg/option"
	"github.com/cilium/cilium/pkg/policy"
	testpolicy "github.com/cilium/cilium/pkg/testutils/policy"
	"github.com/cilium/cilium/pkg/u8proto"
)

func (s *EndpointSuite) createEndpointParams(tb testing.TB) EndpointParams {
	return createEndpointParams(tb, s.orchestrator, s.repo, s.fetcher)
}

func (s *EndpointSuite) createEndpoints(t testing.TB) ([]*Endpoint, map[uint16]*Endpoint) {
	p := s.createEndpointParams(t)
	epsWanted := []*Endpoint{
		s.endpointCreator(t, 256, identity.NumericIdentity(1256), p),
		s.endpointCreator(t, 257, identity.NumericIdentity(1257), p),
		s.endpointCreator(t, 258, identity.NumericIdentity(1258), p),
		s.endpointCreator(t, 259, identity.NumericIdentity(1259), p),
	}
	epsMap := map[uint16]*Endpoint{
		epsWanted[0].ID: epsWanted[0],
		epsWanted[1].ID: epsWanted[1],
		epsWanted[2].ID: epsWanted[2],
		epsWanted[3].ID: epsWanted[3],
	}
	return epsWanted, epsMap
}

func getStrID(id uint16) string {
	return fmt.Sprintf("%05d", id)
}

func (s *EndpointSuite) endpointCreator(t testing.TB, id uint16, secID identity.NumericIdentity, p EndpointParams) *Endpoint {
	strID := getStrID(id)
	b := make([]byte, 2)
	binary.LittleEndian.PutUint16(b, id)

	identity := &identity.Identity{
		ID: secID,
		Labels: labels.Labels{
			"foo" + strID: labels.NewLabel("foo"+strID, "", ""),
		},
	}

	model := newTestEndpointModel(int(id), StateReady)
	ep, err := NewEndpointFromChangeModel(p, nil, &FakeEndpointProxy{}, model, nil)
	require.NoError(t, err)

	ep.Start(uint16(model.ID))
	t.Cleanup(ep.Stop)

	ep.ifName = "lxc" + strID
	ep.mac = mac.MAC{0x01, 0xff, 0xf2, 0x12, b[0], b[1]}
	ep.IPv4 = netip.AddrFrom4([4]byte{0xc0, 0xa8, b[0], b[1]})
	ep.IPv6 = netip.AddrFrom16([16]byte{0xbe, 0xef, 0xbe, 0xef, 0xbe, 0xef, 0xbe, 0xef, 0xaa, 0xaa, 0xaa, 0xaa, 0x00, 0x00, b[0], b[1]})
	ep.ifIndex = 1
	ep.nodeMAC = mac.MAC{0x02, 0xff, 0xf2, 0x12, 0x0, 0x0}
	ep.SecurityIdentity = identity
	ep.labels = labels.NewOpLabels()
	ep.NetNsCookie = 1234
	return ep
}

func TestReadEPsFromDirNames(t *testing.T) {
	logger := hivetest.Logger(t)
	s := setupEndpointSuite(t)
	epsWanted, _ := s.createEndpoints(t)
	tmpDir := t.TempDir()

	const unsupportedTestOption = "unsupported-test-only-option-xyz"

	cwd, err := os.Getwd()
	require.NoError(t, err)
	defer func() {
		os.Chdir(cwd)
	}()
	os.Chdir(tmpDir)
	require.NoError(t, err)
	epsNames := []string{}
	for _, ep := range epsWanted {
		require.NotNil(t, ep)

		fullDirName := filepath.Join(tmpDir, ep.DirectoryPath())
		err := os.MkdirAll(fullDirName, 0o777)
		require.NoError(t, err)

		// Add an unsupported option and see that it is removed on "restart"
		ep.Options.SetValidated(unsupportedTestOption, option.OptionEnabled)

		err = ep.writeEndpointState(fullDirName)
		require.NoError(t, err)

		// Remove unsupported option so that equality check works after restore
		ep.Options.Delete(unsupportedTestOption)

		switch ep.ID {
		case 256, 257:
			failedDir := filepath.Join(tmpDir, ep.FailedDirectoryPath())
			err := os.Rename(fullDirName, failedDir)
			require.NoError(t, err)
			epsNames = append(epsNames, ep.FailedDirectoryPath())

			// create one failed and the other non failed directory for ep 256.
			if ep.ID == 256 {
				// Change endpoint a little bit so we know which endpoint is in
				// "256_next_fail" and with one is in the "256" directory.
				ep.nodeMAC = mac.MAC{0x02, 0xff, 0xf2, 0x12, 0xc1, 0xc1}
				err = ep.writeEndpointState(failedDir)
				require.NoError(t, err)
			}
		default:
			epsNames = append(epsNames, ep.DirectoryPath())
		}
	}
	eps, _ := ReadEPsFromDirNames(context.TODO(), logger, &fakeParser{p: s.createEndpointParams(t)}, tmpDir, epsNames)
	require.Len(t, eps, len(epsWanted))

	sort.Slice(epsWanted, func(i, j int) bool { return epsWanted[i].ID < epsWanted[j].ID })
	restoredEPs := make([]*Endpoint, 0, len(eps))
	for _, ep := range eps {
		restoredEPs = append(restoredEPs, ep)
	}
	sort.Slice(restoredEPs, func(i, j int) bool { return restoredEPs[i].ID < restoredEPs[j].ID })

	require.Len(t, restoredEPs, len(epsWanted))
	for i, restoredEP := range restoredEPs {
		// We probably shouldn't modify these, but the status will
		// naturally differ between the wanted endpoint and the version
		// that's restored, because the restored version has log
		// messages relating to the restore.
		restoredEP.status = nil
		wanted := epsWanted[i]
		wanted.status = nil
		require.Equal(t, wanted.String(), restoredEP.String())
	}
}

func TestReadEPsFromDirNamesWithRestoreFailure(t *testing.T) {
	logger := hivetest.Logger(t)
	s := setupEndpointSuite(t)

	eps, _ := s.createEndpoints(t)
	ep := eps[0]
	require.NotNil(t, ep)
	tmpDir := t.TempDir()

	cwd, err := os.Getwd()
	require.NoError(t, err)
	defer func() {
		os.Chdir(cwd)
	}()
	os.Chdir(tmpDir)
	require.NoError(t, err)

	fullDirName := filepath.Join(tmpDir, ep.DirectoryPath())
	err = os.MkdirAll(fullDirName, 0o777)
	require.NoError(t, err)

	err = ep.writeEndpointState(fullDirName)
	require.NoError(t, err)

	nextDir := filepath.Join(tmpDir, ep.NextDirectoryPath())
	err = os.MkdirAll(nextDir, 0o777)
	require.NoError(t, err)

	// Change endpoint a little bit so we know which endpoint is in
	// "${EPID}_next" and with one is in the "${EPID}" directory.
	tmpNodeMAC := ep.nodeMAC
	ep.nodeMAC = mac.MAC{0x02, 0xff, 0xf2, 0x12, 0xc1, 0xc1}
	err = ep.writeEndpointState(nextDir)
	require.NoError(t, err)
	ep.nodeMAC = tmpNodeMAC

	epNames := []string{
		ep.DirectoryPath(), ep.NextDirectoryPath(),
	}

	epResult, _ := ReadEPsFromDirNames(context.TODO(), logger, &fakeParser{p: s.createEndpointParams(t)}, tmpDir, epNames)
	require.Len(t, epResult, 1)

	restoredEP := epResult[ep.ID]
	require.Equal(t, ep.String(), restoredEP.String())

	// Check that the directory for failed restore was removed.
	fileExists := func(fileName string) bool {
		_, err := os.Stat(fileName)
		if err == nil {
			return true
		}
		if !os.IsNotExist(err) {
			require.Error(t, err)
		}
		return false
	}
	require.False(t, fileExists(nextDir))
	require.True(t, fileExists(fullDirName))
}

func BenchmarkReadEPsFromDirNames(b *testing.B) {
	logger := hivetest.Logger(b)
	s := setupEndpointSuite(b)

	// For this benchmark, the real linux datapath is necessary to properly
	// serialize config files to disk and benchmark the restore.

	epsWanted, _ := s.createEndpoints(b)
	tmpDir := b.TempDir()

	cwd, err := os.Getwd()
	require.NoError(b, err)
	defer func() {
		os.Chdir(cwd)
	}()
	os.Chdir(tmpDir)
	require.NoError(b, err)
	epsNames := []string{}
	for _, ep := range epsWanted {
		require.NotNil(b, ep)

		fullDirName := filepath.Join(tmpDir, ep.DirectoryPath())
		err := os.MkdirAll(fullDirName, 0o777)
		require.NoError(b, err)

		err = ep.writeEndpointState(fullDirName)
		require.NoError(b, err)

		epsNames = append(epsNames, ep.DirectoryPath())
	}

	for b.Loop() {
		eps, _ := ReadEPsFromDirNames(context.TODO(), logger, &fakeParser{p: s.createEndpointParams(b)}, tmpDir, epsNames)
		require.Len(b, eps, len(epsWanted))
	}
}

func TestSerializableEndpointUnmarshalDNSRulesV2(t *testing.T) {
	v1Rules := fqdnrestore.DNSRules{
		fqdnrestore.PortProto(5353): {},
	}
	v2Rules := fqdnrestore.DNSRules{
		fqdnrestore.MakeV2PortProto(53, u8proto.UDP): {},
	}

	raw, err := json.Marshal(map[string]any{
		"DNSRules":   v1Rules,
		"DNSRulesV2": v2Rules,
	})
	require.NoError(t, err)

	var restored serializableEndpoint
	require.NoError(t, json.Unmarshal(raw, &restored))
	require.Equal(t, v1Rules, restored.DNSRulesUnused)
	require.Equal(t, v2Rules, restored.DNSRules)

	ep := &Endpoint{}
	ep.fromSerializedEndpoint(&restored)
	require.Equal(t, v2Rules, ep.DNSRules)
}

func TestPartitionEPDirNamesByRestoreStatus(t *testing.T) {
	setupEndpointSuite(t)

	eptsDirNames := []string{
		"4", "12", "12_next", "3_next", "5_next_fail", "5",
	}
	completeWanted := []string{
		"12", "3_next", "4", "5",
	}
	incompleteWanted := []string{
		"12_next", "5_next_fail",
	}

	complete, incomplete := partitionEPDirNamesByRestoreStatus(eptsDirNames)

	slices.Sort(complete)
	slices.Sort(completeWanted)
	slices.Sort(incomplete)
	slices.Sort(incompleteWanted)
	require.Equal(t, completeWanted, complete)
	require.Equal(t, incompleteWanted, incomplete)
}

type fakeParser struct {
	p EndpointParams
}

func (f *fakeParser) ParseEndpoint(epJSON []byte) (*Endpoint, error) {
	return ParseEndpoint(f.p, nil, nil, epJSON, nil)
}

var _ EndpointParser = &fakeParser{}

// TestRestoreIdentityHostLabelsChangedDuringWait checks that restoreIdentity()
// does not revert host endpoint labels that change while it waits for the
// regeneration fence with the endpoint unlocked.
func TestRestoreIdentityHostLabelsChangedDuringWait(t *testing.T) {
	logger := hivetest.Logger(t)
	require.NoError(t, labelsfilter.ParseLabelPrefixCfg(logger, nil, nil, ""))

	restored := labels.NewFrom(labels.LabelHost)
	restored.MergeLabels(labels.Map2Labels(map[string]string{"role": "worker"}, labels.LabelSourceK8s))
	current := labels.NewFrom(labels.LabelHost)
	current.MergeLabels(labels.Map2Labels(map[string]string{"role": "control-plane"}, labels.LabelSourceK8s))

	for _, tt := range []struct {
		name         string
		changeLabels func(ctx context.Context, ep *Endpoint)
	}{
		{
			// A newer identity resolution sets the identity during the wait,
			// e.g. InitHostEndpointLabels() at agent start.
			name: "resolved",
			changeLabels: func(ctx context.Context, ep *Endpoint) {
				ep.UpdateLabels(ctx, labels.LabelSourceAny, current, nil, true)
			},
		},
		{
			// The labels changed, but the newer resolution has not set the
			// identity yet.
			name: "in flight",
			changeLabels: func(_ context.Context, ep *Endpoint) {
				ep.unconditionalLock()
				ep.replaceIdentityLabels(labels.LabelSourceAny, current)
				ep.unlock()
			},
		},
	} {
		t.Run(tt.name, func(t *testing.T) {
			do := &DummyOwner{repo: policy.NewPolicyRepository(logger, cmtypes.DefaultClusterInfo, nil, nil, nil, nil, testpolicy.NewPolicyMetricsNoop())}
			p := createEndpointParams(t, nil, do.repo, do.fetcher)
			model := newTestEndpointModel(1, StateRestoring)
			ep, err := NewEndpointFromChangeModel(p, nil, nil, model, nil)
			require.NoError(t, err)
			ep.isHost = true
			ep.replaceIdentityLabels(labels.LabelSourceAny, restored)
			ep.SecurityIdentity = identity.NewIdentity(identity.ReservedIdentityHost, restored)
			ep.Start(uint16(model.ID))
			t.Cleanup(ep.Stop)

			// The fence runs its wait functions inside restoreIdentity(), after
			// it has read the restored labels and unlocked the endpoint.
			lc := &cell.DefaultLifecycle{}
			fence := regeneration.NewFence(lc, logger)
			fence.Add("change-labels", func(ctx context.Context) error {
				tt.changeLabels(ctx, ep)
				return nil
			})
			require.NoError(t, lc.Start(logger, t.Context()))
			t.Cleanup(func() { require.NoError(t, lc.Stop(logger, context.Background())) })

			require.NoError(t, ep.restoreIdentity(&Regenerator{logger: logger, fence: fence}))
			ep.unconditionalRLock()
			defer ep.runlock()
			require.True(t, ep.SecurityIdentity.Labels.Equals(current), "security identity labels: %s", ep.SecurityIdentity.Labels)
			require.True(t, ep.labels.IdentityLabels().Equals(current), "identity labels: %s", ep.labels.IdentityLabels())
		})
	}
}
