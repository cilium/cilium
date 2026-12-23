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
	"github.com/cilium/cilium/pkg/identity/identitymanager"
	"github.com/cilium/cilium/pkg/ipcache"
	"github.com/cilium/cilium/pkg/kvstore"
	"github.com/cilium/cilium/pkg/labels"
	"github.com/cilium/cilium/pkg/labelsfilter"
	"github.com/cilium/cilium/pkg/mac"
	"github.com/cilium/cilium/pkg/option"
	"github.com/cilium/cilium/pkg/policy"
	testidentity "github.com/cilium/cilium/pkg/testutils/identity"
	testpolicy "github.com/cilium/cilium/pkg/testutils/policy"
	"github.com/cilium/cilium/pkg/time"
	"github.com/cilium/cilium/pkg/u8proto"
)

// Operator-managed allocation can only reuse identities already in the store.
type restoreIdentityAllocator struct {
	*testidentity.MockIdentityAllocator
	operatorManaged bool
}

func (a *restoreIdentityAllocator) AllocateIdentity(ctx context.Context, lbls labels.Labels, notifyOwner bool, oldID identity.NumericIdentity) (*identity.Identity, bool, error) {
	if a.operatorManaged && a.LookupIdentity(ctx, lbls) == nil {
		return nil, false, fmt.Errorf("waiting for operator identity for %s", lbls)
	}
	return a.MockIdentityAllocator.AllocateIdentity(ctx, lbls, notifyOwner, oldID)
}

func TestRestoreIdentityNamedPorts(t *testing.T) {
	logger := hivetest.Logger(t)
	t.Cleanup(func() {
		require.NoError(t, labelsfilter.ParseLabelPrefixCfg(logger, nil, nil, ""))
	})
	oldGracePeriod := option.Config.IdentityChangeGracePeriod
	option.Config.IdentityChangeGracePeriod = 0
	t.Cleanup(func() { option.Config.IdentityChangeGracePeriod = oldGracePeriod })

	lc := &cell.DefaultLifecycle{}
	regenerator := &Regenerator{fence: regeneration.NewFence(lc, logger)}
	require.NoError(t, lc.Start(logger, t.Context()))
	t.Cleanup(func() { require.NoError(t, lc.Stop(logger, context.Background())) })

	namedPortLabels := []string{
		"gen:io.cilium.k8s.named-ports=http-service-a.TCP.8080_http-service-b.TCP.8081",
		"gen:io.cilium.k8s.named-ports-1=http-service-c.TCP.8082",
	}
	for _, mode := range []string{"operator", "agent"} {
		for _, tt := range []struct {
			name     string
			prefixes []string
			stored   []string
			want     []string
		}{
			{
				name:   "default filters",
				stored: namedPortLabels,
				want:   namedPortLabels,
			},
			{
				name:     "source-qualified allowlist",
				prefixes: []string{"k8s:app$"},
				stored:   namedPortLabels,
				want:     namedPortLabels,
			},
			{
				name:     "source-agnostic allowlist",
				prefixes: []string{"app$"},
				stored:   namedPortLabels,
				want:     namedPortLabels,
			},
			{
				name:     "exclusion-only filter",
				prefixes: []string{"!excluded-metadata$"},
				stored:   namedPortLabels,
				want:     namedPortLabels,
			},
			{
				name:     "generated-label workaround",
				prefixes: []string{"k8s:app$", `gen:io\.cilium\.k8s\.named-ports`},
				stored:   namedPortLabels,
				want:     namedPortLabels,
			},
			{
				name:     "legacy endpoint without named-port labels",
				prefixes: []string{"k8s:app$"},
			},
			{
				name:     "other sources and generated labels remain filtered",
				prefixes: []string{"k8s:app$"},
				stored: []string{
					"k8s:excluded-metadata=not-an-identity",
					"k8s:io.cilium.k8s.named-ports=not-generated",
					"container:io.cilium.k8s.named-ports-1=not-generated",
					"gen:unrelated=value",
					"gen:io.cilium.k8s.named-ports-invalid=value",
					"gen:io.cilium.k8s.named-ports-=value",
				},
			},
		} {
			t.Run(mode+"/"+tt.name, func(t *testing.T) {
				require.NoError(t, labelsfilter.ParseLabelPrefixCfg(logger, tt.prefixes, nil, ""))
				want := labels.NewLabelsFromModel(append([]string{"k8s:app=server"}, tt.want...))
				allocator := &restoreIdentityAllocator{
					MockIdentityAllocator: testidentity.NewMockIdentityAllocator(nil),
					operatorManaged:       mode == "operator",
				}
				originalID, _, err := allocator.MockIdentityAllocator.AllocateIdentity(t.Context(), want, false, identity.InvalidIdentity)
				require.NoError(t, err)

				idManager := identitymanager.NewIDManager(logger)
				ep := createEndpoint(EndpointParams{
					Logger:          logger,
					Allocator:       allocator,
					IdentityManager: idManager,
					PolicyRepo:      policy.NewPolicyRepository(logger, cmtypes.DefaultClusterInfo, nil, nil, nil, idManager, testpolicy.NewPolicyMetricsNoop()),
					KVStoreSynchronizer: ipcache.NewIPIdentitySynchronizer(
						logger, kvstore.SetupDummy(t, kvstore.DisabledBackendName),
					),
				}, nil, nil, 123, "", nil)
				ep.labels.OrchestrationIdentity = labels.NewLabelsFromModel(append([]string{"k8s:app=server"}, tt.stored...))
				ep.labels.OrchestrationInfo = labels.NewLabelsFromModel([]string{"k8s:io.kubernetes.pod.uid=ignored"})
				ep.SecurityIdentity = originalID

				// Round-trip the saved endpoint, without fetching current pod metadata.
				raw, err := json.Marshal(ep)
				require.NoError(t, err)
				require.NoError(t, json.Unmarshal(raw, ep))
				ep.aliveCancel()
				ep.aliveCtx, ep.aliveCancel = context.WithTimeout(t.Context(), 5*time.Second)
				ep.Start(ep.ID)
				t.Cleanup(ep.Stop)
				t.Cleanup(ep.controllers.RemoveAllAndWait)
				ep.state = StateRestoring

				require.NoError(t, ep.restoreIdentity(regenerator))
				require.Equal(t, originalID.ID, ep.SecurityIdentity.ID, "restoration must reuse the persisted identity")
				require.Equal(t, want, ep.SecurityIdentity.Labels)
				require.Equal(t, want, ep.labels.IdentityLabels())
				require.Contains(t, ep.labels.OrchestrationInfo, "io.kubernetes.pod.uid")
			})
		}
	}
}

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
