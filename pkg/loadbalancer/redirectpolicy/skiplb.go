// SPDX-License-Identifier: Apache-2.0
// Copyright Authors of Cilium

package redirectpolicy

import (
	"context"
	"errors"
	"fmt"
	"iter"
	"log/slog"
	"net/netip"
	"os"
	"slices"
	"sort"
	"strconv"
	"strings"

	"github.com/cilium/hive"
	"github.com/cilium/hive/cell"
	"github.com/cilium/hive/job"
	"github.com/cilium/hive/script"
	"github.com/cilium/statedb"
	"github.com/cilium/statedb/index"
	"github.com/cilium/statedb/reconciler"
	"k8s.io/apimachinery/pkg/util/duration"
	"k8s.io/apimachinery/pkg/util/sets"

	"github.com/cilium/cilium/pkg/bpf"
	"github.com/cilium/cilium/pkg/ebpf"
	"github.com/cilium/cilium/pkg/endpoint"
	"github.com/cilium/cilium/pkg/endpointmanager"
	"github.com/cilium/cilium/pkg/endpointstate"
	"github.com/cilium/cilium/pkg/loadbalancer"
	lbmaps "github.com/cilium/cilium/pkg/loadbalancer/maps"
	"github.com/cilium/cilium/pkg/loadbalancer/reflectors"
	mapregistry "github.com/cilium/cilium/pkg/maps/registry"
	"github.com/cilium/cilium/pkg/promise"
	"github.com/cilium/cilium/pkg/time"
)

type skiplbParams struct {
	cell.In

	Log                *slog.Logger
	Config             Config
	DB                 *statedb.DB
	Lifecycle          cell.Lifecycle
	DesiredSkipLB      statedb.RWTable[*desiredSkipLB]
	Map                lbmaps.SkipLBMap
	EM                 endpointmanager.EndpointManager         `optional:"true"`
	RestorerPromise    promise.Promise[endpointstate.Restorer] `optional:"true"`
	NetNSCookieSupport reflectors.HaveNetNSCookieSupport
}

func registerSkipLBReconciler(p skiplbParams, rp reconciler.Params) {
	if !p.Config.IsEnabled() {
		return
	}

	// Register endpoint subscriber. In tests the cookies are inserted directly
	// to the table.
	if p.EM != nil {
		sub := &skiplbEndpointSubscriber{
			db:                 p.DB,
			desiredSkipLB:      p.DesiredSkipLB,
			netnsCookieSupport: p.NetNSCookieSupport,
		}
		// Subscribe during cell registration so no restored endpoint event is
		// missed if endpoint restoration starts before this cell's OnStart hook.
		p.EM.Subscribe(sub)
		p.Lifecycle.Append(cell.Hook{
			OnStop: func(cell.HookContext) error {
				p.EM.Unsubscribe(sub)
				return nil
			},
		})

		if p.RestorerPromise != nil {
			wtxn := p.DB.WriteTxn(p.DesiredSkipLB)
			restoreInit := p.DesiredSkipLB.RegisterInitializer(wtxn, "skiplb-endpoint-restore")
			wtxn.Commit()

			rp.JobGroup.Add(job.OneShot("wait-endpoint-restore", func(ctx context.Context, _ cell.Health) error {
				if p.NetNSCookieSupport() {
					restorer, err := p.RestorerPromise.Await(ctx)
					if err != nil {
						return fmt.Errorf("wait for endpoint restorer: %w", err)
					}
					if err := restorer.WaitForEndpointRestoreWithoutRegeneration(ctx); err != nil {
						return fmt.Errorf("wait for endpoint restoration: %w", err)
					}
				}
				wtxn := p.DB.WriteTxn(p.DesiredSkipLB)
				restoreInit(wtxn)
				wtxn.Commit()
				return nil
			}))
		}
	}

	// Register reconciler for the SkipLBMap
	reconciler.Register(
		rp,
		p.DesiredSkipLB,
		(*desiredSkipLB).clone,
		func(dsl *desiredSkipLB, s reconciler.Status) *desiredSkipLB {
			dsl.Status = s
			return dsl
		},
		func(dsl *desiredSkipLB) reconciler.Status {
			return dsl.Status
		},
		&skiplbOps{p.Map},
		nil,
	)
}

func hasSkipRedirects(redirects map[loadbalancer.ServiceName][]loadbalancer.L3n4Addr) bool {
	for _, addrs := range redirects {
		if len(addrs) > 0 {
			return true
		}
	}
	return false
}

func skipRedirectsEqual(a, b map[loadbalancer.ServiceName][]loadbalancer.L3n4Addr) bool {
	if len(a) != len(b) {
		return false
	}
	for k, addrA := range a {
		addrB, ok := b[k]
		if !ok {
			return false
		}
		if !slices.Equal(addrA, addrB) {
			return false
		}
	}
	return true
}

type reconciledSkipLBEntry struct {
	cookie uint64
	addr   loadbalancer.L3n4Addr
}

type desiredSkipLB struct {
	PodNamespacedName        string
	LRPID                    loadbalancer.ServiceName
	SkipRedirectForFrontends map[loadbalancer.ServiceName][]loadbalancer.L3n4Addr
	reconciledEntries        sets.Set[reconciledSkipLBEntry]
	NetnsCookie              *uint64
	Status                   reconciler.Status
}

func (dsl *desiredSkipLB) setPendingOrUnset() {
	if dsl.NetnsCookie != nil {
		dsl.Status = reconciler.StatusPending()
	} else {
		dsl.Status = reconciler.Status{}
	}
}

func newDesiredSkipLB(lrpID loadbalancer.ServiceName, pod string) *desiredSkipLB {
	return &desiredSkipLB{
		PodNamespacedName:        pod,
		LRPID:                    lrpID,
		SkipRedirectForFrontends: map[loadbalancer.ServiceName][]loadbalancer.L3n4Addr{},
	}
}

func (dsl *desiredSkipLB) TableHeader() []string {
	return []string{
		"Pod",
		"LocalRedirectPolicy",
		"SkipRedirects",
		"NetnsCookie",
		"Status",
		"Since",
	}
}

func (dsl *desiredSkipLB) TableRow() []string {
	cookie := "<unset>"
	if dsl.NetnsCookie != nil {
		cookie = strconv.FormatUint(*dsl.NetnsCookie, 10)
	}
	var skipRedirects []string
	for _, addrs := range dsl.SkipRedirectForFrontends {
		for _, addr := range addrs {
			skipRedirects = append(skipRedirects, addr.StringWithProtocol())
		}
	}
	sort.Strings(skipRedirects)

	return []string{
		dsl.PodNamespacedName,
		dsl.LRPID.String(),
		strings.Join(skipRedirects, ", "),
		cookie,
		dsl.Status.Kind.String(),
		duration.HumanDuration(time.Since(dsl.Status.UpdatedAt)),
	}
}

func (dsl *desiredSkipLB) clone() *desiredSkipLB {
	copy := *dsl
	return &copy
}

var (
	desiredSkipLBPodIndex = statedb.Index[*desiredSkipLB, string]{
		Name: "pod-name",
		FromObject: func(obj *desiredSkipLB) index.KeySet {
			return index.NewKeySet(index.String(obj.PodNamespacedName))
		},
		FromKey:    index.String,
		FromString: index.FromString,
		Unique:     true,
	}
	desiredSkipLBLRPIndex = statedb.Index[*desiredSkipLB, loadbalancer.ServiceName]{
		Name: "lrp-id",
		FromObject: func(obj *desiredSkipLB) index.KeySet {
			return index.NewKeySet(index.String(obj.LRPID.String()))
		},
		FromKey:    index.Stringer[loadbalancer.ServiceName],
		FromString: index.FromString,
		Unique:     false,
	}
)

func newDesiredSkipLBTable(db *statedb.DB) (statedb.RWTable[*desiredSkipLB], error) {
	return statedb.NewTable(
		db,
		"desired-skiplbmap",
		desiredSkipLBPodIndex,
		desiredSkipLBLRPIndex,
	)
}

type skiplbOps struct {
	m lbmaps.SkipLBMap
}

func (ops *skiplbOps) deleteEntry(entry reconciledSkipLBEntry) error {
	var deleteErr error
	if entry.addr.IsIPv6() {
		deleteErr = ops.m.DeleteLB6(&lbmaps.SkipLB6Key{
			NetnsCookie: entry.cookie,
			Address:     entry.addr.Addr().As16(),
			Port:        entry.addr.Port(),
		})
	} else {
		deleteErr = ops.m.DeleteLB4(&lbmaps.SkipLB4Key{
			NetnsCookie: entry.cookie,
			Address:     entry.addr.Addr().As4(),
			Port:        entry.addr.Port(),
		})
	}
	if errors.Is(deleteErr, ebpf.ErrKeyNotExist) {
		return nil
	}
	return deleteErr
}

// Delete implements reconciler.Operations.
func (ops *skiplbOps) Delete(ctx context.Context, txn statedb.ReadTxn, _ statedb.Revision, d *desiredSkipLB) (err error) {
	for entry := range d.reconciledEntries {
		if deleteErr := ops.deleteEntry(entry); deleteErr != nil {
			err = errors.Join(err, deleteErr)
		}
	}

	return
}

// Prune implements reconciler.Operations.
func (ops *skiplbOps) Prune(ctx context.Context, txn statedb.ReadTxn, objs iter.Seq2[*desiredSkipLB, statedb.Revision]) (err error) {
	// Collect the known netns cookies of all existing endpoints.
	known := sets.New[uint64]()
	for d := range objs {
		if d.NetnsCookie != nil {
			known.Insert(*d.NetnsCookie)
		}
	}
	// Remove SkipLB entries that have unknown cookies.
	for key := range ops.m.AllLB4() {
		if !known.Has(key.NetnsCookie) {
			if deleteErr := ops.m.DeleteLB4(key); deleteErr != nil {
				err = errors.Join(err, deleteErr)
			}
		}
	}
	for key := range ops.m.AllLB6() {
		if !known.Has(key.NetnsCookie) {
			if deleteErr := ops.m.DeleteLB6(key); deleteErr != nil {
				err = errors.Join(err, deleteErr)
			}
		}
	}
	return
}

// Update implements reconciler.Operations.
func (ops *skiplbOps) Update(ctx context.Context, txn statedb.ReadTxn, _ statedb.Revision, d *desiredSkipLB) (err error) {
	if d.NetnsCookie == nil {
		return nil
	}

	cookie := *d.NetnsCookie
	desiredEntries := sets.New[reconciledSkipLBEntry]()
	reconciled := sets.New[reconciledSkipLBEntry]()
	for _, addrs := range d.SkipRedirectForFrontends {
		for _, addr := range addrs {
			entry := reconciledSkipLBEntry{cookie: cookie, addr: addr}
			desiredEntries.Insert(entry)
			var addErr error
			if addr.IsIPv6() {
				addErr = ops.m.AddLB6(cookie, addr.Addr(), addr.Port())
			} else {
				addErr = ops.m.AddLB4(cookie, addr.Addr(), addr.Port())
			}
			if addErr != nil {
				err = errors.Join(err, addErr)
			}
			if addErr == nil || d.reconciledEntries.Has(entry) {
				reconciled.Insert(entry)
			}
		}
	}

	// Remove orphans (including entries reconciled under an older cookie).
	for entry := range d.reconciledEntries.Difference(desiredEntries) {
		if deleteErr := ops.deleteEntry(entry); deleteErr != nil {
			err = errors.Join(err, deleteErr)
			// Retain failed deletes so the next retry attempts cleanup again.
			reconciled.Insert(entry)
		}
	}

	d.reconciledEntries = reconciled

	return
}

var _ reconciler.Operations[*desiredSkipLB] = &skiplbOps{}

// skiplbEndpointSubscriber adds the netnsCookie information into the Table[desiredSkipLB]
// table.
type skiplbEndpointSubscriber struct {
	db                 *statedb.DB
	desiredSkipLB      statedb.RWTable[*desiredSkipLB]
	netnsCookieSupport reflectors.HaveNetNSCookieSupport
}

var _ endpointmanager.Subscriber = &skiplbEndpointSubscriber{}

// EndpointCreated implements endpointmanager.Subscriber.
func (sub *skiplbEndpointSubscriber) EndpointCreated(ep *endpoint.Endpoint) {
	if sub.netnsCookieSupport != nil && !sub.netnsCookieSupport() {
		return
	}
	if !ep.K8sNamespaceAndPodNameIsSet() || ep.NetNsCookie == 0 {
		return
	}

	cookie := ep.NetNsCookie
	podName := ep.GetK8sNamespaceAndPodName()

	wtxn := sub.db.WriteTxn(sub.desiredSkipLB)
	defer wtxn.Abort()

	var dsl *desiredSkipLB
	if old, _, found := sub.desiredSkipLB.Get(wtxn, desiredSkipLBPodIndex.Query(podName)); found {
		hasRedirects := hasSkipRedirects(old.SkipRedirectForFrontends) || len(old.reconciledEntries) > 0
		if old.NetnsCookie != nil && *old.NetnsCookie == cookie && (!hasRedirects || old.Status.Kind != reconciler.StatusKindUnset) {
			return
		}
		dsl = old.clone()
		if hasRedirects {
			dsl.Status = reconciler.StatusPending()
		} else {
			dsl.Status = reconciler.Status{}
		}
	} else {
		dsl = newDesiredSkipLB(loadbalancer.ServiceName{}, podName)
	}
	dsl.NetnsCookie = &cookie
	sub.desiredSkipLB.Insert(wtxn, dsl)
	wtxn.Commit()
}

// EndpointDeleted implements endpointmanager.Subscriber.
func (sub *skiplbEndpointSubscriber) EndpointDeleted(ep *endpoint.Endpoint, conf endpoint.DeleteConfig) {
	if sub.netnsCookieSupport != nil && !sub.netnsCookieSupport() {
		return
	}
	if !ep.K8sNamespaceAndPodNameIsSet() {
		return
	}

	podName := ep.GetK8sNamespaceAndPodName()
	wtxn := sub.db.WriteTxn(sub.desiredSkipLB)
	defer wtxn.Abort()

	old, _, found := sub.desiredSkipLB.Get(wtxn, desiredSkipLBPodIndex.Query(podName))
	if !found {
		return
	}
	// Guard against stale deletes from a replaced endpoint (either during
	// restore cleanup or pod recreation with the same namespace/name).
	if old.NetnsCookie != nil && *old.NetnsCookie != ep.NetNsCookie {
		return
	}
	sub.desiredSkipLB.Delete(wtxn, old)
	wtxn.Commit()
}

// EndpointRestored implements endpointmanager.Subscriber.
func (sub *skiplbEndpointSubscriber) EndpointRestored(ep *endpoint.Endpoint) {
	sub.EndpointCreated(ep)
}

// TestSkipLBMap is a SkipLBMap that the test suite can provide to override the
// map implementation.
type TestSkipLBMap lbmaps.SkipLBMap

type skiplbmapParams struct {
	cell.In

	TestSkipLBMap      TestSkipLBMap `optional:"true"`
	Lifecycle          cell.Lifecycle
	NetNSCookieSupport reflectors.HaveNetNSCookieSupport
	MapRegistry        *mapregistry.MapRegistry
}

func newSkipLBMap(p skiplbmapParams) (out bpf.MapOut[lbmaps.SkipLBMap]) {
	if p.TestSkipLBMap != nil {
		m := lbmaps.SkipLBMap(p.TestSkipLBMap)
		out = bpf.NewMapOut(m)
		return
	}

	if os.Getuid() != 0 {
		return
	}

	out = bpf.NewMapOut(lbmaps.NewSkipLBMap(p.Lifecycle, p.MapRegistry))
	return
}

func newSkipLBMapCommand(m lbmaps.SkipLBMap) hive.ScriptCmdsOut {
	if m == nil {
		return hive.NewScriptCmds(nil)
	}
	return hive.NewScriptCmds(map[string]script.Cmd{
		"skiplbmap": script.Command(
			script.CmdUsage{
				Summary: "Dump the SkipLBMap to file",
				Args:    "file",
			},
			func(s *script.State, args ...string) (script.WaitFunc, error) {
				if len(args) != 1 {
					return nil, fmt.Errorf("%w: output file needed", script.ErrUsage)
				}
				file, err := os.OpenFile(s.Path(args[0]), os.O_WRONLY|os.O_CREATE|os.O_TRUNC, 0644)
				if err != nil {
					return nil, err
				}
				defer file.Close()
				var out []string

				for key := range m.AllLB4() {
					addr := netip.AddrFrom4(key.Address)
					out = append(out, fmt.Sprintf("COOKIE=%d IP=%s PORT=%d\n",
						key.NetnsCookie,
						addr,
						key.Port,
					))
				}
				for key := range m.AllLB6() {
					addr := netip.AddrFrom16(key.Address)
					out = append(out, fmt.Sprintf("COOKIE=%d IP=%s PORT=%d\n",
						key.NetnsCookie,
						addr,
						key.Port,
					))
				}

				// Sort since the iteration order of lock.Map is undeterministic.
				sort.Strings(out)
				for _, line := range out {
					fmt.Fprint(file, line)
				}

				return nil, nil
			},
		),
	})
}
