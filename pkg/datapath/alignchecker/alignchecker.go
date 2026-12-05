// SPDX-License-Identifier: Apache-2.0
// Copyright Authors of Cilium

package alignchecker

import (
	"fmt"
	"io"

	ciliumbpf "github.com/cilium/cilium/bpf"
	check "github.com/cilium/cilium/pkg/alignchecker"
	"github.com/cilium/cilium/pkg/bpf"
	lbmap "github.com/cilium/cilium/pkg/loadbalancer/maps"
	"github.com/cilium/cilium/pkg/maps/bwmap"
	"github.com/cilium/cilium/pkg/maps/ctmap"
	"github.com/cilium/cilium/pkg/maps/egressmap"
	"github.com/cilium/cilium/pkg/maps/eventsmap"
	"github.com/cilium/cilium/pkg/maps/fragmap"
	ipcachemap "github.com/cilium/cilium/pkg/maps/ipcache"
	"github.com/cilium/cilium/pkg/maps/ipmasq"
	"github.com/cilium/cilium/pkg/maps/lxcmap"
	"github.com/cilium/cilium/pkg/maps/metricsmap"
	"github.com/cilium/cilium/pkg/maps/neighborsmap"
	"github.com/cilium/cilium/pkg/maps/netdev"
	"github.com/cilium/cilium/pkg/maps/policymap"
	"github.com/cilium/cilium/pkg/maps/ratelimitmap"
	"github.com/cilium/cilium/pkg/maps/signalmap"
	"github.com/cilium/cilium/pkg/maps/srv6map"
	"github.com/cilium/cilium/pkg/maps/vtep"
	"github.com/cilium/cilium/pkg/monitor"
)

var (
	toCheck = map[string][]any{
		"ipv4_ct_tuple":        {ctmap.CtKey4Global{}},
		"ipv6_ct_tuple":        {ctmap.CtKey6Global{}},
		"ct_entry":             {ctmap.CtEntry{}},
		"ipcache_key":          {ipcachemap.Key{}},
		"remote_endpoint_info": {ipcachemap.RemoteEndpointInfo{}},
		"lb4_key":              {lbmap.Service4Key{}},
		"lb4_backend":          {lbmap.Backend4ValueV3{}},
		"lb4_service":          {lbmap.Service4Value{}},
		"lb6_key":              {lbmap.Service6Key{}},
		"lb6_backend":          {lbmap.Backend6ValueV3{}},
		"lb6_service":          {lbmap.Service6Value{}},
		"endpoint_info":        {lxcmap.EndpointInfo{}},
		"metrics_key":          {metricsmap.Key{}},
		"metrics_value":        {metricsmap.Value{}},
		"policy_key":           {policymap.PolicyKey{}},
		"policy_entry":         {policymap.PolicyEntry{}},
		"ipv4_revnat_tuple":    {lbmap.SockRevNat4Key{}},
		"ipv4_revnat_entry":    {lbmap.SockRevNat4Value{}},
		"ipv6_revnat_tuple":    {lbmap.SockRevNat6Key{}},
		"ipv6_revnat_entry":    {lbmap.SockRevNat6Value{}},
		"v6addr": {
			neighborsmap.Key6{},
			srv6map.PolicyValue{},
			srv6map.SIDKey{},
		},
		"macaddr":           {neighborsmap.Value{}},
		"ipv4_frag_id":      {fragmap.FragmentKey4{}},
		"ipv4_frag_l4ports": {fragmap.FragmentValue4{}},
		"ipv6_frag_id":      {fragmap.FragmentKey6{}},
		"ipv6_frag_l4ports": {fragmap.FragmentValue6{}},
		// TODO: alignchecker does not support nested structs yet.
		// "ipv4_nat_entry":    {nat.NatEntry4{}},
		// "ipv6_nat_entry":    {nat.NatEntry6{}},
		"endpoint_key":              {bpf.EndpointKey{}},
		"lb4_affinity_key":          {lbmap.Affinity4Key{}},
		"lb6_affinity_key":          {lbmap.Affinity6Key{}},
		"lb_affinity_match":         {lbmap.AffinityMatchKey{}},
		"lb_affinity_val":           {lbmap.AffinityValue{}},
		"lb4_src_range_key":         {lbmap.SourceRangeKey4{}},
		"lb6_src_range_key":         {lbmap.SourceRangeKey6{}},
		"edt_id":                    {bwmap.EdtId{}},
		"edt_info":                  {bwmap.EdtInfo{}},
		"egress_gw_policy_key":      {egressmap.EgressPolicyKey4{}},
		"egress_gw_policy_entry_v2": {egressmap.EgressPolicyVal4V2{}},
		"egress_gw_policy_key6":     {egressmap.EgressPolicyKey6{}},
		"egress_gw_policy_entry6":   {egressmap.EgressPolicyVal6{}},
		"srv6_vrf_key4":             {srv6map.VRFKey4{}},
		"srv6_vrf_key6":             {srv6map.VRFKey6{}},
		"srv6_policy_key4":          {srv6map.PolicyKey4{}},
		"srv6_policy_key6":          {srv6map.PolicyKey6{}},
		"vtep_key":                  {vtep.Key{}},
		"vtep_value":                {vtep.VtepEndpointInfo{}},
		"skip_lb4_key":              {lbmap.SkipLB4Key{}},
		"skip_lb6_key":              {lbmap.SkipLB6Key{}},
		"ratelimit_key":             {ratelimitmap.Key{}},
		"ratelimit_value":           {ratelimitmap.Value{}},
		"ratelimit_metrics_key":     {ratelimitmap.MetricsKey{}},
		"ratelimit_metrics_value":   {ratelimitmap.MetricsValue{}},
		"trace_notify":              {monitor.TraceNotify{}},
		"drop_notify":               {monitor.DropNotify{}},
		"debug_msg":                 {monitor.DebugMsg{}},
		"debug_capture_msg":         {monitor.DebugCapture{}},
		"policy_verdict_notify":     {monitor.PolicyVerdictNotify{}},
		"trace_sock_notify":         {monitor.TraceSockNotify{}},
		"device_state":              {netdev.DeviceState{}},
		"lpm_v4_key":                {ipmasq.Key4{}},
		"lpm_v6_key":                {ipmasq.Key6{}},
	}
	toCheckSizes = map[string][]any{
		"__u16": {
			lbmap.RevNat4Key{},
			lbmap.RevNat6Key{},
		},
		"__u32": {
			lbmap.Backend4KeyV3{},
			lbmap.Backend6KeyV3{},
			signalmap.Key{},
			signalmap.Value{},
			eventsmap.Key{},
			eventsmap.Value{},
			policymap.CallKey{},
			policymap.CallValue{},
			srv6map.VRFValue{},
			srv6map.SIDValue{},
		},
		"__be32": {neighborsmap.Key4{}},
	}
)

// CheckStructAlignments checks whether size and offsets of the C and Go
// structs for the datapath match.
//
// C struct layout is extracted from the BTF info of the given ELF object,
// which is read from the BPF objects embedded in the binary.
//
// To find a matching C struct field, a Go field has to be tagged with
// `align:"field_name_in_c_struct". In the case of unnamed union field, such
// union fields can be referred with special tags - `align:"$union0"`,
// `align:"$union1"`, etc.
func CheckStructAlignments(name string) error {
	f, err := ciliumbpf.Collections.Open(name)
	if err != nil {
		return fmt.Errorf("cannot open embedded BPF object %s: %w", name, err)
	}
	defer f.Close()

	obj, ok := f.(io.ReaderAt)
	if !ok {
		return fmt.Errorf("embedded BPF object %s does not support random access", name)
	}

	// Validate alignments of C and Go equivalent structs
	if err := check.CheckStructAlignments(obj, toCheck, true); err != nil {
		return fmt.Errorf("%s: %w", name, err)
	}
	if err := check.CheckStructAlignments(obj, toCheckSizes, false); err != nil {
		return fmt.Errorf("%s: %w", name, err)
	}
	return nil
}
