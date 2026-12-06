// SPDX-License-Identifier: Apache-2.0
// Copyright Authors of Cilium

package iptables

import (
	"errors"
	"fmt"
	"net"
	"net/netip"
	"strings"
	"testing"

	"github.com/cilium/hive/hivetest"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/cilium/cilium/pkg/datapath/linux/linux_defaults"
	"github.com/vishvananda/netlink"
	"sigs.k8s.io/iptables-wrappers/pkg/xtables"

	"github.com/cilium/cilium/pkg/loadbalancer"
	wgTypes "github.com/cilium/cilium/pkg/wireguard/types"
)

type expectation struct {
	args string
	out  []byte
	err  error
}

type mockIptables struct {
	t            *testing.T
	prog         string
	ipset        string
	expectations []expectation
	index        int
	mode         xtables.Mode
}

func (ipt *mockIptables) getProg() string {
	return ipt.prog
}

func (ipt *mockIptables) getIpset() string {
	return ipt.ipset
}

func (ipt *mockIptables) getMode() xtables.Mode {
	return ipt.mode
}

func (ipt *mockIptables) runProgOutput(args []string) (out string, err error) {
	a := strings.Join(args, " ")
	i := ipt.index
	ipt.index++

	if len(ipt.expectations) < ipt.index {
		ipt.t.Errorf("%d: Unexpected %s %s", i, ipt.prog, a)
		return "", fmt.Errorf("Unexpected %s %s", ipt.prog, a)
	}
	if a != ipt.expectations[i].args {
		ipt.t.Errorf("%d: Unexpected %s (%q != %q)", i, ipt.prog, a, ipt.expectations[i].args)
		return "", fmt.Errorf("Unexpected %s %s", ipt.prog, a)
	}
	out = string(ipt.expectations[i].out)
	err = ipt.expectations[i].err

	return out, err
}

func (ipt *mockIptables) runProg(args []string) error {
	out, err := ipt.runProgOutput(args)
	if len(out) > 0 {
		ipt.t.Errorf("%d: Unexpected output for %s %s", ipt.index-1, ipt.prog, strings.Join(args, " "))
	}
	return err
}

func (ipt *mockIptables) checkExpectations() error {
	if ipt.index != len(ipt.expectations) {
		return fmt.Errorf("%d unmet expectations", len(ipt.expectations)-ipt.index)
	}

	// reset index for further testing
	ipt.index = 0

	return nil
}

var mockManager = &manager{
	haveIp6tables:        false,
	haveSocketMatch:      true,
	haveBPFSocketAssign:  false,
	ipEarlyDemuxDisabled: false,
	sharedCfg: SharedConfig{
		EnableIPv4: true,
		EnableIPv6: true,
	},
}

func TestInboundProxyRedirectRule(t *testing.T) {
	mgr := &manager{}

	toProxyMark := fmt.Sprintf("%#08x", linux_defaults.MagicMarkIsToProxy)
	matchFromIPSecEncrypt := fmt.Sprintf("%#08x/%#08x", linux_defaults.RouteMarkEncrypt, linux_defaults.RouteMarkMask)
	matchSkipTProxy := fmt.Sprintf("%#08x/%#08x", linux_defaults.MarkSkipTProxy, linux_defaults.RouteMarkMask)

	expected := []string{
		"-t", "mangle",
		"-A", ciliumPreMangleChain,
		"-m", "socket", "--transparent",
		"!", "-o", "lo",
		"-m", "mark", "!", "--mark", matchFromIPSecEncrypt,
		"-m", "mark", "!", "--mark", matchSkipTProxy,
		"-m", "comment", "--comment", "cilium: any->pod redirect proxied traffic to host proxy",
		"-j", "MARK",
		"--set-mark", toProxyMark,
	}

	assert.Equal(t, expected, mgr.inboundProxyRedirectRule("-A"))
}

func TestInboundProxyNotrackRule(t *testing.T) {
	mgr := &manager{}

	matchFromIPSecEncrypt := fmt.Sprintf("%#08x/%#08x", linux_defaults.RouteMarkEncrypt, linux_defaults.RouteMarkMask)
	matchSkipTProxy := fmt.Sprintf("%#08x/%#08x", linux_defaults.MarkSkipTProxy, linux_defaults.RouteMarkMask)

	expected := []string{
		"-t", "raw",
		"-A", ciliumPreRawChain,
		"-m", "socket", "--transparent",
		"-m", "mark", "!", "--mark", matchFromIPSecEncrypt,
		"-m", "mark", "!", "--mark", matchSkipTProxy,
		"-m", "comment", "--comment", "cilium: NOTRACK for transparent proxy traffic",
		"-j", "CT", "--notrack",
	}

	assert.Equal(t, expected, mgr.inboundProxyNotrackRule("-A"))
}

func TestRenameCustomChain(t *testing.T) {
	mockIp4tables := &mockIptables{t: t, prog: "iptables"}
	mockIp4tables.expectations = []expectation{
		{
			args: "-t mangle -S CILIUM_PRE_mangle",
		},
		{
			args: "-t mangle -E CILIUM_PRE_mangle OLD_CILIUM_PRE_mangle",
		},
	}
	chain := &customChain{
		table: "mangle",
		name:  "CILIUM_PRE_mangle",
	}
	chain.doRename(mockIp4tables, "OLD_CILIUM_PRE_mangle")
	err := mockIp4tables.checkExpectations()
	if err != nil {
		t.Fatal(err)
	}

	mockIp6tables := &mockIptables{t: t, prog: "ip6tables"}
	mockIp6tables.expectations = mockIp4tables.expectations
	chain.doRename(mockIp6tables, "OLD_CILIUM_PRE_mangle")
	err = mockIp6tables.checkExpectations()
	if err != nil {
		t.Fatal(err)
	}
}

func TestRenameCustomChainIPv6Error(t *testing.T) {
	errRename := errors.New("exit status 1")
	mockIp4tables := &mockIptables{t: t, prog: "iptables"}
	mockIp4tables.expectations = []expectation{
		{
			args: "-t mangle -S CILIUM_PRE_mangle",
		},
		{
			args: "-t mangle -E CILIUM_PRE_mangle OLD_CILIUM_PRE_mangle",
		},
	}
	mockIp6tables := &mockIptables{t: t, prog: "ip6tables"}
	mockIp6tables.expectations = []expectation{
		{
			args: "-t mangle -S CILIUM_PRE_mangle",
		},
		{
			args: "-t mangle -E CILIUM_PRE_mangle OLD_CILIUM_PRE_mangle",
			out:  []byte("ip6tables: File exists.\n"),
			err:  errRename,
		},
	}
	chain := &customChain{
		table: "mangle",
		name:  "CILIUM_PRE_mangle",
		ipv6:  true,
	}
	err := chain.rename(true, true, "OLD_CILIUM_PRE_mangle", mockIp4tables, mockIp6tables)
	require.ErrorIs(t, err, errRename)
	require.NoError(t, mockIp4tables.checkExpectations())
	require.NoError(t, mockIp6tables.checkExpectations())
}

func TestCopyProxyRulesv4(t *testing.T) {
	mockIp4tables := &mockIptables{t: t, prog: "iptables"}
	mockIp4tables.expectations = []expectation{
		{
			args: "-t mangle -S",
			out: []byte(
				`-P PREROUTING ACCEPT
-P INPUT ACCEPT
-P FORWARD ACCEPT
-P OUTPUT ACCEPT
-P POSTROUTING ACCEPT
-N OLD_CILIUM_POST_mangle
-N OLD_CILIUM_PRE_mangle
-N KUBE-KUBELET-CANARY
-N KUBE-PROXY-CANARY
-A PREROUTING -m comment --comment "cilium-feeder: CILIUM_PRE_mangle" -j OLD_CILIUM_PRE_mangle
-A POSTROUTING -m comment --comment "cilium-feeder: CILIUM_POST_mangle" -j OLD_CILIUM_POST_mangle
-A OLD_CILIUM_PRE_mangle -m socket --transparent -m comment --comment "cilium: any->pod redirect proxied traffic to host proxy" -j MARK --set-xmark 0x200/0xffffffff
-A OLD_CILIUM_PRE_mangle -p tcp -m mark --mark 0xd5a90200 -m comment --comment "cilium: TPROXY to host cilium-dns-egress proxy" -j TPROXY --on-port 43477 --on-ip 127.0.0.1 --tproxy-mark 0x200/0xffffffff
-A OLD_CILIUM_PRE_mangle -p tcp -m mark --mark 0xd5a90200 -m comment --comment "cilium: TPROXY to host cilium-random-proxy proxy" -j TPROXY --on-port 43499 --on-ip 0.0.0.0 --tproxy-mark 0x200/0xffffffff
-A OLD_CILIUM_PRE_mangle -p udp -m mark --mark 0xd5a90200 -m comment --comment "cilium: TPROXY to host cilium-dns-egress proxy" -j TPROXY --on-port 43477 --on-ip 127.0.0.1 --tproxy-mark 0x200/0xffffffff
`),
		}, {
			args: "-t mangle -A CILIUM_PRE_mangle -p tcp -m mark --mark 0xd5a90200 -m comment --comment cilium: TPROXY to host cilium-dns-egress proxy -j TPROXY --on-port 43477 --on-ip 127.0.0.1 --tproxy-mark 0x200/0xffffffff",
		}, {
			args: "-t mangle -A CILIUM_PRE_mangle -p udp -m mark --mark 0xd5a90200 -m comment --comment cilium: TPROXY to host cilium-dns-egress proxy -j TPROXY --on-port 43477 --on-ip 127.0.0.1 --tproxy-mark 0x200/0xffffffff",
		},
	}

	// Copies DNS proxy rules from OLD_CILIUM_PRE_mangle to CILIUM_PRE_mangle
	mockManager.doCopyProxyRules(mockIp4tables, "mangle", tproxyMatch, "cilium-dns-egress", "OLD_"+ciliumPreMangleChain, ciliumPreMangleChain)
	err := mockIp4tables.checkExpectations()
	if err != nil {
		t.Fatal(err)
	}
}

func TestCopyProxyRulesv6(t *testing.T) {
	mockIp6tables := &mockIptables{t: t, prog: "ip6tables"}
	mockIp6tables.expectations = []expectation{
		{
			args: "-t mangle -S",
			out: []byte(
				`-P PREROUTING ACCEPT
-P INPUT ACCEPT
-P FORWARD ACCEPT
-P OUTPUT ACCEPT
-P POSTROUTING ACCEPT
-N OLD_CILIUM_POST_mangle
-N OLD_CILIUM_PRE_mangle
-N KUBE-KUBELET-CANARY
-N KUBE-PROXY-CANARY
-A PREROUTING -m comment --comment "cilium-feeder: CILIUM_PRE_mangle" -j OLD_CILIUM_PRE_mangle
-A POSTROUTING -m comment --comment "cilium-feeder: CILIUM_POST_mangle" -j OLD_CILIUM_POST_mangle
-A OLD_CILIUM_PRE_mangle -m socket --transparent -m comment --comment "cilium: any->pod redirect proxied traffic to host proxy" -j MARK --set-xmark 0x200/0xffffffff
-A OLD_CILIUM_PRE_mangle -p tcp -m mark --mark 0xd5a90200 -m comment --comment "cilium: TPROXY to host cilium-dns-egress proxy" -j TPROXY --on-port 43477 --on-ip ::1 --tproxy-mark 0x200/0xffffffff
-A OLD_CILIUM_PRE_mangle -p tcp -m mark --mark 0xd5a90200 -m comment --comment "cilium: TPROXY to host cilium-random-proxy proxy" -j TPROXY --on-port 43499 --on-ip :: --tproxy-mark 0x200/0xffffffff
-A OLD_CILIUM_PRE_mangle -p udp -m mark --mark 0xd5a90200 -m comment --comment "cilium: TPROXY to host cilium-dns-egress proxy" -j TPROXY --on-port 43477 --on-ip ::1 --tproxy-mark 0x200/0xffffffff
`),
		}, {
			args: "-t mangle -A CILIUM_PRE_mangle -p tcp -m mark --mark 0xd5a90200 -m comment --comment cilium: TPROXY to host cilium-dns-egress proxy -j TPROXY --on-port 43477 --on-ip ::1 --tproxy-mark 0x200/0xffffffff",
		}, {
			args: "-t mangle -A CILIUM_PRE_mangle -p udp -m mark --mark 0xd5a90200 -m comment --comment cilium: TPROXY to host cilium-dns-egress proxy -j TPROXY --on-port 43477 --on-ip ::1 --tproxy-mark 0x200/0xffffffff",
		},
	}

	// Copies DNS proxy rules from OLD_CILIUM_PRE_mangle to CILIUM_PRE_mangle
	mockManager.doCopyProxyRules(mockIp6tables, "mangle", tproxyMatch, "cilium-dns-egress", "OLD_"+ciliumPreMangleChain, ciliumPreMangleChain)
	err := mockIp6tables.checkExpectations()
	if err != nil {
		t.Fatal(err)
	}
}

func TestAddProxyRulesv4(t *testing.T) {
	mockIp4tables := &mockIptables{t: t, prog: "iptables"}
	mockIp4tables.expectations = []expectation{
		{
			args: "-t mangle -S",
			out: []byte(
				`-P PREROUTING ACCEPT
-P INPUT ACCEPT
-P FORWARD ACCEPT
-P OUTPUT ACCEPT
-P POSTROUTING ACCEPT
-N OLD_CILIUM_POST_mangle
-N OLD_CILIUM_PRE_mangle
-N CILIUM_POST_mangle
-N CILIUM_PRE_mangle
-N KUBE-KUBELET-CANARY
-N KUBE-PROXY-CANARY
-A PREROUTING -m comment --comment "cilium-feeder: CILIUM_PRE_mangle" -j OLD_CILIUM_PRE_mangle
-A POSTROUTING -m comment --comment "cilium-feeder: CILIUM_POST_mangle" -j OLD_CILIUM_POST_mangle
-A PREROUTING -m comment --comment "cilium-feeder: CILIUM_PRE_mangle" -j CILIUM_PRE_mangle
-A POSTROUTING -m comment --comment "cilium-feeder: CILIUM_POST_mangle" -j CILIUM_POST_mangle
-A OLD_CILIUM_PRE_mangle -m socket --transparent -m comment --comment "cilium: any->pod redirect proxied traffic to host proxy" -j MARK --set-xmark 0x200/0xffffffff
-A OLD_CILIUM_PRE_mangle -p tcp -m mark --mark 0x3920200 -m comment --comment "cilium: TPROXY to host cilium-dns-egress proxy" -j TPROXY --on-port 37379 --on-ip 127.0.0.1 --tproxy-mark 0x200/0xffffffff
-A OLD_CILIUM_PRE_mangle -p udp -m mark --mark 0x3920200 -m comment --comment "cilium: TPROXY to host cilium-dns-egress proxy" -j TPROXY --on-port 37379 --on-ip 127.0.0.1 --tproxy-mark 0x200/0xffffffff
`),
		}, {
			args: "-t mangle -A CILIUM_PRE_mangle -p tcp -m mark --mark 0x3920200 -m comment --comment cilium: TPROXY to host cilium-dns-egress proxy -j TPROXY --tproxy-mark 0x200 --on-ip 127.0.0.1 --on-port 37379",
		}, {
			args: "-t mangle -A CILIUM_PRE_mangle -p udp -m mark --mark 0x3920200 -m comment --comment cilium: TPROXY to host cilium-dns-egress proxy -j TPROXY --tproxy-mark 0x200 --on-ip 127.0.0.1 --on-port 37379",
		},
	}

	// Adds new proxy rules
	mockManager.addProxyRules(mockIp4tables, "127.0.0.1", 37379, "cilium-dns-egress")
	err := mockIp4tables.checkExpectations()
	if err != nil {
		t.Fatal(err)
	}

	mockIp4tables.expectations = []expectation{
		{
			args: "-t mangle -S",
			out: []byte(
				`-P PREROUTING ACCEPT
-P INPUT ACCEPT
-P FORWARD ACCEPT
-P OUTPUT ACCEPT
-P POSTROUTING ACCEPT
-N OLD_CILIUM_POST_mangle
-N OLD_CILIUM_PRE_mangle
-N CILIUM_POST_mangle
-N CILIUM_PRE_mangle
-N KUBE-KUBELET-CANARY
-N KUBE-PROXY-CANARY
-A PREROUTING -m comment --comment "cilium-feeder: CILIUM_PRE_mangle" -j OLD_CILIUM_PRE_mangle
-A POSTROUTING -m comment --comment "cilium-feeder: CILIUM_POST_mangle" -j OLD_CILIUM_POST_mangle
-A PREROUTING -m comment --comment "cilium-feeder: CILIUM_PRE_mangle" -j CILIUM_PRE_mangle
-A POSTROUTING -m comment --comment "cilium-feeder: CILIUM_POST_mangle" -j CILIUM_POST_mangle
-A OLD_CILIUM_PRE_mangle -m socket --transparent -m comment --comment "cilium: any->pod redirect proxied traffic to host proxy" -j MARK --set-xmark 0x200/0xffffffff
-A OLD_CILIUM_PRE_mangle -p tcp -m mark --mark 0x3920200 -m comment --comment "cilium: TPROXY to host cilium-dns-egress proxy" -j TPROXY --on-port 37379 --on-ip 127.0.0.1 --tproxy-mark 0x200/0xffffffff
-A OLD_CILIUM_PRE_mangle -p udp -m mark --mark 0x3920200 -m comment --comment "cilium: TPROXY to host cilium-dns-egress proxy" -j TPROXY --on-port 37379 --on-ip 127.0.0.1 --tproxy-mark 0x200/0xffffffff
-A CILIUM_PRE_mangle -p tcp -m mark --mark 0x3920200 -m comment --comment "cilium: TPROXY to host cilium-dns-egress proxy" -j TPROXY --on-port 37379 --on-ip 127.0.0.1 --tproxy-mark 0x200/0xffffffff
-A CILIUM_PRE_mangle -p udp -m mark --mark 0x3920200 -m comment --comment "cilium: TPROXY to host cilium-dns-egress proxy" -j TPROXY --on-port 37379 --on-ip 127.0.0.1 --tproxy-mark 0x200/0xffffffff
`),
		},
	}

	// Nothing to add
	mockManager.addProxyRules(mockIp4tables, "127.0.0.1", 37379, "cilium-dns-egress")
	err = mockIp4tables.checkExpectations()
	if err != nil {
		t.Fatal(err)
	}

	mockIp4tables.expectations = []expectation{
		{
			args: "-t mangle -S",
			out: []byte(
				`-P PREROUTING ACCEPT
-P INPUT ACCEPT
-P FORWARD ACCEPT
-P OUTPUT ACCEPT
-P POSTROUTING ACCEPT
-N OLD_CILIUM_POST_mangle
-N OLD_CILIUM_PRE_mangle
-N CILIUM_POST_mangle
-N CILIUM_PRE_mangle
-N KUBE-KUBELET-CANARY
-N KUBE-PROXY-CANARY
-A PREROUTING -m comment --comment "cilium-feeder: CILIUM_PRE_mangle" -j OLD_CILIUM_PRE_mangle
-A POSTROUTING -m comment --comment "cilium-feeder: CILIUM_POST_mangle" -j OLD_CILIUM_POST_mangle
-A PREROUTING -m comment --comment "cilium-feeder: CILIUM_PRE_mangle" -j CILIUM_PRE_mangle
-A POSTROUTING -m comment --comment "cilium-feeder: CILIUM_POST_mangle" -j CILIUM_POST_mangle
-A OLD_CILIUM_PRE_mangle -m socket --transparent -m comment --comment "cilium: any->pod redirect proxied traffic to host proxy" -j MARK --set-xmark 0x200/0xffffffff
-A OLD_CILIUM_PRE_mangle -p tcp -m mark --mark 0x3920200 -m comment --comment "cilium: TPROXY to host cilium-dns-egress proxy" -j TPROXY --on-port 37379 --on-ip 127.0.0.1 --tproxy-mark 0x200/0xffffffff
-A OLD_CILIUM_PRE_mangle -p udp -m mark --mark 0x3920200 -m comment --comment "cilium: TPROXY to host cilium-dns-egress proxy" -j TPROXY --on-port 37379 --on-ip 127.0.0.1 --tproxy-mark 0x200/0xffffffff
-A CILIUM_PRE_mangle -p tcp -m mark --mark 0x3920200 -m comment --comment "cilium: TPROXY to host cilium-dns-egress proxy" -j TPROXY --on-port 37379 --on-ip 127.0.0.1 --tproxy-mark 0x200/0xffffffff
-A CILIUM_PRE_mangle -p udp -m mark --mark 0x3920200 -m comment --comment "cilium: TPROXY to host cilium-dns-egress proxy" -j TPROXY --on-port 37379 --on-ip 127.0.0.1 --tproxy-mark 0x200/0xffffffff
`),
		}, {
			args: "-t mangle -A CILIUM_PRE_mangle -p tcp -m mark --mark 0x4920200 -m comment --comment cilium: TPROXY to host cilium-dns-egress proxy -j TPROXY --tproxy-mark 0x200 --on-ip 127.0.0.1 --on-port 37380",
		}, {
			args: "-t mangle -A CILIUM_PRE_mangle -p udp -m mark --mark 0x4920200 -m comment --comment cilium: TPROXY to host cilium-dns-egress proxy -j TPROXY --tproxy-mark 0x200 --on-ip 127.0.0.1 --on-port 37380",
		}, {
			args: "-t mangle -D CILIUM_PRE_mangle -p tcp -m mark --mark 0x3920200 -m comment --comment cilium: TPROXY to host cilium-dns-egress proxy -j TPROXY --on-port 37379 --on-ip 127.0.0.1 --tproxy-mark 0x200/0xffffffff",
		}, {
			args: "-t mangle -D CILIUM_PRE_mangle -p udp -m mark --mark 0x3920200 -m comment --comment cilium: TPROXY to host cilium-dns-egress proxy -j TPROXY --on-port 37379 --on-ip 127.0.0.1 --tproxy-mark 0x200/0xffffffff",
		},
	}

	// New port number, adds new ones, deletes stale rules. Does not touch OLD_ chains
	mockManager.addProxyRules(mockIp4tables, "127.0.0.1", 37380, "cilium-dns-egress")
	err = mockIp4tables.checkExpectations()
	if err != nil {
		t.Fatal(err)
	}

	mockIp4tables.expectations = []expectation{
		{
			args: "-t mangle -S",
			out: []byte(
				`-P PREROUTING ACCEPT
-P INPUT ACCEPT
-P FORWARD ACCEPT
-P OUTPUT ACCEPT
-P POSTROUTING ACCEPT
-N OLD_CILIUM_POST_mangle
-N OLD_CILIUM_PRE_mangle
-N CILIUM_POST_mangle
-N CILIUM_PRE_mangle
-N KUBE-KUBELET-CANARY
-N KUBE-PROXY-CANARY
-A PREROUTING -m comment --comment "cilium-feeder: CILIUM_PRE_mangle" -j OLD_CILIUM_PRE_mangle
-A POSTROUTING -m comment --comment "cilium-feeder: CILIUM_POST_mangle" -j OLD_CILIUM_POST_mangle
-A PREROUTING -m comment --comment "cilium-feeder: CILIUM_PRE_mangle" -j CILIUM_PRE_mangle
-A POSTROUTING -m comment --comment "cilium-feeder: CILIUM_POST_mangle" -j CILIUM_POST_mangle
-A OLD_CILIUM_PRE_mangle -m socket --transparent -m comment --comment "cilium: any->pod redirect proxied traffic to host proxy" -j MARK --set-xmark 0x200/0xffffffff
-A OLD_CILIUM_PRE_mangle -p tcp -m mark --mark 0x3920200 -m comment --comment "cilium: TPROXY to host cilium-dns-egress proxy" -j TPROXY --on-port 37379 --on-ip 0.0.0.0 --tproxy-mark 0x200/0xffffffff
-A OLD_CILIUM_PRE_mangle -p udp -m mark --mark 0x3920200 -m comment --comment "cilium: TPROXY to host cilium-dns-egress proxy" -j TPROXY --on-port 37379 --on-ip 0.0.0.0 --tproxy-mark 0x200/0xffffffff
-A CILIUM_PRE_mangle -p tcp -m mark --mark 0x3920200 -m comment --comment "cilium: TPROXY to host cilium-dns-egress proxy" -j TPROXY --on-port 37379 --on-ip 0.0.0.0 --tproxy-mark 0x200/0xffffffff
-A CILIUM_PRE_mangle -p udp -m mark --mark 0x3920200 -m comment --comment "cilium: TPROXY to host cilium-dns-egress proxy" -j TPROXY --on-port 37379 --on-ip 0.0.0.0 --tproxy-mark 0x200/0xffffffff
`),
		}, {
			args: "-t mangle -A CILIUM_PRE_mangle -p tcp -m mark --mark 0x3920200 -m comment --comment cilium: TPROXY to host cilium-dns-egress proxy -j TPROXY --tproxy-mark 0x200 --on-ip 127.0.0.1 --on-port 37379",
		}, {
			args: "-t mangle -A CILIUM_PRE_mangle -p udp -m mark --mark 0x3920200 -m comment --comment cilium: TPROXY to host cilium-dns-egress proxy -j TPROXY --tproxy-mark 0x200 --on-ip 127.0.0.1 --on-port 37379",
		}, {
			args: "-t mangle -D CILIUM_PRE_mangle -p tcp -m mark --mark 0x3920200 -m comment --comment cilium: TPROXY to host cilium-dns-egress proxy -j TPROXY --on-port 37379 --on-ip 0.0.0.0 --tproxy-mark 0x200/0xffffffff",
		}, {
			args: "-t mangle -D CILIUM_PRE_mangle -p udp -m mark --mark 0x3920200 -m comment --comment cilium: TPROXY to host cilium-dns-egress proxy -j TPROXY --on-port 37379 --on-ip 0.0.0.0 --tproxy-mark 0x200/0xffffffff",
		},
	}

	// Same port number, new IP, adds new ones, deletes stale rules. Does not touch OLD_ chains
	mockManager.addProxyRules(mockIp4tables, "127.0.0.1", 37379, "cilium-dns-egress")
	err = mockIp4tables.checkExpectations()
	if err != nil {
		t.Fatal(err)
	}

	mockIp4tables.expectations = []expectation{
		{
			args: "-t mangle -S",
			out: []byte(
				`-P PREROUTING ACCEPT
-P INPUT ACCEPT
-P FORWARD ACCEPT
-P OUTPUT ACCEPT
-P POSTROUTING ACCEPT
-N OLD_CILIUM_POST_mangle
-N OLD_CILIUM_PRE_mangle
-N CILIUM_POST_mangle
-N CILIUM_PRE_mangle
-N KUBE-KUBELET-CANARY
-N KUBE-PROXY-CANARY
-A PREROUTING -m comment --comment "cilium-feeder: CILIUM_PRE_mangle" -j OLD_CILIUM_PRE_mangle
-A POSTROUTING -m comment --comment "cilium-feeder: CILIUM_POST_mangle" -j OLD_CILIUM_POST_mangle
-A PREROUTING -m comment --comment "cilium-feeder: CILIUM_PRE_mangle" -j CILIUM_PRE_mangle
-A POSTROUTING -m comment --comment "cilium-feeder: CILIUM_POST_mangle" -j CILIUM_POST_mangle
-A OLD_CILIUM_PRE_mangle -m socket --transparent -m comment --comment "cilium: any->pod redirect proxied traffic to host proxy" -j MARK --set-xmark 0x200/0xffffffff
-A OLD_CILIUM_PRE_mangle -p tcp -m mark --mark 0x3920200 -m comment --comment "cilium: TPROXY to host cilium-dns-egress proxy" -j TPROXY --on-port 37379 --on-ip 127.0.0.1 --tproxy-mark 0x200/0xffffffff
-A OLD_CILIUM_PRE_mangle -p udp -m mark --mark 0x3920200 -m comment --comment "cilium: TPROXY to host cilium-dns-egress proxy" -j TPROXY --on-port 37379 --on-ip 127.0.0.1 --tproxy-mark 0x200/0xffffffff
-A CILIUM_PRE_mangle -p tcp -m mark --mark 0x3920200 -m comment --comment "cilium: TPROXY to host cilium-dns-egress proxy" -j TPROXY --on-port 37379 --on-ip 127.0.0.1 --tproxy-mark 0x200/0xffffffff
-A CILIUM_PRE_mangle -p udp -m mark --mark 0x3920200 -m comment --comment "cilium: TPROXY to host cilium-dns-egress proxy" -j TPROXY --on-port 37379 --on-ip 127.0.0.1 --tproxy-mark 0x200/0xffffffff
`),
		}, {
			args: "-t mangle -A CILIUM_PRE_mangle -p tcp -m mark --mark 0x4920200 -m comment --comment cilium: TPROXY to host cilium-dns proxy -j TPROXY --tproxy-mark 0x200 --on-ip 127.0.0.1 --on-port 37380",
		}, {
			args: "-t mangle -A CILIUM_PRE_mangle -p udp -m mark --mark 0x4920200 -m comment --comment cilium: TPROXY to host cilium-dns proxy -j TPROXY --tproxy-mark 0x200 --on-ip 127.0.0.1 --on-port 37380",
		},
	}

	// Adds new proxy rules for different service, whose name is a prefix of an existing one
	mockManager.addProxyRules(mockIp4tables, "127.0.0.1", 37380, "cilium-dns")
	err = mockIp4tables.checkExpectations()
	if err != nil {
		t.Fatal(err)
	}
}

func TestGetProxyPorts(t *testing.T) {
	mockIp4tables := &mockIptables{t: t, prog: "iptables"}
	mockIp4tables.expectations = []expectation{
		{
			args: "-t mangle -n -L CILIUM_PRE_mangle",
			out: []byte(
				`Chain CILIUM_PRE_mangle (1 references)
target     prot opt source               destination
MARK       all  --  0.0.0.0/0            0.0.0.0/0            socket --transparent /* cilium: any->pod redirect proxied traffic to host proxy */ MARK set 0x200
TPROXY     tcp  --  0.0.0.0/0            0.0.0.0/0            mark match 0xd5a90200 /* cilium: TPROXY to host cilium-dns-egress proxy */ TPROXY redirect 127.0.0.1:43477 mark 0x200/0xffffffff
TPROXY     udp  --  0.0.0.0/0            0.0.0.0/0            mark match 0xd5a90200 /* cilium: TPROXY to host cilium-dns-egress proxy */ TPROXY redirect 127.0.0.1:43477 mark 0x200/0xffffffff
TPROXY     tcp  --  0.0.0.0/0            0.0.0.0/0            mark match 0xd7a90200 /* cilium: TPROXY to host cilium-dns-egress proxy */ TPROXY redirect 127.0.0.1:43479 mark 0x200/0xffffffff
TPROXY     udp  --  0.0.0.0/0            0.0.0.0/0            mark match 0xd7a90200 /* cilium: TPROXY to host cilium-dns-egress proxy */ TPROXY redirect 127.0.0.1:43479 mark 0x200/0xffffffff
`),
		},
	}

	// Finds the latest port number if multiple rules for the same proxy name
	portMap := mockManager.doGetProxyPorts(mockIp4tables)
	if len(portMap) != 1 || portMap["cilium-dns-egress"] != uint16(43479) {
		t.Fatalf("expected port number %d, got %d, portMap: %v", uint16(43479), portMap["cilium-dns-egress"], portMap)
	}
	if err := mockIp4tables.checkExpectations(); err != nil {
		t.Fatal(err)
	}

	// Now test the proxy port fetch when the proxy is not DNS. It should
	// fallback to 0.0.0.0 instead of localhost.
	mockIp4tables.expectations = []expectation{
		{
			args: "-t mangle -n -L CILIUM_PRE_mangle",
			out: []byte(
				`Chain CILIUM_PRE_mangle (1 references)
target     prot opt source               destination
MARK       all  --  0.0.0.0/0            0.0.0.0/0            socket --transparent /* cilium: any->pod redirect proxied traffic to host proxy */ MARK set 0x200
TPROXY     tcp  --  0.0.0.0/0            0.0.0.0/0            mark match 0xd5a90200 /* cilium: TPROXY to host cilium-random-ingress proxy */ TPROXY redirect 0.0.0.0:43477 mark 0x200/0xffffffff
TPROXY     udp  --  0.0.0.0/0            0.0.0.0/0            mark match 0xd5a90200 /* cilium: TPROXY to host cilium-random-ingress proxy */ TPROXY redirect 0.0.0.0:43477 mark 0x200/0xffffffff
TPROXY     tcp  --  0.0.0.0/0            0.0.0.0/0            mark match 0xd7a90200 /* cilium: TPROXY to host cilium-random-ingress proxy */ TPROXY redirect 0.0.0.0:43479 mark 0x200/0xffffffff
TPROXY     udp  --  0.0.0.0/0            0.0.0.0/0            mark match 0xd7a90200 /* cilium: TPROXY to host cilium-random-ingress proxy */ TPROXY redirect 0.0.0.0:43479 mark 0x200/0xffffffff
`),
		},
	}

	portMap = mockManager.doGetProxyPorts(mockIp4tables)
	if len(portMap) != 1 || portMap["cilium-random-ingress"] != uint16(43479) {
		t.Fatalf("expected port number %d, got %d, portMap: %v", uint16(43479), portMap["cilium-random-ingress"], portMap)
	}
	if err := mockIp4tables.checkExpectations(); err != nil {
		t.Fatal(err)
	}
}

func TestAddProxyRulesv6(t *testing.T) {
	mockIp6tables := &mockIptables{t: t, prog: "ip6tables"}
	mockIp6tables.expectations = []expectation{
		{
			args: "-t mangle -S",
			out: []byte(
				`-P PREROUTING ACCEPT
-P INPUT ACCEPT
-P FORWARD ACCEPT
-P OUTPUT ACCEPT
-P POSTROUTING ACCEPT
-N OLD_CILIUM_POST_mangle
-N OLD_CILIUM_PRE_mangle
-N CILIUM_POST_mangle
-N CILIUM_PRE_mangle
-N KUBE-KUBELET-CANARY
-N KUBE-PROXY-CANARY
-A PREROUTING -m comment --comment "cilium-feeder: CILIUM_PRE_mangle" -j OLD_CILIUM_PRE_mangle
-A POSTROUTING -m comment --comment "cilium-feeder: CILIUM_POST_mangle" -j OLD_CILIUM_POST_mangle
-A PREROUTING -m comment --comment "cilium-feeder: CILIUM_PRE_mangle" -j CILIUM_PRE_mangle
-A POSTROUTING -m comment --comment "cilium-feeder: CILIUM_POST_mangle" -j CILIUM_POST_mangle
-A OLD_CILIUM_PRE_mangle -m socket --transparent -m comment --comment "cilium: any->pod redirect proxied traffic to host proxy" -j MARK --set-xmark 0x200/0xffffffff
-A OLD_CILIUM_PRE_mangle -p tcp -m mark --mark 0xd5a90200 -m comment --comment "cilium: TPROXY to host cilium-dns-egress proxy" -j TPROXY --on-port 43477 --on-ip ::1 --tproxy-mark 0x200/0xffffffff
-A OLD_CILIUM_PRE_mangle -p udp -m mark --mark 0xd5a90200 -m comment --comment "cilium: TPROXY to host cilium-dns-egress proxy" -j TPROXY --on-port 43477 --on-ip ::1 --tproxy-mark 0x200/0xffffffff
`),
		}, {
			args: "-t mangle -A CILIUM_PRE_mangle -p tcp -m mark --mark 0xd5a90200 -m comment --comment cilium: TPROXY to host cilium-dns-egress proxy -j TPROXY --tproxy-mark 0x200 --on-ip ::1 --on-port 43477",
		}, {
			args: "-t mangle -A CILIUM_PRE_mangle -p udp -m mark --mark 0xd5a90200 -m comment --comment cilium: TPROXY to host cilium-dns-egress proxy -j TPROXY --tproxy-mark 0x200 --on-ip ::1 --on-port 43477",
		},
	}

	// Adds new proxy rules
	mockManager.addProxyRules(mockIp6tables, "::1", 43477, "cilium-dns-egress")
	err := mockIp6tables.checkExpectations()
	if err != nil {
		t.Fatal(err)
	}

	mockIp6tables.expectations = []expectation{
		{
			args: "-t mangle -S",
			out: []byte(
				`-P PREROUTING ACCEPT
-P INPUT ACCEPT
-P FORWARD ACCEPT
-P OUTPUT ACCEPT
-P POSTROUTING ACCEPT
-N OLD_CILIUM_POST_mangle
-N OLD_CILIUM_PRE_mangle
-N CILIUM_POST_mangle
-N CILIUM_PRE_mangle
-N KUBE-KUBELET-CANARY
-N KUBE-PROXY-CANARY
-A PREROUTING -m comment --comment "cilium-feeder: CILIUM_PRE_mangle" -j OLD_CILIUM_PRE_mangle
-A POSTROUTING -m comment --comment "cilium-feeder: CILIUM_POST_mangle" -j OLD_CILIUM_POST_mangle
-A PREROUTING -m comment --comment "cilium-feeder: CILIUM_PRE_mangle" -j CILIUM_PRE_mangle
-A POSTROUTING -m comment --comment "cilium-feeder: CILIUM_POST_mangle" -j CILIUM_POST_mangle
-A OLD_CILIUM_PRE_mangle -m socket --transparent -m comment --comment "cilium: any->pod redirect proxied traffic to host proxy" -j MARK --set-xmark 0x200/0xffffffff
-A OLD_CILIUM_PRE_mangle -p tcp -m mark --mark 0xd5a90200 -m comment --comment "cilium: TPROXY to host cilium-dns-egress proxy" -j TPROXY --on-port 43477 --on-ip ::1 --tproxy-mark 0x200/0xffffffff
-A OLD_CILIUM_PRE_mangle -p udp -m mark --mark 0xd5a90200 -m comment --comment "cilium: TPROXY to host cilium-dns-egress proxy" -j TPROXY --on-port 43477 --on-ip ::1 --tproxy-mark 0x200/0xffffffff
-A CILIUM_PRE_mangle -p tcp -m mark --mark 0xd5a90200 -m comment --comment "cilium: TPROXY to host cilium-dns-egress proxy" -j TPROXY --on-port 43477 --on-ip ::1 --tproxy-mark 0x200/0xffffffff
-A CILIUM_PRE_mangle -p udp -m mark --mark 0xd5a90200 -m comment --comment "cilium: TPROXY to host cilium-dns-egress proxy" -j TPROXY --on-port 43477 --on-ip ::1 --tproxy-mark 0x200/0xffffffff
`),
		},
	}

	// Nothing to add
	mockManager.addProxyRules(mockIp6tables, "::1", 43477, "cilium-dns-egress")
	err = mockIp6tables.checkExpectations()
	if err != nil {
		t.Fatal(err)
	}

	mockIp6tables.expectations = []expectation{
		{
			args: "-t mangle -S",
			out: []byte(
				`-P PREROUTING ACCEPT
-P INPUT ACCEPT
-P FORWARD ACCEPT
-P OUTPUT ACCEPT
-P POSTROUTING ACCEPT
-N OLD_CILIUM_POST_mangle
-N OLD_CILIUM_PRE_mangle
-N CILIUM_POST_mangle
-N CILIUM_PRE_mangle
-N KUBE-KUBELET-CANARY
-N KUBE-PROXY-CANARY
-A PREROUTING -m comment --comment "cilium-feeder: CILIUM_PRE_mangle" -j OLD_CILIUM_PRE_mangle
-A POSTROUTING -m comment --comment "cilium-feeder: CILIUM_POST_mangle" -j OLD_CILIUM_POST_mangle
-A PREROUTING -m comment --comment "cilium-feeder: CILIUM_PRE_mangle" -j CILIUM_PRE_mangle
-A POSTROUTING -m comment --comment "cilium-feeder: CILIUM_POST_mangle" -j CILIUM_POST_mangle
-A OLD_CILIUM_PRE_mangle -m socket --transparent -m comment --comment "cilium: any->pod redirect proxied traffic to host proxy" -j MARK --set-xmark 0x200/0xffffffff
-A OLD_CILIUM_PRE_mangle -p tcp -m mark --mark 0xd5a90200 -m comment --comment "cilium: TPROXY to host cilium-dns-egress proxy" -j TPROXY --on-port 43477 --on-ip ::1 --tproxy-mark 0x200/0xffffffff
-A OLD_CILIUM_PRE_mangle -p udp -m mark --mark 0xd5a90200 -m comment --comment "cilium: TPROXY to host cilium-dns-egress proxy" -j TPROXY --on-port 43477 --on-ip ::1 --tproxy-mark 0x200/0xffffffff
-A CILIUM_PRE_mangle -p tcp -m mark --mark 0xd5a90200 -m comment --comment "cilium: TPROXY to host cilium-dns-egress proxy" -j TPROXY --on-port 43477 --on-ip ::1 --tproxy-mark 0x200/0xffffffff
-A CILIUM_PRE_mangle -p udp -m mark --mark 0xd5a90200 -m comment --comment "cilium: TPROXY to host cilium-dns-egress proxy" -j TPROXY --on-port 43477 --on-ip ::1 --tproxy-mark 0x200/0xffffffff
`),
		}, {
			args: "-t mangle -A CILIUM_PRE_mangle -p tcp -m mark --mark 0xd7a90200 -m comment --comment cilium: TPROXY to host cilium-dns-egress proxy -j TPROXY --tproxy-mark 0x200 --on-ip ::1 --on-port 43479",
		}, {
			args: "-t mangle -A CILIUM_PRE_mangle -p udp -m mark --mark 0xd7a90200 -m comment --comment cilium: TPROXY to host cilium-dns-egress proxy -j TPROXY --tproxy-mark 0x200 --on-ip ::1 --on-port 43479",
		}, {
			args: "-t mangle -D CILIUM_PRE_mangle -p tcp -m mark --mark 0xd5a90200 -m comment --comment cilium: TPROXY to host cilium-dns-egress proxy -j TPROXY --on-port 43477 --on-ip ::1 --tproxy-mark 0x200/0xffffffff",
		}, {
			args: "-t mangle -D CILIUM_PRE_mangle -p udp -m mark --mark 0xd5a90200 -m comment --comment cilium: TPROXY to host cilium-dns-egress proxy -j TPROXY --on-port 43477 --on-ip ::1 --tproxy-mark 0x200/0xffffffff",
		},
	}

	// New port number, adds new ones, deletes stale rules. Does not touch OLD_ chains
	mockManager.addProxyRules(mockIp6tables, "::1", 43479, "cilium-dns-egress")
	err = mockIp6tables.checkExpectations()
	if err != nil {
		t.Fatal(err)
	}

	mockIp6tables.expectations = []expectation{
		{
			args: "-t mangle -S",
			out: []byte(
				`-P PREROUTING ACCEPT
-P INPUT ACCEPT
-P FORWARD ACCEPT
-P OUTPUT ACCEPT
-P POSTROUTING ACCEPT
-N OLD_CILIUM_POST_mangle
-N OLD_CILIUM_PRE_mangle
-N CILIUM_POST_mangle
-N CILIUM_PRE_mangle
-N KUBE-KUBELET-CANARY
-N KUBE-PROXY-CANARY
-A PREROUTING -m comment --comment "cilium-feeder: CILIUM_PRE_mangle" -j OLD_CILIUM_PRE_mangle
-A POSTROUTING -m comment --comment "cilium-feeder: CILIUM_POST_mangle" -j OLD_CILIUM_POST_mangle
-A PREROUTING -m comment --comment "cilium-feeder: CILIUM_PRE_mangle" -j CILIUM_PRE_mangle
-A POSTROUTING -m comment --comment "cilium-feeder: CILIUM_POST_mangle" -j CILIUM_POST_mangle
-A OLD_CILIUM_PRE_mangle -m socket --transparent -m comment --comment "cilium: any->pod redirect proxied traffic to host proxy" -j MARK --set-xmark 0x200/0xffffffff
-A OLD_CILIUM_PRE_mangle -p tcp -m mark --mark 0xd5a90200 -m comment --comment "cilium: TPROXY to host cilium-dns-egress proxy" -j TPROXY --on-port 43477 --on-ip ::1 --tproxy-mark 0x200/0xffffffff
-A OLD_CILIUM_PRE_mangle -p udp -m mark --mark 0xd5a90200 -m comment --comment "cilium: TPROXY to host cilium-dns-egress proxy" -j TPROXY --on-port 43477 --on-ip ::1 --tproxy-mark 0x200/0xffffffff
-A CILIUM_PRE_mangle -p tcp -m mark --mark 0xd5a90200 -m comment --comment "cilium: TPROXY to host cilium-dns-egress proxy" -j TPROXY --on-port 43477 --on-ip ::1 --tproxy-mark 0x200/0xffffffff
-A CILIUM_PRE_mangle -p udp -m mark --mark 0xd5a90200 -m comment --comment "cilium: TPROXY to host cilium-dns-egress proxy" -j TPROXY --on-port 43477 --on-ip ::1 --tproxy-mark 0x200/0xffffffff
`),
		}, {
			args: "-t mangle -A CILIUM_PRE_mangle -p tcp -m mark --mark 0xd8a90200 -m comment --comment cilium: TPROXY to host cilium-dns proxy -j TPROXY --tproxy-mark 0x200 --on-ip ::1 --on-port 43480",
		}, {
			args: "-t mangle -A CILIUM_PRE_mangle -p udp -m mark --mark 0xd8a90200 -m comment --comment cilium: TPROXY to host cilium-dns proxy -j TPROXY --tproxy-mark 0x200 --on-ip ::1 --on-port 43480",
		},
	}

	// Adds new proxy rules for different service, whose name is a prefix of an existing one
	mockManager.addProxyRules(mockIp6tables, "::1", 43480, "cilium-dns")
	err = mockIp6tables.checkExpectations()
	if err != nil {
		t.Fatal(err)
	}
}

func TestRemoveCiliumRulesv4(t *testing.T) {
	mockIp4tables := &mockIptables{t: t, prog: "iptables"}
	mockIp4tables.expectations = []expectation{
		{
			args: "-t mangle -S",
			out: []byte(
				`-P PREROUTING ACCEPT
-P INPUT ACCEPT
-P FORWARD ACCEPT
-P OUTPUT ACCEPT
-P POSTROUTING ACCEPT
-N OLD_CILIUM_POST_mangle
-N OLD_CILIUM_PRE_mangle
-N CILIUM_POST_mangle
-N CILIUM_PRE_mangle
-N KUBE-KUBELET-CANARY
-N KUBE-PROXY-CANARY
-A PREROUTING -m comment --comment "cilium-feeder: CILIUM_PRE_mangle" -j OLD_CILIUM_PRE_mangle
-A POSTROUTING -m comment --comment "cilium-feeder: CILIUM_POST_mangle" -j OLD_CILIUM_POST_mangle
-A PREROUTING -m comment --comment "cilium-feeder: CILIUM_PRE_mangle" -j CILIUM_PRE_mangle
-A POSTROUTING -m comment --comment "cilium-feeder: CILIUM_POST_mangle" -j CILIUM_POST_mangle
-A OLD_CILIUM_PRE_mangle -m socket --transparent -m comment --comment "cilium: any->pod redirect proxied traffic to host proxy" -j MARK --set-xmark 0x200/0xffffffff
-A OLD_CILIUM_PRE_mangle -p tcp -m mark --mark 0xd5a90200 -m comment --comment "cilium: TPROXY to host cilium-dns-egress proxy" -j TPROXY --on-port 43477 --on-ip 127.0.0.1 --tproxy-mark 0x200/0xffffffff
-A OLD_CILIUM_PRE_mangle -p udp -m mark --mark 0xd5a90200 -m comment --comment "cilium: TPROXY to host cilium-dns-egress proxy" -j TPROXY --on-port 43477 --on-ip 127.0.0.1 --tproxy-mark 0x200/0xffffffff
-A CILIUM_PRE_mangle -m socket --transparent -m comment --comment "cilium: any->pod redirect proxied traffic to host proxy" -j MARK --set-xmark 0x200/0xffffffff
-A CILIUM_PRE_mangle -p tcp -m mark --mark 0xd5a90200 -m comment --comment "cilium: TPROXY to host cilium-dns-egress proxy" -j TPROXY --on-port 43477 --on-ip 127.0.0.1 --tproxy-mark 0x200/0xffffffff
-A CILIUM_PRE_mangle -p udp -m mark --mark 0xd5a90200 -m comment --comment "cilium: TPROXY to host cilium-dns-egress proxy" -j TPROXY --on-port 43477 --on-ip 127.0.0.1 --tproxy-mark 0x200/0xffffffff
`),
		}, {
			args: "-t mangle -D PREROUTING -m comment --comment cilium-feeder: CILIUM_PRE_mangle -j OLD_CILIUM_PRE_mangle",
		}, {
			args: "-t mangle -D POSTROUTING -m comment --comment cilium-feeder: CILIUM_POST_mangle -j OLD_CILIUM_POST_mangle",
		},
	}

	// Only removes Cilium chains with the OLD_ prefix
	mockManager.removeCiliumRules("mangle", mockIp4tables, oldCiliumPrefix+"CILIUM_")
	err := mockIp4tables.checkExpectations()
	if err != nil {
		t.Fatal(err)
	}
}

func TestRemoveCiliumRulesv6(t *testing.T) {
	mockIp6tables := &mockIptables{t: t, prog: "ip6tables"}
	mockIp6tables.expectations = []expectation{
		{
			args: "-t mangle -S",
			out: []byte(
				`-P PREROUTING ACCEPT
-P INPUT ACCEPT
-P FORWARD ACCEPT
-P OUTPUT ACCEPT
-P POSTROUTING ACCEPT
-N OLD_CILIUM_POST_mangle
-N OLD_CILIUM_PRE_mangle
-N CILIUM_POST_mangle
-N CILIUM_PRE_mangle
-N KUBE-KUBELET-CANARY
-N KUBE-PROXY-CANARY
-A PREROUTING -m comment --comment "cilium-feeder: CILIUM_PRE_mangle" -j OLD_CILIUM_PRE_mangle
-A POSTROUTING -m comment --comment "cilium-feeder: CILIUM_POST_mangle" -j OLD_CILIUM_POST_mangle
-A PREROUTING -m comment --comment "cilium-feeder: CILIUM_PRE_mangle" -j CILIUM_PRE_mangle
-A POSTROUTING -m comment --comment "cilium-feeder: CILIUM_POST_mangle" -j CILIUM_POST_mangle
-A OLD_CILIUM_PRE_mangle -m socket --transparent -m comment --comment "cilium: any->pod redirect proxied traffic to host proxy" -j MARK --set-xmark 0x200/0xffffffff
-A OLD_CILIUM_PRE_mangle -p tcp -m mark --mark 0xd5a90200 -m comment --comment "cilium: TPROXY to host cilium-dns-egress proxy" -j TPROXY --on-port 43477 --on-ip ::1 --tproxy-mark 0x200/0xffffffff
-A OLD_CILIUM_PRE_mangle -p udp -m mark --mark 0xd5a90200 -m comment --comment "cilium: TPROXY to host cilium-dns-egress proxy" -j TPROXY --on-port 43477 --on-ip ::1 --tproxy-mark 0x200/0xffffffff
-A CILIUM_PRE_mangle -m socket --transparent -m comment --comment "cilium: any->pod redirect proxied traffic to host proxy" -j MARK --set-xmark 0x200/0xffffffff
-A CILIUM_PRE_mangle -p tcp -m mark --mark 0xd5a90200 -m comment --comment "cilium: TPROXY to host cilium-dns-egress proxy" -j TPROXY --on-port 43477 --on-ip ::1 --tproxy-mark 0x200/0xffffffff
-A CILIUM_PRE_mangle -p udp -m mark --mark 0xd5a90200 -m comment --comment "cilium: TPROXY to host cilium-dns-egress proxy" -j TPROXY --on-port 43477 --on-ip ::1 --tproxy-mark 0x200/0xffffffff
`),
		}, {
			args: "-t mangle -D PREROUTING -m comment --comment cilium-feeder: CILIUM_PRE_mangle -j OLD_CILIUM_PRE_mangle",
		}, {
			args: "-t mangle -D POSTROUTING -m comment --comment cilium-feeder: CILIUM_POST_mangle -j OLD_CILIUM_POST_mangle",
		},
	}

	// Only removes Cilium chains with the OLD_ prefix
	mockManager.removeCiliumRules("mangle", mockIp6tables, oldCiliumPrefix+"CILIUM_")
	err := mockIp6tables.checkExpectations()
	if err != nil {
		t.Fatal(err)
	}
}

func TestRemoveAWSVPCCNIRules(t *testing.T) {
	// Representative of what aws-node installs in the nat table, mixed with
	// rules owned by others that must be left untouched.
	natRules := `-P PREROUTING ACCEPT
-P INPUT ACCEPT
-P OUTPUT ACCEPT
-P POSTROUTING ACCEPT
-N AWS-CONNMARK-CHAIN-0
-N AWS-SNAT-CHAIN-0
-N AWS-SNAT-CHAIN-1
-N KUBE-POSTROUTING
-A PREROUTING -i eni+ -m comment --comment "AWS, outbound connections" -j AWS-CONNMARK-CHAIN-0
-A POSTROUTING -m comment --comment "kubernetes postrouting rules" -j KUBE-POSTROUTING
-A POSTROUTING -m comment --comment "AWS SNAT CHAIN" -j AWS-SNAT-CHAIN-0
-A AWS-CONNMARK-CHAIN-0 -d 10.0.0.0/16 -m comment --comment "AWS CONNMARK CHAIN, VPC CIDR" -j RETURN
-A AWS-CONNMARK-CHAIN-0 -m comment --comment "AWS, CONNMARK" -j CONNMARK --set-xmark 0x80/0x80
-A AWS-SNAT-CHAIN-0 ! -d 10.0.0.0/16 -m comment --comment "AWS SNAT CHAIN" -j AWS-SNAT-CHAIN-1
-A AWS-SNAT-CHAIN-1 ! -o vlan+ -m comment --comment "AWS, SNAT" -m addrtype ! --dst-type LOCAL -j SNAT --to-source 10.0.1.23 --random-fully
-A KUBE-POSTROUTING -m mark ! --mark 0x4000/0x4000 -j RETURN
`
	noAWSRules := `-P PREROUTING ACCEPT
-P INPUT ACCEPT
-P OUTPUT ACCEPT
-N KUBE-KUBELET-CANARY
`

	tests := []struct {
		name         string
		expectations []expectation
		wantErr      bool
	}{
		{
			name: "removes AWS rules and chains",
			expectations: []expectation{
				{args: "-t nat -S", out: []byte(natRules)},
				{args: "-t nat -D PREROUTING -i eni+ -m comment --comment AWS, outbound connections -j AWS-CONNMARK-CHAIN-0"},
				{args: "-t nat -D POSTROUTING -m comment --comment AWS SNAT CHAIN -j AWS-SNAT-CHAIN-0"},
				{args: "-t nat -F AWS-CONNMARK-CHAIN-0"},
				{args: "-t nat -F AWS-SNAT-CHAIN-0"},
				{args: "-t nat -F AWS-SNAT-CHAIN-1"},
				{args: "-t nat -X AWS-CONNMARK-CHAIN-0"},
				{args: "-t nat -X AWS-SNAT-CHAIN-0"},
				{args: "-t nat -X AWS-SNAT-CHAIN-1"},
				{args: "-t mangle -S", out: []byte(noAWSRules)},
				{args: "-t raw -S", out: []byte(noAWSRules)},
				{args: "-t filter -S", out: []byte(noAWSRules)},
			},
		},
		{
			name: "no AWS rules",
			expectations: []expectation{
				{args: "-t nat -S", out: []byte(noAWSRules)},
				{args: "-t mangle -S", out: []byte(noAWSRules)},
				{args: "-t raw -S", out: []byte(noAWSRules)},
				{args: "-t filter -S", out: []byte(noAWSRules)},
			},
		},
		{
			name: "failures don't stop the removal",
			expectations: []expectation{
				{args: "-t nat -S", out: []byte(natRules)},
				{args: "-t nat -D PREROUTING -i eni+ -m comment --comment AWS, outbound connections -j AWS-CONNMARK-CHAIN-0", err: errors.New("boom")},
				{args: "-t nat -D POSTROUTING -m comment --comment AWS SNAT CHAIN -j AWS-SNAT-CHAIN-0"},
				{args: "-t nat -F AWS-CONNMARK-CHAIN-0"},
				{args: "-t nat -F AWS-SNAT-CHAIN-0"},
				{args: "-t nat -F AWS-SNAT-CHAIN-1"},
				{args: "-t nat -X AWS-CONNMARK-CHAIN-0", err: errors.New("chain still referenced")},
				{args: "-t nat -X AWS-SNAT-CHAIN-0"},
				{args: "-t nat -X AWS-SNAT-CHAIN-1"},
				{args: "-t mangle -S", err: errors.New("table unavailable")},
				{args: "-t raw -S", out: []byte(noAWSRules)},
				{args: "-t filter -S", out: []byte(noAWSRules)},
			},
			wantErr: true,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			mockIp4tables := &mockIptables{t: t, prog: "iptables", expectations: tt.expectations}
			m := &manager{logger: hivetest.Logger(t), ip4tables: mockIp4tables}

			err := m.removeAWSVPCCNIRules()
			if tt.wantErr {
				require.Error(t, err)
			} else {
				require.NoError(t, err)
			}
			require.NoError(t, mockIp4tables.checkExpectations())
		})
	}
}

func TestNodeIpsetNATCmds(t *testing.T) {
	allocRange := "10.0.0.0/16"
	ipset := "1.1.1.1"
	tests := []struct {
		masqueradeInterfaces []string
		expected             [][]string
	}{
		{
			expected: [][]string{
				{
					"-t", "nat",
					"-A", "CILIUM_POST_nat",
					"-s", "10.0.0.0/16",
					"-m", "set",
					"--match-set", "1.1.1.1", "dst",
					"-m", "comment",
					"--comment", "exclude traffic to cluster nodes from masquerade",
					"-j", "ACCEPT",
				},
			},
		},
		{
			masqueradeInterfaces: []string{"eth+"},
			expected: [][]string{
				{
					"-t", "nat",
					"-A", "CILIUM_POST_nat",
					"-o", "eth+",
					"-m", "set",
					"--match-set", "1.1.1.1", "dst",
					"-m", "comment",
					"--comment", "exclude traffic to cluster nodes from masquerade",
					"-j", "ACCEPT",
				},
			},
		},
		{
			masqueradeInterfaces: []string{"eth+", "ens+"},
			expected: [][]string{
				{
					"-t", "nat",
					"-A", "CILIUM_POST_nat",
					"-o", "eth+",
					"-m", "set",
					"--match-set", "1.1.1.1", "dst",
					"-m", "comment",
					"--comment", "exclude traffic to cluster nodes from masquerade",
					"-j", "ACCEPT",
				},
				{
					"-t", "nat",
					"-A", "CILIUM_POST_nat",
					"-o", "ens+",
					"-m", "set",
					"--match-set", "1.1.1.1", "dst",
					"-m", "comment",
					"--comment", "exclude traffic to cluster nodes from masquerade",
					"-j", "ACCEPT",
				},
			},
		},
	}

	for _, tt := range tests {
		actual := nodeIpsetNATCmds(allocRange, ipset, tt.masqueradeInterfaces)

		assert.Equal(t, tt.expected, actual)
	}
}

func TestAllEgressMasqueradeCmds(t *testing.T) {
	allocRange := "10.0.0.0/16"
	snatDstExclusionCIDR := "192.168.0.0/16"
	tests := []struct {
		masqueradeInterfaces []string
		iptablesRandomFull   bool
		expected             [][]string
	}{
		{
			expected: [][]string{
				{
					"-t", "nat",
					"-A", "CILIUM_POST_nat", "!",
					"-d", "192.168.0.0/16",
					"-s", "10.0.0.0/16", "!",
					"-o", "cilium_+",
					"-m", "comment",
					"--comment", "cilium masquerade non-cluster",
					"-j", "MASQUERADE",
				},
			},
		},
		{
			iptablesRandomFull: true,
			expected: [][]string{
				{
					"-t", "nat",
					"-A", "CILIUM_POST_nat", "!",
					"-d", "192.168.0.0/16",
					"-s", "10.0.0.0/16", "!",
					"-o", "cilium_+",
					"-m", "comment",
					"--comment", "cilium masquerade non-cluster",
					"-j", "MASQUERADE",
					"--random-fully",
				},
			},
		},
		{
			masqueradeInterfaces: []string{"eth+"},
			expected: [][]string{
				{
					"-t", "nat",
					"-A", "CILIUM_POST_nat", "!",
					"-d", "192.168.0.0/16",
					"-o", "eth+",
					"-m", "comment",
					"--comment", "cilium masquerade non-cluster",
					"-j", "MASQUERADE",
				},
			},
		},
		{
			masqueradeInterfaces: []string{"eth+", "ens+"},
			expected: [][]string{
				{
					"-t", "nat",
					"-A", "CILIUM_POST_nat", "!",
					"-d", "192.168.0.0/16",
					"-o", "eth+",
					"-m", "comment",
					"--comment", "cilium masquerade non-cluster",
					"-j", "MASQUERADE",
				},
				{
					"-t", "nat",
					"-A", "CILIUM_POST_nat", "!",
					"-d", "192.168.0.0/16",
					"-o", "ens+",
					"-m", "comment",
					"--comment", "cilium masquerade non-cluster",
					"-j", "MASQUERADE",
				},
			},
		},
		{
			masqueradeInterfaces: []string{"eth+", "ens+"},
			iptablesRandomFull:   true,
			expected: [][]string{
				{
					"-t", "nat",
					"-A", "CILIUM_POST_nat", "!",
					"-d", "192.168.0.0/16",
					"-o", "eth+",
					"-m", "comment",
					"--comment", "cilium masquerade non-cluster",
					"-j", "MASQUERADE",
					"--random-fully",
				},
				{
					"-t", "nat",
					"-A", "CILIUM_POST_nat", "!",
					"-d", "192.168.0.0/16",
					"-o", "ens+",
					"-m", "comment",
					"--comment", "cilium masquerade non-cluster",
					"-j", "MASQUERADE",
					"--random-fully",
				},
			},
		},
	}

	for _, tt := range tests {
		actual := allEgressMasqueradeCmds(allocRange, snatDstExclusionCIDR, tt.masqueradeInterfaces,
			tt.iptablesRandomFull)

		assert.Equal(t, tt.expected, actual)
	}
}

func testTunnelRulesTunnelingEnabled(t *testing.T, port uint16) {
	mockIp4tables := &mockIptables{t: t, prog: "iptables"}
	mockIp6tables := &mockIptables{t: t, prog: "ip6tables"}

	mockManager := &manager{
		sharedCfg: SharedConfig{
			EnableIPv4:       true,
			EnableIPv6:       true,
			TunnelingEnabled: true,
			TunnelPort:       port,
		},
		ip4tables: mockIp4tables,
		ip6tables: mockIp6tables,
	}

	expectedFilter := "%s -A %s -p udp --dport %d -m comment --comment %s"
	expectedRaw := "%s -A %s -p udp --dport %d -m addrtype --%s-type LOCAL -m comment --comment %s"

	mockIp4tables.expectations = []expectation{
		{args: fmt.Sprintf(expectedFilter, "-t filter", "CILIUM_OUTPUT", port, "cilium: ACCEPT for tunnel traffic -j ACCEPT")},
		{args: fmt.Sprintf(expectedRaw, "-t raw", "CILIUM_PRE_raw", port, "dst", "cilium: NOTRACK for tunnel traffic -j CT --notrack")},
		{args: fmt.Sprintf(expectedRaw, "-t raw", "CILIUM_OUTPUT_raw", port, "src", "cilium: NOTRACK for tunnel traffic -j CT --notrack")},
	}

	mockIp6tables.expectations = []expectation{
		{args: fmt.Sprintf(expectedFilter, "-t filter", "CILIUM_OUTPUT", port, "cilium: ACCEPT for tunnel traffic -j ACCEPT")},
		{args: fmt.Sprintf(expectedRaw, "-t raw", "CILIUM_PRE_raw", port, "dst", "cilium: NOTRACK for tunnel traffic -j CT --notrack")},
		{args: fmt.Sprintf(expectedRaw, "-t raw", "CILIUM_OUTPUT_raw", port, "src", "cilium: NOTRACK for tunnel traffic -j CT --notrack")},
	}
	mockIp6tables.expectations = mockIp4tables.expectations

	require.NoError(t, mockManager.addCiliumTunnelRules())
	require.NoError(t, mockIp4tables.checkExpectations())
	require.NoError(t, mockIp6tables.checkExpectations())
}

func TestTunnelVxlankRulesTunnelingEnabled(t *testing.T) {
	testTunnelRulesTunnelingEnabled(t, 8472)
}

func TestTunnelGeneveRulesTunnelingEnabled(t *testing.T) {
	testTunnelRulesTunnelingEnabled(t, 6081)
}

func TestTunnelRulesTunnelingDisabled(t *testing.T) {
	mockIp4tables := &mockIptables{t: t, prog: "iptables"}
	mockIp6tables := &mockIptables{t: t, prog: "ip6tables"}
	mockManager := &manager{
		sharedCfg: SharedConfig{
			EnableIPv4:       true,
			EnableIPv6:       true,
			TunnelingEnabled: false,
		},
		ip4tables: mockIp4tables,
		ip6tables: mockIp6tables,
	}

	// With tunneling disabled, we don't expect any `iptables` or `ip6tables`
	// rules to be added, so leave `mockIp6tables.expectations` empty.
	require.NoError(t, mockManager.addCiliumTunnelRules())
	require.NoError(t, mockIp4tables.checkExpectations())
	require.NoError(t, mockIp6tables.checkExpectations())
}

func TestInstallPostNatRules(t *testing.T) {
	hairpin := "-t nat -A CILIUM_POST_nat -m mark --mark 0x00000f00/0x00000f00 -o cilium_host " +
		"-m conntrack --ctstate DNAT -m comment --comment hairpin traffic that originated from a local pod " +
		"-j SNAT --to-source 10.244.2.33"
	hairpin6 := "-t nat -A CILIUM_POST_nat -m mark --mark 0x00000f00/0x00000f00 -o cilium_host " +
		"-m conntrack --ctstate DNAT -m comment --comment hairpin traffic that originated from a local pod " +
		"-j SNAT --to-source fd00:10:244:2::33"

	for _, tt := range []struct {
		name                 string
		cfg                  SharedConfig
		iptablesMasquerading bool
		bpfMasquerading      bool
		ipv6                 bool
		expect               []string
	}{
		{
			// kube-proxy DNATs the service, the reply comes back over the tunnel
			name:            "tunnel, kube-proxy",
			cfg:             SharedConfig{TunnelingEnabled: true},
			bpfMasquerading: true,
			expect:          []string{hairpin},
		},
		{
			name:            "tunnel, kube-proxy, IPv6",
			cfg:             SharedConfig{TunnelingEnabled: true},
			bpfMasquerading: true,
			ipv6:            true,
			expect:          []string{hairpin6},
		},
		{
			// the reply from a backend on the same node is delivered by BPF
			name:            "native routing, kube-proxy",
			cfg:             SharedConfig{},
			bpfMasquerading: true,
			expect:          []string{hairpin},
		},
		{
			name: "tunnel, kube-proxy, masquerade off",
			cfg:  SharedConfig{TunnelingEnabled: true},
		},
		{
			name:            "tunnel, KPR",
			cfg:             SharedConfig{TunnelingEnabled: true, KubeProxyReplacement: true},
			bpfMasquerading: true,
		},
		{
			name:            "native routing, KPR",
			cfg:             SharedConfig{KubeProxyReplacement: true},
			bpfMasquerading: true,
		},
		{
			name:            "tunnel, kube-proxy, endpoint routes",
			cfg:             SharedConfig{TunnelingEnabled: true, EnableEndpointRoutes: true},
			bpfMasquerading: true,
		},
		{
			// unchanged by the BPF masquerade case, the hairpin rule comes last
			name:                 "iptables masquerade",
			cfg:                  SharedConfig{TunnelingEnabled: true},
			iptablesMasquerading: true,
			expect: []string{
				"-t nat -A CILIUM_POST_nat ! -d 10.244.0.0/16 -s 10.244.2.0/24 ! -o cilium_+ -m comment --comment cilium masquerade non-cluster -j MASQUERADE",
				"-t nat -A CILIUM_POST_nat -m mark --mark 0x00000a00/0x00000e00 -m comment --comment exclude proxy return traffic from masquerade -j ACCEPT",
				"-t nat -A CILIUM_POST_nat ! -s 10.244.2.0/24 ! -d 10.244.2.0/24 -o cilium_host -m comment --comment cilium host->cluster masquerade -j SNAT --to-source 10.244.2.33",
				"-t nat -A CILIUM_POST_nat -s 127.0.0.1 -o cilium_host -m comment --comment cilium host->cluster from 127.0.0.1 masquerade -j SNAT --to-source 10.244.2.33",
				hairpin,
			},
		},
	} {
		t.Run(tt.name, func(t *testing.T) {
			m := &manager{sharedCfg: tt.cfg}
			exclusion, allocRange, hostIP := "10.244.0.0/16", "10.244.2.0/24", "10.244.2.33"
			prog := &mockIptables{t: t, prog: "iptables"}
			m.ip4tables = prog
			if tt.ipv6 {
				exclusion, allocRange, hostIP = "fd00:10:244::/56", "fd00:10:244:2::/64", "fd00:10:244:2::33"
				prog = &mockIptables{t: t, prog: "ip6tables"}
				m.ip6tables = prog
			}
			for _, args := range tt.expect {
				prog.expectations = append(prog.expectations, expectation{args: args})
			}

			require.NoError(t, m.installPostNatRules(prog, tt.iptablesMasquerading, tt.bpfMasquerading,
				[]string{"eth0"}, "cilium_host", netip.MustParsePrefix(exclusion), allocRange, hostIP))
			require.NoError(t, prog.checkExpectations())
		})
	}
}

func TestNoTrackHostPorts(t *testing.T) {
	mockIp4tables := &mockIptables{t: t, prog: "iptables"}
	mockIp6tables := &mockIptables{t: t, prog: "ip6tables"}

	testMgr := &manager{
		haveIp6tables:        false,
		haveSocketMatch:      true,
		haveBPFSocketAssign:  false,
		ipEarlyDemuxDisabled: false,
		sharedCfg: SharedConfig{
			EnableIPv4: true,
			EnableIPv6: true,
		},
		ip4tables: mockIp4tables,
		ip6tables: mockIp6tables,
	}

	testState := make(noTrackHostPortsByPod)

	var testPod, testPod2 podAndNameSpace

	t.Run("test adding notrack host port", func(t *testing.T) {
		testPod = podAndNameSpace{namespace: "testns", podName: "testpod1"}
		ports := []string{"443/tcp"}

		mockIp4tables.expectations = append(mockIp4tables.expectations, []expectation{
			{args: "-t raw -A CILIUM_PRE_raw -p tcp --match multiport --dports 443 -m comment --comment cilium no-track-host-ports -j CT --notrack"},
			{args: "-t raw -A CILIUM_OUTPUT_raw -p tcp --match multiport --sports 443 -m comment --comment cilium no-track-host-ports return traffic -j CT --notrack"},
		}...)

		mockIp6tables.expectations = append(mockIp6tables.expectations, []expectation{
			{args: "-t raw -A CILIUM_PRE_raw -p tcp --match multiport --dports 443 -m comment --comment cilium no-track-host-ports -j CT --notrack"},
			{args: "-t raw -A CILIUM_OUTPUT_raw -p tcp --match multiport --sports 443 -m comment --comment cilium no-track-host-ports return traffic -j CT --notrack"},
		}...)

		assert.NoError(t, testMgr.setNoTrackHostPorts(testState, testPod, ports))
		assert.Contains(t, testState, testPod)

		// add a second time does not error out or trigger iptables commands
		assert.NoError(t, testMgr.setNoTrackHostPorts(testState, testPod, ports))

		// add same port entry for another pod, make sure we dont see any new iptables commands
		testPod2 = podAndNameSpace{namespace: "testns", podName: "testpod2"}
		assert.NoError(t, testMgr.setNoTrackHostPorts(testState, testPod2, ports))

		assert.Contains(t, testState, testPod)
		assert.Contains(t, testState, testPod2)

		// add another port. we expect to see the new rules being added, and then the 2 previous rules being deleted
		mockIp4tables.expectations = append(mockIp4tables.expectations, []expectation{
			{args: "-t raw -A CILIUM_PRE_raw -p tcp --match multiport --dports 443,999 -m comment --comment cilium no-track-host-ports -j CT --notrack"},
			{args: "-t raw -A CILIUM_OUTPUT_raw -p tcp --match multiport --sports 443,999 -m comment --comment cilium no-track-host-ports return traffic -j CT --notrack"},

			{args: "-t raw -D CILIUM_PRE_raw -p tcp --match multiport --dports 443 -m comment --comment cilium no-track-host-ports -j CT --notrack"},
			{args: "-t raw -D CILIUM_OUTPUT_raw -p tcp --match multiport --sports 443 -m comment --comment cilium no-track-host-ports return traffic -j CT --notrack"},
		}...)

		mockIp6tables.expectations = append(mockIp6tables.expectations, []expectation{
			{args: "-t raw -A CILIUM_PRE_raw -p tcp --match multiport --dports 443,999 -m comment --comment cilium no-track-host-ports -j CT --notrack"},
			{args: "-t raw -A CILIUM_OUTPUT_raw -p tcp --match multiport --sports 443,999 -m comment --comment cilium no-track-host-ports return traffic -j CT --notrack"},

			{args: "-t raw -D CILIUM_PRE_raw -p tcp --match multiport --dports 443 -m comment --comment cilium no-track-host-ports -j CT --notrack"},
			{args: "-t raw -D CILIUM_OUTPUT_raw -p tcp --match multiport --sports 443 -m comment --comment cilium no-track-host-ports return traffic -j CT --notrack"},
		}...)

		assert.NoError(t, testMgr.setNoTrackHostPorts(testState, testPod2, []string{"999/tcp", "443/tcp"}))
		assert.NoError(t, mockIp4tables.checkExpectations())
		assert.NoError(t, mockIp6tables.checkExpectations())
	})

	t.Run("test changing the protocol installs before deleting", func(t *testing.T) {
		mockIp4tables.expectations = []expectation{
			{args: "-t raw -A CILIUM_PRE_raw -p tcp --match multiport --dports 443 -m comment --comment cilium no-track-host-ports -j CT --notrack"},
			{args: "-t raw -A CILIUM_OUTPUT_raw -p tcp --match multiport --sports 443 -m comment --comment cilium no-track-host-ports return traffic -j CT --notrack"},

			{args: "-t raw -A CILIUM_PRE_raw -p udp --match multiport --dports 443 -m comment --comment cilium no-track-host-ports -j CT --notrack"},
			{args: "-t raw -A CILIUM_OUTPUT_raw -p udp --match multiport --sports 443 -m comment --comment cilium no-track-host-ports return traffic -j CT --notrack"},

			{args: "-t raw -D CILIUM_PRE_raw -p tcp --match multiport --dports 443,999 -m comment --comment cilium no-track-host-ports -j CT --notrack"},
			{args: "-t raw -D CILIUM_OUTPUT_raw -p tcp --match multiport --sports 443,999 -m comment --comment cilium no-track-host-ports return traffic -j CT --notrack"},
		}

		mockIp6tables.expectations = []expectation{
			{args: "-t raw -A CILIUM_PRE_raw -p tcp --match multiport --dports 443 -m comment --comment cilium no-track-host-ports -j CT --notrack"},
			{args: "-t raw -A CILIUM_OUTPUT_raw -p tcp --match multiport --sports 443 -m comment --comment cilium no-track-host-ports return traffic -j CT --notrack"},

			{args: "-t raw -A CILIUM_PRE_raw -p udp --match multiport --dports 443 -m comment --comment cilium no-track-host-ports -j CT --notrack"},
			{args: "-t raw -A CILIUM_OUTPUT_raw -p udp --match multiport --sports 443 -m comment --comment cilium no-track-host-ports return traffic -j CT --notrack"},

			{args: "-t raw -D CILIUM_PRE_raw -p tcp --match multiport --dports 443,999 -m comment --comment cilium no-track-host-ports -j CT --notrack"},
			{args: "-t raw -D CILIUM_OUTPUT_raw -p tcp --match multiport --sports 443,999 -m comment --comment cilium no-track-host-ports return traffic -j CT --notrack"},
		}

		assert.NoError(t, testMgr.setNoTrackHostPorts(testState, testPod2, []string{"443/udp"}))
		assert.NoError(t, mockIp4tables.checkExpectations())
		assert.NoError(t, mockIp6tables.checkExpectations())
	})

	t.Run("test empty ports annotation", func(t *testing.T) {
		testPod3 := podAndNameSpace{namespace: "123", podName: "321"}
		mockIp4tables.expectations = []expectation{
			{args: "-t raw -A CILIUM_PRE_raw -p udp --match multiport --dports 443,8123 -m comment --comment cilium no-track-host-ports -j CT --notrack"},
			{args: "-t raw -A CILIUM_OUTPUT_raw -p udp --match multiport --sports 443,8123 -m comment --comment cilium no-track-host-ports return traffic -j CT --notrack"},

			{args: "-t raw -D CILIUM_PRE_raw -p udp --match multiport --dports 443 -m comment --comment cilium no-track-host-ports -j CT --notrack"},
			{args: "-t raw -D CILIUM_OUTPUT_raw -p udp --match multiport --sports 443 -m comment --comment cilium no-track-host-ports return traffic -j CT --notrack"},
		}

		mockIp6tables.expectations = []expectation{
			{args: "-t raw -A CILIUM_PRE_raw -p udp --match multiport --dports 443,8123 -m comment --comment cilium no-track-host-ports -j CT --notrack"},
			{args: "-t raw -A CILIUM_OUTPUT_raw -p udp --match multiport --sports 443,8123 -m comment --comment cilium no-track-host-ports return traffic -j CT --notrack"},

			{args: "-t raw -D CILIUM_PRE_raw -p udp --match multiport --dports 443 -m comment --comment cilium no-track-host-ports -j CT --notrack"},
			{args: "-t raw -D CILIUM_OUTPUT_raw -p udp --match multiport --sports 443 -m comment --comment cilium no-track-host-ports return traffic -j CT --notrack"},
		}

		assert.NoError(t, testMgr.setNoTrackHostPorts(testState, testPod3, []string{"8123/udp"}))

		mockIp4tables.expectations = append(mockIp4tables.expectations, []expectation{
			{args: "-t raw -A CILIUM_PRE_raw -p udp --match multiport --dports 443 -m comment --comment cilium no-track-host-ports -j CT --notrack"},
			{args: "-t raw -A CILIUM_OUTPUT_raw -p udp --match multiport --sports 443 -m comment --comment cilium no-track-host-ports return traffic -j CT --notrack"},

			{args: "-t raw -D CILIUM_PRE_raw -p udp --match multiport --dports 443,8123 -m comment --comment cilium no-track-host-ports -j CT --notrack"},
			{args: "-t raw -D CILIUM_OUTPUT_raw -p udp --match multiport --sports 443,8123 -m comment --comment cilium no-track-host-ports return traffic -j CT --notrack"},
		}...)

		mockIp6tables.expectations = append(mockIp6tables.expectations, []expectation{
			{args: "-t raw -A CILIUM_PRE_raw -p udp --match multiport --dports 443 -m comment --comment cilium no-track-host-ports -j CT --notrack"},
			{args: "-t raw -A CILIUM_OUTPUT_raw -p udp --match multiport --sports 443 -m comment --comment cilium no-track-host-ports return traffic -j CT --notrack"},

			{args: "-t raw -D CILIUM_PRE_raw -p udp --match multiport --dports 443,8123 -m comment --comment cilium no-track-host-ports -j CT --notrack"},
			{args: "-t raw -D CILIUM_OUTPUT_raw -p udp --match multiport --sports 443,8123 -m comment --comment cilium no-track-host-ports return traffic -j CT --notrack"},
		}...)

		// empty port should trigger a delete-like behaviour
		assert.NoError(t, testMgr.setNoTrackHostPorts(testState, testPod3, strings.Split("", "/")))

		assert.NoError(t, mockIp4tables.checkExpectations())
		assert.NoError(t, mockIp6tables.checkExpectations())
	})

	t.Run("test deleting notrack host port", func(t *testing.T) {
		mockIp4tables.expectations = []expectation{
			{args: "-t raw -D CILIUM_PRE_raw -p udp --match multiport --dports 443 -m comment --comment cilium no-track-host-ports -j CT --notrack"},
			{args: "-t raw -D CILIUM_OUTPUT_raw -p udp --match multiport --sports 443 -m comment --comment cilium no-track-host-ports return traffic -j CT --notrack"},
		}

		mockIp6tables.expectations = []expectation{
			{args: "-t raw -D CILIUM_PRE_raw -p udp --match multiport --dports 443 -m comment --comment cilium no-track-host-ports -j CT --notrack"},
			{args: "-t raw -D CILIUM_OUTPUT_raw -p udp --match multiport --sports 443 -m comment --comment cilium no-track-host-ports return traffic -j CT --notrack"},
		}

		assert.NoError(t, testMgr.removeNoTrackHostPorts(testState, testPod2))

		// now we update the previous one with an empty set. should cause rules to be deleted since this pod is the last reference for port 443
		mockIp4tables.expectations = append(mockIp4tables.expectations, []expectation{
			{args: "-t raw -D CILIUM_PRE_raw -p tcp --match multiport --dports 443 -m comment --comment cilium no-track-host-ports -j CT --notrack"},
			{args: "-t raw -D CILIUM_OUTPUT_raw -p tcp --match multiport --sports 443 -m comment --comment cilium no-track-host-ports return traffic -j CT --notrack"},
		}...)

		mockIp6tables.expectations = append(mockIp6tables.expectations, []expectation{
			{args: "-t raw -D CILIUM_PRE_raw -p tcp --match multiport --dports 443 -m comment --comment cilium no-track-host-ports -j CT --notrack"},
			{args: "-t raw -D CILIUM_OUTPUT_raw -p tcp --match multiport --sports 443 -m comment --comment cilium no-track-host-ports return traffic -j CT --notrack"},
		}...)

		assert.NoError(t, testMgr.setNoTrackHostPorts(testState, testPod, nil))

		assert.NoError(t, mockIp4tables.checkExpectations())
		assert.NoError(t, mockIp6tables.checkExpectations())
		assert.Empty(t, testState)
	})
}

func TestReplaceNoTrackHostPortRulesDoesNotCleanupOnInstallFailure(t *testing.T) {
	installErr := errors.New("install failed")
	mockIp4tables := &mockIptables{
		t:    t,
		prog: "iptables",
		expectations: []expectation{
			{args: "-t raw -A CILIUM_PRE_raw -p udp --match multiport --dports 53 -m comment --comment cilium no-track-host-ports -j CT --notrack"},
			{
				args: "-t raw -A CILIUM_OUTPUT_raw -p udp --match multiport --sports 53 -m comment --comment cilium no-track-host-ports return traffic -j CT --notrack",
				err:  installErr,
			},
		},
	}
	testMgr := &manager{
		sharedCfg: SharedConfig{EnableIPv4: true},
		ip4tables: mockIp4tables,
	}

	// No delete commands are expected: failed installation must leave the old
	// TCP rules in place for full reconciliation.
	err := testMgr.replaceNoTrackHostPortRules(
		map[loadbalancer.L4Type][]uint16{loadbalancer.TCP: {80}},
		map[loadbalancer.L4Type][]uint16{loadbalancer.UDP: {53}},
	)
	require.ErrorIs(t, err, installErr)
	require.NoError(t, mockIp4tables.checkExpectations())
}

func TestEncryptionRules(t *testing.T) {
	mockIp4tables := &mockIptables{t: t, prog: "iptables"}
	mockIp6tables := &mockIptables{t: t, prog: "ip6tables"}

	testMgr := &manager{
		haveSocketMatch:      true,
		haveBPFSocketAssign:  false,
		ipEarlyDemuxDisabled: false,
		sharedCfg: SharedConfig{
			EnableIPv4:  true,
			EnableIPv6:  true,
			EnableIPSec: true,
		},
		ip4tables: mockIp4tables,
		ip6tables: mockIp6tables,
	}
	t.Run("test adding iptables rules for ipsec encryption", func(t *testing.T) {

		mockIp4tables.expectations = []expectation{
			{args: "-t filter -A CILIUM_INPUT -m mark --mark 0x00000e00/0x00000f00 -m comment --comment exclude encrypt/decrypt marks from filter CILIUM_INPUT chain -j ACCEPT"},
			{args: "-t filter -A CILIUM_INPUT -m mark --mark 0x00000d00/0x00000f00 -m comment --comment exclude encrypt/decrypt marks from filter CILIUM_INPUT chain -j ACCEPT"},
			{args: "-t filter -A CILIUM_OUTPUT -m mark --mark 0x00000e00/0x00000f00 -m comment --comment exclude encrypt/decrypt marks from filter CILIUM_OUTPUT chain -j ACCEPT"},
			{args: "-t filter -A CILIUM_OUTPUT -m mark --mark 0x00000d00/0x00000f00 -m comment --comment exclude encrypt/decrypt marks from filter CILIUM_OUTPUT chain -j ACCEPT"},
			{args: "-t nat -A CILIUM_POST_nat -m mark --mark 0x00000e00/0x00000f00 -m comment --comment exclude encrypt/decrypt marks from nat CILIUM_POST_nat chain -j ACCEPT"},
			{args: "-t nat -A CILIUM_POST_nat -m mark --mark 0x00000d00/0x00000f00 -m comment --comment exclude encrypt/decrypt marks from nat CILIUM_POST_nat chain -j ACCEPT"},
			{args: "-t nat -A CILIUM_OUTPUT_nat -m mark --mark 0x00000e00/0x00000f00 -m comment --comment exclude encrypt/decrypt marks from nat CILIUM_OUTPUT_nat chain -j ACCEPT"},
			{args: "-t nat -A CILIUM_OUTPUT_nat -m mark --mark 0x00000d00/0x00000f00 -m comment --comment exclude encrypt/decrypt marks from nat CILIUM_OUTPUT_nat chain -j ACCEPT"},
			{args: "-t nat -A CILIUM_PRE_nat -m mark --mark 0x00000e00/0x00000f00 -m comment --comment exclude encrypt/decrypt marks from nat CILIUM_PRE_nat chain -j ACCEPT"},
			{args: "-t nat -A CILIUM_PRE_nat -m mark --mark 0x00000d00/0x00000f00 -m comment --comment exclude encrypt/decrypt marks from nat CILIUM_PRE_nat chain -j ACCEPT"},
			{args: "-t filter -A CILIUM_FORWARD -m mark --mark 0x00000e00/0x00000f00 -m comment --comment exclude encrypt/decrypt marks from filter CILIUM_FORWARD chain -j ACCEPT"},
			{args: "-t filter -A CILIUM_FORWARD -m mark --mark 0x00000d00/0x00000f00 -m comment --comment exclude encrypt/decrypt marks from filter CILIUM_FORWARD chain -j ACCEPT"},
		}

		mockIp6tables.expectations = []expectation{
			{args: "-t filter -A CILIUM_INPUT -m mark --mark 0x00000e00/0x00000f00 -m comment --comment exclude encrypt/decrypt marks from filter CILIUM_INPUT chain -j ACCEPT"},
			{args: "-t filter -A CILIUM_INPUT -m mark --mark 0x00000d00/0x00000f00 -m comment --comment exclude encrypt/decrypt marks from filter CILIUM_INPUT chain -j ACCEPT"},
			{args: "-t filter -A CILIUM_OUTPUT -m mark --mark 0x00000e00/0x00000f00 -m comment --comment exclude encrypt/decrypt marks from filter CILIUM_OUTPUT chain -j ACCEPT"},
			{args: "-t filter -A CILIUM_OUTPUT -m mark --mark 0x00000d00/0x00000f00 -m comment --comment exclude encrypt/decrypt marks from filter CILIUM_OUTPUT chain -j ACCEPT"},
			{args: "-t nat -A CILIUM_POST_nat -m mark --mark 0x00000e00/0x00000f00 -m comment --comment exclude encrypt/decrypt marks from nat CILIUM_POST_nat chain -j ACCEPT"},
			{args: "-t nat -A CILIUM_POST_nat -m mark --mark 0x00000d00/0x00000f00 -m comment --comment exclude encrypt/decrypt marks from nat CILIUM_POST_nat chain -j ACCEPT"},
			{args: "-t filter -A CILIUM_FORWARD -m mark --mark 0x00000e00/0x00000f00 -m comment --comment exclude encrypt/decrypt marks from filter CILIUM_FORWARD chain -j ACCEPT"},
			{args: "-t filter -A CILIUM_FORWARD -m mark --mark 0x00000d00/0x00000f00 -m comment --comment exclude encrypt/decrypt marks from filter CILIUM_FORWARD chain -j ACCEPT"},
		}

		assert.NoError(t, testMgr.addCiliumAcceptEncryptionRules())
		assert.NoError(t, mockIp4tables.checkExpectations())
		assert.NoError(t, mockIp6tables.checkExpectations())

		mockIp4tables.expectations = []expectation{
			{args: "-t raw -I CILIUM_PRE_raw -m mark --mark 0x00000d00/0x00000f00 -m comment --comment cilium-encryption-notrack: -j CT --notrack"},
			{args: "-t raw -I CILIUM_PRE_raw -m mark --mark 0x00000e00/0x00000f00 -m comment --comment cilium-encryption-notrack: -j CT --notrack"},
			{args: "-t raw -I CILIUM_OUTPUT_raw -m mark --mark 0x00000d00/0x00000f00 -m comment --comment cilium-encryption-notrack: -j CT --notrack"},
			{args: "-t raw -I CILIUM_OUTPUT_raw -m mark --mark 0x00000e00/0x00000f00 -m comment --comment cilium-encryption-notrack: -j CT --notrack"},
		}

		mockIp6tables.expectations = []expectation{
			{args: "-t raw -I CILIUM_PRE_raw -m mark --mark 0x00000d00/0x00000f00 -m comment --comment cilium-encryption-notrack: -j CT --notrack"},
			{args: "-t raw -I CILIUM_PRE_raw -m mark --mark 0x00000e00/0x00000f00 -m comment --comment cilium-encryption-notrack: -j CT --notrack"},
			{args: "-t raw -I CILIUM_OUTPUT_raw -m mark --mark 0x00000d00/0x00000f00 -m comment --comment cilium-encryption-notrack: -j CT --notrack"},
			{args: "-t raw -I CILIUM_OUTPUT_raw -m mark --mark 0x00000e00/0x00000f00 -m comment --comment cilium-encryption-notrack: -j CT --notrack"},
		}

		assert.NoError(t, testMgr.addCiliumNoTrackEncryptionRules())
		assert.NoError(t, mockIp4tables.checkExpectations())
		assert.NoError(t, mockIp6tables.checkExpectations())
	})

	t.Run("test adding iptables rules for wireguard encryption", func(t *testing.T) {
		testMgr.sharedCfg = SharedConfig{
			EnableIPv4:      true,
			EnableIPv6:      true,
			EnableWireguard: true,
		}

		port := wgTypes.ListenPort
		expected := "%s -A %s -p udp --dport %d -m comment --comment %s"

		mockIp4tables.expectations = []expectation{
			{args: fmt.Sprintf(expected, "-t raw", "CILIUM_PRE_raw", port, "cilium: NOTRACK for wireguard traffic -j CT --notrack")},
			{args: fmt.Sprintf(expected, "-t raw", "CILIUM_OUTPUT_raw", port, "cilium: NOTRACK for wireguard traffic -j CT --notrack")},
		}

		mockIp6tables.expectations = mockIp4tables.expectations

		assert.NoError(t, testMgr.addCiliumNoTrackEncryptionRules())
		assert.NoError(t, mockIp4tables.checkExpectations())
		assert.NoError(t, mockIp6tables.checkExpectations())

		mockIp4tables.expectations = []expectation{
			{args: fmt.Sprintf(expected, "-t filter", "CILIUM_OUTPUT", port, "cilium: ACCEPT for wireguard traffic -j ACCEPT")},
			{args: fmt.Sprintf(expected, "-t filter", "CILIUM_INPUT", port, "cilium: ACCEPT for wireguard traffic -j ACCEPT")},
		}

		mockIp6tables.expectations = mockIp4tables.expectations

		assert.NoError(t, testMgr.addCiliumAcceptEncryptionRules())
		assert.NoError(t, mockIp4tables.checkExpectations())
		assert.NoError(t, mockIp6tables.checkExpectations())
	})
}

// TestAddNoTrackPodTrafficRules verifies that when InstallNoConntrackIptRules
// is enabled, addNoTrackPodTrafficRules generates the correct iptables rules
// to skip conntrack for pod traffic in both CILIUM_PRE_raw and
// CILIUM_OUTPUT_raw chains. This covers the "Skip conntrack for pod traffic"
// scenario previously tested by K8sDatapathConfig.
func TestAddNoTrackPodTrafficRules(t *testing.T) {
	podsCIDR := "10.0.0.0/16"

	mockIp4 := &mockIptables{
		t:    t,
		prog: "iptables",
		expectations: []expectation{
			// CILIUM_PRE_raw -s podsCIDR
			{args: "-t raw -I CILIUM_PRE_raw -s 10.0.0.0/16 -m comment --comment cilium: NOTRACK for pod traffic -j CT --notrack"},
			// CILIUM_PRE_raw -d podsCIDR
			{args: "-t raw -I CILIUM_PRE_raw -d 10.0.0.0/16 -m comment --comment cilium: NOTRACK for pod traffic -j CT --notrack"},
			// CILIUM_OUTPUT_raw -s podsCIDR
			{args: "-t raw -I CILIUM_OUTPUT_raw -s 10.0.0.0/16 -m comment --comment cilium: NOTRACK for pod traffic -j CT --notrack"},
			// CILIUM_OUTPUT_raw -d podsCIDR
			{args: "-t raw -I CILIUM_OUTPUT_raw -d 10.0.0.0/16 -m comment --comment cilium: NOTRACK for pod traffic -j CT --notrack"},
		},
	}

	testMgr := &manager{
		sharedCfg: SharedConfig{
			InstallNoConntrackIptRules: true,
			EnableIPv4:                 true,
		},
		ip4tables: mockIp4,
	}

	err := testMgr.addNoTrackPodTrafficRules(mockIp4, podsCIDR)
	assert.NoError(t, err)
	assert.NoError(t, mockIp4.checkExpectations())
}

func endpointNoTrackExpectations(cmd, ip, proto, port string) []expectation {
	// Spelled out rather than built with formatComment: deriving the expected
	// value from the helper under test would assert nothing.
	const (
		notrack = "cilium: NOTRACK for node-local-dns"
		accept  = "cilium: ACCEPT for node-local-dns"
	)
	return []expectation{
		{args: fmt.Sprintf("-t raw %s CILIUM_PRE_raw -p %s -d %s --dport %s -m comment --comment %s -j CT --notrack", cmd, proto, ip, port, notrack)},
		{args: fmt.Sprintf("-t filter %s CILIUM_FORWARD -p %s -d %s --dport %s -m comment --comment %s -j ACCEPT", cmd, proto, ip, port, accept)},
		{args: fmt.Sprintf("-t raw %s CILIUM_PRE_raw -p %s -s %s --sport %s -m comment --comment %s -j CT --notrack", cmd, proto, ip, port, notrack)},
		{args: fmt.Sprintf("-t filter %s CILIUM_FORWARD -p %s -s %s --sport %s -m comment --comment %s -j ACCEPT", cmd, proto, ip, port, accept)},
		{args: fmt.Sprintf("-t raw %s CILIUM_OUTPUT_raw -p %s -d %s --dport %s -m comment --comment %s -j CT --notrack", cmd, proto, ip, port, notrack)},
		{args: fmt.Sprintf("-t filter %s CILIUM_OUTPUT -p %s -d %s --dport %s -m comment --comment %s -j ACCEPT", cmd, proto, ip, port, accept)},
		{args: fmt.Sprintf("-t filter %s CILIUM_INPUT -p %s -s %s --sport %s -m comment --comment %s -j ACCEPT", cmd, proto, ip, port, accept)},
		{args: fmt.Sprintf("-t raw %s CILIUM_OUTPUT_raw -p %s -s %s --sport %s -m comment --comment %s -j CT --notrack", cmd, proto, ip, port, notrack)},
		{args: fmt.Sprintf("-t filter %s CILIUM_OUTPUT -p %s -s %s --sport %s -m comment --comment %s -j ACCEPT", cmd, proto, ip, port, accept)},
		{args: fmt.Sprintf("-t filter %s CILIUM_INPUT -p %s -d %s --dport %s -m comment --comment %s -j ACCEPT", cmd, proto, ip, port, accept)},
	}
}

// TestEndpointNoTrackRules covers the exact rule set emitted for one address,
// protocol and port.
func TestEndpointNoTrackRules(t *testing.T) {
	tests := []struct {
		name      string
		prog      string
		cmd       string
		ip        string
		port      *loadbalancer.L4Addr
		wantProto string
		wantPort  string
		failAt    []int
	}{
		{
			name:      "add rules for a non-default port",
			prog:      "iptables",
			cmd:       "-A",
			ip:        "10.0.0.1",
			port:      &loadbalancer.L4Addr{Protocol: loadbalancer.TCP, Port: 5353},
			wantProto: "tcp",
			wantPort:  "5353",
		},
		{
			name:      "delete rules matching the comment used to add them",
			prog:      "iptables",
			cmd:       "-D",
			ip:        "10.0.0.1",
			port:      &loadbalancer.L4Addr{Protocol: loadbalancer.UDP, Port: 53},
			wantProto: "udp",
			wantPort:  "53",
		},
		{
			name:      "every failure is reported",
			prog:      "iptables",
			cmd:       "-A",
			ip:        "10.0.0.1",
			port:      &loadbalancer.L4Addr{Protocol: loadbalancer.TCP, Port: 53},
			wantProto: "tcp",
			wantPort:  "53",
			failAt:    []int{0, 4},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			exp := endpointNoTrackExpectations(tt.cmd, tt.ip, tt.wantProto, tt.wantPort)
			wantErrs := make([]error, 0, len(tt.failAt))
			for _, i := range tt.failAt {
				e := fmt.Errorf("rule %d failed", i)
				exp[i].err = e
				wantErrs = append(wantErrs, e)
			}

			mockProg := &mockIptables{t: t, prog: tt.prog, expectations: exp}
			testMgr := &manager{logger: hivetest.Logger(t)}

			err := testMgr.endpointNoTrackRules(mockProg, tt.cmd, tt.ip, tt.port)
			if len(wantErrs) == 0 {
				require.NoError(t, err)
			}
			for _, wantErr := range wantErrs {
				require.ErrorIs(t, err, wantErr)
			}
			require.NoError(t, mockProg.checkExpectations())
		})
	}
}

// TestInstallRemoveNoTrackRules covers the paths driven by the
// "policy.cilium.io/no-track-port" annotation.
func TestInstallRemoveNoTrackRules(t *testing.T) {
	const port = 53

	v4Rules := func(cmd string) []expectation {
		return append(
			endpointNoTrackExpectations(cmd, "10.0.0.1", "tcp", "53"),
			endpointNoTrackExpectations(cmd, "10.0.0.1", "udp", "53")...,
		)
	}
	v6Rules := func(cmd string) []expectation {
		return append(
			endpointNoTrackExpectations(cmd, "fd00::1", "tcp", "53"),
			endpointNoTrackExpectations(cmd, "fd00::1", "udp", "53")...,
		)
	}

	t.Run("install and remove", func(t *testing.T) {
		mockIp4tables := &mockIptables{t: t, prog: "iptables", expectations: append(v4Rules("-A"), v4Rules("-D")...)}
		mockIp6tables := &mockIptables{t: t, prog: "ip6tables", expectations: append(v6Rules("-A"), v6Rules("-D")...)}

		testMgr := &manager{
			logger: hivetest.Logger(t),
			sharedCfg: SharedConfig{
				InstallIptRules: true,
				EnableIPv4:      true,
				EnableIPv6:      true,
			},
			ip4tables: mockIp4tables,
			ip6tables: mockIp6tables,
		}

		require.NoError(t, testMgr.installNoTrackRules(netip.MustParseAddr("10.0.0.1"), port))
		require.NoError(t, testMgr.removeNoTrackRules(netip.MustParseAddr("10.0.0.1"), port))
		require.NoError(t, mockIp4tables.checkExpectations())

		require.NoError(t, testMgr.installNoTrackRules(netip.MustParseAddr("fd00::1"), port))
		require.NoError(t, testMgr.removeNoTrackRules(netip.MustParseAddr("fd00::1"), port))
		require.NoError(t, mockIp6tables.checkExpectations())
	})

	t.Run("skipped for ipv4 when conntrack is already skipped for all pod traffic", func(t *testing.T) {
		mockIp4tables := &mockIptables{t: t, prog: "iptables"}

		testMgr := &manager{
			logger: hivetest.Logger(t),
			sharedCfg: SharedConfig{
				InstallIptRules:            true,
				InstallNoConntrackIptRules: true,
				EnableIPv4:                 true,
			},
			ip4tables: mockIp4tables,
		}

		require.NoError(t, testMgr.installNoTrackRules(netip.MustParseAddr("10.0.0.1"), port))
		require.NoError(t, testMgr.removeNoTrackRules(netip.MustParseAddr("10.0.0.1"), port))
		require.NoError(t, mockIp4tables.checkExpectations())
	})

	t.Run("not skipped for ipv6 when conntrack is already skipped for all pod traffic", func(t *testing.T) {
		mockIp6tables := &mockIptables{t: t, prog: "ip6tables", expectations: append(v6Rules("-A"), v6Rules("-D")...)}

		testMgr := &manager{
			logger: hivetest.Logger(t),
			sharedCfg: SharedConfig{
				InstallIptRules:            true,
				InstallNoConntrackIptRules: true,
				EnableIPv4:                 true,
				EnableIPv6:                 true,
			},
			ip6tables: mockIp6tables,
		}

		require.NoError(t, testMgr.installNoTrackRules(netip.MustParseAddr("fd00::1"), port))
		require.NoError(t, testMgr.removeNoTrackRules(netip.MustParseAddr("fd00::1"), port))
		require.NoError(t, mockIp6tables.checkExpectations())
	})

	t.Run("skipped when iptables rules are disabled", func(t *testing.T) {
		mockIp4tables := &mockIptables{t: t, prog: "iptables"}

		testMgr := &manager{
			logger:    hivetest.Logger(t),
			sharedCfg: SharedConfig{EnableIPv4: true},
			ip4tables: mockIp4tables,
		}

		require.NoError(t, testMgr.installNoTrackRules(netip.MustParseAddr("10.0.0.1"), port))
		require.NoError(t, testMgr.removeNoTrackRules(netip.MustParseAddr("10.0.0.1"), port))
		require.NoError(t, mockIp4tables.checkExpectations())
	})
}

// TestAllEgressMasqueradeCmdsRandomFully specifically tests the --random-fully
// flag in masquerade rules, covering the iptables masquerading scenario
// previously tested by K8sDatapathConfig Encapsulation context.
func TestAllEgressMasqueradeCmdsRandomFully(t *testing.T) {
	allocRange := "10.0.0.0/16"
	snatDstExclusionCIDR := "192.168.0.0/16"

	// Without --random-fully
	cmdsWithout := allEgressMasqueradeCmds(allocRange, snatDstExclusionCIDR, nil, false)
	for _, cmd := range cmdsWithout {
		assert.NotContains(t, cmd, "--random-fully",
			"Expected no --random-fully when disabled")
	}

	// With --random-fully
	cmdsWith := allEgressMasqueradeCmds(allocRange, snatDstExclusionCIDR, nil, true)
	for _, cmd := range cmdsWith {
		assert.Contains(t, cmd, "--random-fully",
			"Expected --random-fully when enabled")
	}

	// With --random-fully and specific masquerade interfaces
	cmdsMultiIface := allEgressMasqueradeCmds(allocRange, snatDstExclusionCIDR,
		[]string{"eth0", "ens5"}, true)
	assert.Len(t, cmdsMultiIface, 2, "Expected one rule per masquerade interface")
	for _, cmd := range cmdsMultiIface {
		assert.Contains(t, cmd, "--random-fully",
			"Expected --random-fully when enabled with multiple interfaces")
	}
}

func TestInstallMasqueradeRouteSourceRules(t *testing.T) {
	routes := []netlink.Route{
		{Dst: mustParseCIDR("0.0.0.0/0"), Src: net.ParseIP("198.18.4.4"), LinkIndex: 0, Family: 2},
		{Dst: mustParseCIDR("10.0.0.0/16"), Src: net.ParseIP("10.0.0.1"), LinkIndex: 5, Family: 2},
		{Dst: mustParseCIDR("10.0.1.0/24"), Src: net.ParseIP("10.0.1.1"), LinkIndex: 5, Family: 2},
	}

	mockProg := &mockIptables{t: t, prog: "iptables", expectations: []expectation{
		{args: "-t nat -A CILIUM_POST_nat -s 11.0.0.0/24 -d 10.0.1.0/24 -o eth0 -m comment --comment cilium snat non-cluster via source route -j SNAT --to-source 10.0.1.1"},
		{args: "-t nat -A CILIUM_POST_nat -s 11.0.0.0/24 -d 10.0.0.0/16 -o eth0 -m comment --comment cilium snat non-cluster via source route -j SNAT --to-source 10.0.0.1"},
		{args: "-t nat -A CILIUM_POST_nat -s 11.0.0.0/24 ! -d 11.0.0.0/24 ! -o cilium_+ -m comment --comment cilium snat non-cluster via source route -j SNAT --to-source 198.18.4.4"},
	}}

	linkByIndex := func(index int) (netlink.Link, error) {
		return &netlink.Dummy{LinkAttrs: netlink.LinkAttrs{Name: "eth0", Index: 5}}, nil
	}

	mgr := &manager{}
	err := mgr.installMasqueradeRouteSourceRules(
		mockProg, routes, linkByIndex,
		[]string{"eth0"}, netip.MustParsePrefix("11.0.0.0/24"), "11.0.0.0/24",
	)
	require.NoError(t, err)
	require.NoError(t, mockProg.checkExpectations())
}
func mustParseCIDR(s string) *net.IPNet {
	_, n, err := net.ParseCIDR(s)
	if err != nil {
		panic(err)
	}
	return n
}

func TestInstallInboundProxyRules(t *testing.T) {
	t.Run("socket match enabled", func(t *testing.T) {
		mock := &mockIptables{t: t, prog: "iptables"}
		mgr := &manager{
			haveSocketMatch: true,
		}

		mock.expectations = []expectation{
			{args: strings.Join(mgr.inboundProxyNotrackRule("-A"), " ")},
			{args: strings.Join(mgr.inboundProxyRedirectRule("-A"), " ")},
		}

		require.NoError(t, mgr.installInboundProxyRules(mock))
		require.NoError(t, mock.checkExpectations())
	})

	t.Run("socket match disabled", func(t *testing.T) {
		mock := &mockIptables{t: t, prog: "iptables"}
		mgr := &manager{
			haveSocketMatch: false,
		}

		require.NoError(t, mgr.installInboundProxyRules(mock))
		require.NoError(t, mock.checkExpectations())
	})

	t.Run("notrack installation failure", func(t *testing.T) {
		mock := &mockIptables{t: t, prog: "iptables"}
		mgr := &manager{
			haveSocketMatch: true,
		}

		expectedErr := errors.New("notrack installation failed")
		mock.expectations = []expectation{
			{
				args: strings.Join(mgr.inboundProxyNotrackRule("-A"), " "),
				err:  expectedErr,
			},
		}

		require.ErrorIs(t, mgr.installInboundProxyRules(mock), expectedErr)
		require.NoError(t, mock.checkExpectations())
	})

	t.Run("redirect installation failure", func(t *testing.T) {
		mock := &mockIptables{t: t, prog: "iptables"}
		mgr := &manager{
			haveSocketMatch: true,
		}

		expectedErr := errors.New("redirect installation failed")
		mock.expectations = []expectation{
			{
				args: strings.Join(mgr.inboundProxyNotrackRule("-A"), " "),
			},
			{
				args: strings.Join(mgr.inboundProxyRedirectRule("-A"), " "),
				err:  expectedErr,
			},
		}

		require.ErrorIs(t, mgr.installInboundProxyRules(mock), expectedErr)
		require.NoError(t, mock.checkExpectations())
	})
}
