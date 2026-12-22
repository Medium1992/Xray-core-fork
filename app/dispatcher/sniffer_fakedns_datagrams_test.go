package dispatcher

import (
	"bytes"
	"context"
	"testing"

	"github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/common/session"
)

// poolWithoutDomains has every address in its pool and a domain for none.
type poolWithoutDomains struct{}

func (poolWithoutDomains) GetFakeIPForDomain(string) []net.Address              { return nil }
func (poolWithoutDomains) GetFakeIPForDomain3(string, bool, bool) []net.Address { return nil }
func (poolWithoutDomains) GetDomainFromFakeDNS(net.Address) string              { return "" }
func (poolWithoutDomains) IsIPInIPPool(net.Address) bool                        { return true }

// With "fakedns+others", a flow to a fake address the engine has no domain
// for is sniffed by the other sniffers through a wrapper, which must hand the
// sniffers that read datagrams apart the datagrams too: two uTP SYNs or a
// Discord request read in one batch are still told.
func TestFakeDNSThenOthersSniffsDatagramsApart(t *testing.T) {
	wrapper := newFakeDNSThenOthers(poolWithoutDomains{}, defaultProtocolSniffers)
	ctx := session.ContextWithOutbounds(context.Background(), []*session.Outbound{{
		Target: net.UDPDestination(net.ParseAddress("198.18.0.1"), 6881),
	}})
	for name, tc := range map[string]struct {
		datagrams [][]byte
		protocol  string
	}{
		"uTP SYN twice":     {[][]byte{vUTPSYN(), vUTPSYN()}, "bittorrent"},
		"Discord, then RTP": {[][]byte{discordIPDiscovery(), make([]byte, 60)}, "discordrtc"},
	} {
		t.Run(name, func(t *testing.T) {
			result, err := wrapper.datagramSniffer(ctx, bytes.Join(tc.datagrams, nil), tc.datagrams)
			others, ok := result.(DNSThenOthersSniffResult)
			if err != nil || !ok || others.protocolOriginalName != tc.protocol {
				t.Fatalf("sniffed %v, %v; want %s", result, err, tc.protocol)
			}
		})
	}
}
