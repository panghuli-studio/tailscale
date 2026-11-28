// Copyright (c) Tailscale Inc & contributors
// SPDX-License-Identifier: BSD-3-Clause

package derphttp

import (
	"context"
	"net"
	"sync/atomic"
	"testing"

	"github.com/metacubex/tailscale/net/netmon"
	"github.com/metacubex/tailscale/tailcfg"
)

type closeTrackingConn struct {
	net.Conn
	closed atomic.Bool
}

func (c *closeTrackingConn) Close() error {
	c.closed.Store(true)
	return c.Conn.Close()
}

// TestDialRegionTLSClosesConnOnHandshakeError covers a dialer (such as a proxy
// tunnel) that connects but whose peer drops the TLS handshake: the dialed
// conn must be closed, or every netcheck HTTPS probe leaks one.
func TestDialRegionTLSClosesConnOnHandshakeError(t *testing.T) {
	var dialed *closeTrackingConn
	c := NewNetcheckClient(t.Logf, netmon.NewStatic())
	c.SetURLDialer(func(ctx context.Context, network, addr string) (net.Conn, error) {
		client, server := net.Pipe()
		go func() {
			buf := make([]byte, 4096)
			server.Read(buf)
			server.Close()
		}()
		dialed = &closeTrackingConn{Conn: client}
		return dialed, nil
	})
	reg := &tailcfg.DERPRegion{
		RegionID: 900,
		Nodes:    []*tailcfg.DERPNode{{Name: "900a", RegionID: 900, HostName: "derp.invalid", IPv4: "192.0.2.1", IPv6: "none"}},
	}
	_, _, _, err := c.DialRegionTLS(context.Background(), reg)
	if err == nil {
		t.Fatal("DialRegionTLS succeeded; want handshake error")
	}
	if dialed == nil {
		t.Fatal("dialer was not called")
	}
	if !dialed.closed.Load() {
		t.Fatal("dialed conn left open after TLS handshake error")
	}
}
