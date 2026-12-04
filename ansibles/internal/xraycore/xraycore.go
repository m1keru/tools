// Package xraycore runs Xray inside this process.
package xraycore

import (
	"bytes"
	"context"
	"net"

	xnet "github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/core"
	_ "github.com/xtls/xray-core/main/distro/all"
)

// Instance is a running Xray core.
type Instance interface {
	Close() error
	// Dial opens a connection through the core's own routing, the way
	// traffic from an inbound would go.
	Dial(ctx context.Context, network, addr string) (net.Conn, error)
}

type instance struct{ x *core.Instance }

// Start loads a JSON config and starts a core with it.
func Start(configJSON []byte) (Instance, error) {
	x, err := core.StartInstance("json", configJSON)
	if err != nil {
		return nil, err
	}
	return instance{x}, nil
}

// Check loads a JSON config the way Start does, without starting anything.
func Check(configJSON []byte) error {
	_, err := core.LoadConfig("json", bytes.NewReader(configJSON))
	return err
}

func (i instance) Close() error { return i.x.Close() }

func (i instance) Dial(ctx context.Context, network, addr string) (net.Conn, error) {
	dest, err := xnet.ParseDestination(network + ":" + addr)
	if err != nil {
		return nil, err
	}
	return core.Dial(ctx, i.x, dest)
}
