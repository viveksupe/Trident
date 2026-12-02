// Copyright 2026 Trident Authors
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//     http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

package substrate

// A self-healing gRPC resolver for the control-plane API when trident runs
// outside the cluster. The ate api Service is reached through a kube
// port-forward pinned to one ready api pod; that tunnel dies whenever its pod
// restarts (node reboot, reschedule, crash) and nothing else re-establishes
// it. This resolver re-establishes the tunnel whenever the gRPC channel asks
// for a resolution (grpc re-invokes ResolveNow after transport failures, with
// backoff) and additionally supervises the tunnel's liveness with a short
// ticker dial, so a dead tunnel is swapped proactively.

import (
	"context"
	"fmt"
	"net"
	"sync"
	"time"

	"k8s.io/client-go/kubernetes"
	"k8s.io/client-go/rest"

	"google.golang.org/grpc/resolver"
)

const tunnelAddrCheckTimeout = 500 * time.Millisecond
const tunnelCheckInterval = 5 * time.Second

// tunnelBuilder is a resolver.Builder for scheme "tunnel". It is single-use
// (one gRPC channel); APIClient.closeTunnels tears down the resolver(s) it
// built.
type tunnelBuilder struct {
	cfg        *rest.Config
	clientset  kubernetes.Interface
	namespace  string
	service    string
	port       int32
	checkEvery time.Duration

	mu        sync.Mutex
	resolvers []*tunnelResolver
}

// closeAll stops every tunnel resolver this builder created.
func (b *tunnelBuilder) closeAll() {
	b.mu.Lock()
	rs := append([]*tunnelResolver(nil), b.resolvers...)
	b.mu.Unlock()
	for _, r := range rs {
		r.Close()
	}
}

func (b *tunnelBuilder) Build(target resolver.Target, cc resolver.ClientConn, _ resolver.BuildOptions) (resolver.Resolver, error) {
	if target.URL.Scheme != "tunnel" {
		return nil, fmt.Errorf("tunnel resolver: unsupported scheme %q", target.URL.Scheme)
	}
	ctx, cancel := context.WithCancel(context.Background())
	r := &tunnelResolver{
		builder: b,
		cc:      cc,
		ctx:     ctx,
		cancel:  cancel,
	}
	b.mu.Lock()
	b.resolvers = append(b.resolvers, r)
	b.mu.Unlock()
	go r.supervise()
	r.resolveAsync()
	return r, nil
}

func (b *tunnelBuilder) Scheme() string { return "tunnel" }

// tunnelResolver maintains one live port-forward to the api Service.
type tunnelResolver struct {
	builder *tunnelBuilder
	cc      resolver.ClientConn

	ctx    context.Context
	cancel context.CancelFunc

	mu          sync.Mutex
	stopTunnel  func()
	currentAddr string
	swapping    bool
}

// resolveAsync kicks off a tunnel (re-)establishment without blocking the
// caller; grpc calls ResolveNow from its internals and after RPC failures.
func (r *tunnelResolver) resolveAsync() {
	if r.ctx.Err() != nil {
		return
	}
	go func() {
		if err := r.ensureTunnel(); err != nil {
			// Keep the last-known state; grpc retains it and retries.
			r.cc.ReportError(err)
		}
	}()
}

func (r *tunnelResolver) ResolveNow(_ resolver.ResolveNowOptions) {
	r.resolveAsync()
}

// ensureTunnel verifies the current tunnel and replaces it when dead.
func (r *tunnelResolver) ensureTunnel() error {
	r.mu.Lock()
	if r.swapping {
		r.mu.Unlock()
		return nil
	}
	addr := r.currentAddr
	if addr != "" && tunnelAlive(addr) {
		if err := r.cc.UpdateState(resolver.State{
			Endpoints: []resolver.Endpoint{{Addresses: []resolver.Address{{Addr: addr}}}},
		}); err != nil {
			r.mu.Unlock()
			return err
		}
		r.mu.Unlock()
		return nil
	}
	// Re-establish: mark swapping so concurrent triggers don't pile up.
	r.swapping = true
	builder := r.builder
	ctx := r.ctx
	r.mu.Unlock()

	localPort, stop, err := servicePortForward(ctx, builder.cfg, builder.clientset, builder.namespace, builder.service, builder.port)
	if err != nil {
		r.mu.Lock()
		r.swapping = false
		r.mu.Unlock()
		return fmt.Errorf("tunnel to %s/%s: %w", builder.namespace, builder.service, err)
	}
	if ctx.Err() != nil {
		stop()
		return ctx.Err()
	}
	newAddr := fmt.Sprintf("127.0.0.1:%d", localPort)

	r.mu.Lock()
	oldStop := r.stopTunnel
	r.currentAddr = newAddr
	r.stopTunnel = stop
	r.swapping = false
	r.mu.Unlock()
	if oldStop != nil {
		oldStop() // stop the previous (dead or stale) tunnel
	}
	return r.cc.UpdateState(resolver.State{
		Endpoints: []resolver.Endpoint{{Addresses: []resolver.Address{{Addr: newAddr}}}},
	})
}

// supervise keeps a dead tunnel from staying unnoticed when no RPCs are in
// flight: after a node reboot nothing would re-resolve until the next request
// fails, so check proactively.
func (r *tunnelResolver) supervise() {
	interval := r.builder.checkEvery
	if interval <= 0 {
		interval = tunnelCheckInterval
	}
	t := time.NewTicker(interval)
	defer t.Stop()
	for {
		select {
		case <-r.ctx.Done():
			return
		case <-t.C:
			if err := r.ensureTunnel(); err != nil {
				_ = err // ReportError surfaced already or best-effort
			}
		}
	}
}

func (r *tunnelResolver) Close() {
	r.cancel()
	r.mu.Lock()
	stop := r.stopTunnel
	r.stopTunnel = nil
	r.mu.Unlock()
	if stop != nil {
		stop()
	}
}

// tunnelAlive reports whether something is listening on the local tunnel
// port. client-go's portforward listener is only up while the streams live.
func tunnelAlive(addr string) bool {
	conn, err := net.DialTimeout("tcp", addr, tunnelAddrCheckTimeout)
	if err != nil {
		return false
	}
	_ = conn.Close()
	return true
}
