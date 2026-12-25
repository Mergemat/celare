package system

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"sync"
	"syscall"

	"github.com/Mergemat/celare/internal/flowbridge"
)

// StartRouter borrows the control descriptor until the routing child starts.
// Only that child owns the utun; only the core can read the device keys.
type StartRouter func(config []byte, control *os.File, directIndex int) (Engine, error)

func startRoutedPacket(plan PacketPlan, binary, configDir string, cred *syscall.Credential, diagnostics io.Writer, start StartRouter) (PacketEngine, error) {
	return startRoutedPacketCommand(plan, plan.scriptCommand(binary), configDir, cred, diagnostics, start)
}

func startRoutedPacketCommand(plan PacketPlan, target coreCommand, configDir string, cred *syscall.Credential, diagnostics io.Writer, start StartRouter) (PacketEngine, error) {
	p, err := prepareRoutedPacketCommand(context.Background(), plan, target, configDir, cred, diagnostics, start)
	if err != nil {
		return nil, err
	}
	defer p.discard()
	return p.attach(plan)
}

// Until attach, only the unprivileged core and one idle descriptor exist.
// The previous router, TUN, DNS settings and routes remain in service.
type preparedRouted struct {
	core    PacketEngine
	control *os.File
	router  StartRouter
	recheck func() error
}

func prepareRoutedPacket(ctx context.Context, plan PacketPlan, binary, configDir string, cred *syscall.Credential, diagnostics io.Writer, start StartRouter) (*preparedRouted, error) {
	return prepareRoutedPacketCommand(ctx, plan, plan.scriptCommand(binary), configDir, cred, diagnostics, start)
}

func prepareRoutedPacketCommand(ctx context.Context, plan PacketPlan, target coreCommand, configDir string, cred *syscall.Credential, diagnostics io.Writer, start StartRouter) (*preparedRouted, error) {
	if start == nil || len(plan.routing) == 0 {
		return nil, errors.New("missing Continuity routing policy")
	}
	routerFD, coreFD, err := flowbridge.Pair()
	if err != nil {
		return nil, err
	}
	// Startup takes ownership of coreFD even when launch fails.
	core, err := startPacketCommand(ctx, plan, coreFD, target, configDir, cred, diagnostics)
	if err != nil {
		routerFD.Close()
		if plan.Node.Packet.Flow {
			return nil, fmt.Errorf("Continuity Flow could not start: %w", err)
		}
		return nil, fmt.Errorf("Continuity shared routing needs continuity-core 0.2.0 or later and a reachable gateway: %w", err)
	}
	return &preparedRouted{core: core, control: routerFD, router: start}, nil
}

func (p *preparedRouted) discard() {
	if p.control != nil {
		p.control.Close()
		p.control = nil
	}
	if p.core != nil {
		p.core.Close()
		p.core = nil
	}
}

func (p *preparedRouted) ready() error {
	if p.core == nil {
		return errors.New("missing prepared Continuity core")
	}
	if p.recheck != nil {
		if err := p.recheck(); err != nil {
			return err
		}
	}
	select {
	case <-p.core.Done():
		return errors.New("Continuity exited before routing started")
	default:
		return nil
	}
}

func (p *preparedRouted) attach(plan PacketPlan) (PacketEngine, error) {
	if err := p.ready(); err != nil {
		return nil, err
	}
	if len(plan.routing) == 0 {
		return nil, errors.New("missing prepared Continuity routing")
	}
	index := 0
	if plan.moveDirect && plan.interfaceIndex > 0 && controllerFor(p.core) != nil {
		index = plan.interfaceIndex
	}
	router, err := p.router(plan.routing, p.control, index)
	if err != nil {
		return nil, fmt.Errorf("start Continuity routing: %w", err)
	}
	p.control.Close()
	p.control = nil
	linked := joinEngines(p.core, router)
	if index != 0 {
		linked.direct, _ = router.(directController)
	}
	p.core = nil
	if err := linked.alive(); err != nil {
		linked.Close()
		return nil, err
	}
	return linked, nil
}

type routedPacket struct {
	core   PacketEngine
	router Engine
	direct directController
	done   chan struct{}
	close  func() error
}

// Surface failure of either child to the ordinary tunnel recovery path.
// Close is called by the owner after routes and DNS have been restored.
func joinEngines(core PacketEngine, router Engine) *routedPacket {
	r := &routedPacket{core: core, router: router, done: make(chan struct{})}
	r.close = sync.OnceValue(func() error { return errors.Join(router.Close(), core.Close()) })
	go func() {
		select {
		case <-core.Done():
		case <-router.Done():
		}
		close(r.done)
	}()
	return r
}

func (r *routedPacket) Check() error {
	if err := r.core.Check(); err != nil {
		return err
	}
	return r.alive()
}

func (r *routedPacket) alive() error {
	select {
	case <-r.router.Done():
		return errors.New("Continuity routing exited")
	case <-r.core.Done():
		return errors.New("Continuity core exited")
	default:
		return nil
	}
}
func (r *routedPacket) Done() <-chan struct{} { return r.done }
func (r *routedPacket) Close() error          { return r.close() }
