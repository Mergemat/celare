package system

import (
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
type StartRouter func(config []byte, control *os.File) (Engine, error)

func startRoutedPacket(plan PacketPlan, binary, configDir string, cred *syscall.Credential, diagnostics io.Writer, start StartRouter) (PacketEngine, error) {
	if start == nil || len(plan.routing) == 0 {
		return nil, errors.New("missing Continuity routing policy")
	}
	routerFD, coreFD, err := flowbridge.Pair()
	if err != nil {
		return nil, err
	}
	defer routerFD.Close()
	// startPacket takes ownership of coreFD even when launch fails.
	core, err := startPacket(plan, coreFD, binary, configDir, cred, diagnostics)
	if err != nil {
		return nil, fmt.Errorf("Continuity shared routing needs continuity-core 0.2.0 or later and a reachable gateway: %w", err)
	}
	router, err := start(plan.routing, routerFD)
	if err != nil {
		core.Close()
		return nil, fmt.Errorf("start Continuity routing: %w", err)
	}
	return joinEngines(core, router), nil
}

type routedPacket struct {
	core   PacketEngine
	router Engine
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
