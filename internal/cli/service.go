package cli

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"os"
	"os/exec"
	"os/signal"
	"os/user"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/Mergemat/celare/internal/api"
	"github.com/Mergemat/celare/internal/daemon"
	"github.com/Mergemat/celare/internal/engine"
	"github.com/Mergemat/celare/internal/node"
	"github.com/Mergemat/celare/internal/packetstats"
	"github.com/Mergemat/celare/internal/probe"
	"github.com/Mergemat/celare/internal/system"
	"github.com/Mergemat/continuity/flowcore"
	"github.com/spf13/cobra"
	"golang.org/x/sys/unix"
)

const (
	cliLink      = "/usr/local/bin/celare"
	serviceLabel = "sh.celare.daemon"
	plistPath    = "/Library/LaunchDaemons/" + serviceLabel + ".plist"
	supportDir   = "/Library/Application Support/celare"
	logPath      = "/Library/Logs/celare/daemon.log"
)

// daemonBinary is root-owned: launchd must never run a binary the user
// could swap out.
var daemonBinary = filepath.Join(supportDir, "bin", "celare")

func (a *app) serviceCmd() *cobra.Command {
	cmd := &cobra.Command{
		Use:   "service",
		Short: "Install, remove or inspect the background daemon",
		Long: `The daemon runs as root under launchd because creating the tunnel interface
and changing routes and DNS need it. It listens on /var/run/celare.sock,
which only the user who installed it can open, so celare itself never
needs your password again after 'celare service install'.`,
	}
	cmd.AddCommand(a.serviceInstallCmd(), a.serviceUninstallCmd(), a.serviceStatusCmd(), a.serviceRunCmd(), a.serviceXrayCmd(), a.serviceFlowCmd())
	return cmd
}

func requireRoot(command string) error {
	if os.Geteuid() != 0 {
		return failure("needs_root", command+" changes system files and needs root", "run `sudo "+command+"`")
	}
	return nil
}

// exitCode ends Run with a code after the output was already printed,
// e.g. by an escalated copy of this command.
type exitCode int

func (e exitCode) Error() string { return fmt.Sprintf("exit status %d", int(e)) }

// escalate re-runs this command as root. In a terminal that is sudo, which
// prompts there; without one (an agent, the app) it is the macOS admin
// dialog, so a person still approves it.
func (a *app) escalate(args ...string) error {
	self, err := os.Executable()
	if err != nil {
		return err
	}
	if a.json {
		args = append(args, "--json")
	}
	if stdinIsTerminal() {
		cmd := exec.Command("sudo", append([]string{self}, args...)...)
		cmd.Stdin, cmd.Stdout, cmd.Stderr = os.Stdin, a.env.Stdout, a.env.Stderr
		if err := cmd.Run(); err != nil {
			var exit *exec.ExitError
			if errors.As(err, &exit) {
				return exitCode(exit.ExitCode())
			}
			return err
		}
		return exitCode(0)
	}
	line := shellQuote(self)
	for _, arg := range args {
		line += " " + shellQuote(arg)
	}
	script := `do shell script "` + strings.NewReplacer(`\`, `\\`, `"`, `\"`).Replace(line) + `" with administrator privileges`
	out, err := exec.Command("osascript", "-e", script).Output()
	a.env.Stdout.Write(out)
	if err != nil {
		if len(out) == 0 {
			return failure("not_authorized", "the administrator password prompt was cancelled or failed", "run it again and approve the prompt")
		}
		return exitCode(exitError)
	}
	return exitCode(0)
}

// stdinIsTerminal asks for terminal settings, as isatty does: /dev/null
// is a character device too.
func stdinIsTerminal() bool {
	_, err := unix.IoctlGetTermios(int(os.Stdin.Fd()), unix.TIOCGETA)
	return err == nil
}

func shellQuote(s string) string {
	return "'" + strings.ReplaceAll(s, "'", `'\''`) + "'"
}

// invokingUser is the user the daemon serves: --uid when given (the app
// installs through an admin prompt, which sets no SUDO_UID), else the
// user who ran sudo.
func invokingUser(uid int) (*user.User, error) {
	id := os.Getenv("SUDO_UID")
	if uid >= 0 {
		id = strconv.Itoa(uid)
	}
	if id == "" {
		return nil, failure("no_sudo_user", "can't tell which user to install for", "run it with sudo from your own account, or pass --uid")
	}
	return user.LookupId(id)
}

func plist(configDir, uid string) string {
	args := []string{daemonBinary, "service", "run", "--config", configDir, "--owner", uid}
	var b strings.Builder
	for _, a := range args {
		fmt.Fprintf(&b, "\t\t<string>%s</string>\n", xmlEscape(a))
	}
	return `<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
	<key>Label</key>
	<string>` + serviceLabel + `</string>
	<key>ProgramArguments</key>
	<array>
` + b.String() + `	</array>
	<key>RunAtLoad</key>
	<true/>
	<key>KeepAlive</key>
	<true/>
	<key>ProcessType</key>
	<string>Interactive</string>
	<key>StandardOutPath</key>
	<string>` + logPath + `</string>
	<key>StandardErrorPath</key>
	<string>` + logPath + `</string>
</dict>
</plist>
`
}

func xmlEscape(s string) string {
	return strings.NewReplacer("&", "&amp;", "<", "&lt;", ">", "&gt;").Replace(s)
}

// A missing or broken service still needs to be repairable.
func checkServiceRestart(t api.Tunnel) error {
	if t.Pending != nil {
		return failure("change_pending", "a service restart would discard a pending VPN change", "confirm or revert it first with the commands in `celare status`")
	}
	return nil
}

func (a *app) serviceInstallCmd() *cobra.Command {
	var dryRun bool
	var uid int
	cmd := &cobra.Command{
		Use:   "install",
		Short: "Install and start the daemon (asks for your password)",
		Args:  exactArgs(0, "no arguments"),
		RunE: func(cmd *cobra.Command, _ []string) error {
			if uid < 0 && os.Geteuid() != 0 {
				uid = os.Getuid() // escalating below: install for whoever runs this
			}
			u, err := invokingUser(uid)
			if err != nil {
				return err
			}
			configDir := filepath.Join(u.HomeDir, ".config", "celare")
			p := plist(configDir, u.Uid)
			data := map[string]any{"plist": plistPath, "binary": daemonBinary, "configDir": configDir, "user": u.Username, "dryRun": dryRun}
			if dryRun {
				return a.ok(data, func(w io.Writer) {
					fmt.Fprintf(w, "would install %s and %s for %s:\n\n%s", daemonBinary, plistPath, u.Username, p)
				})
			}
			// The app and Homebrew enter here already elevated. Check again
			// after authentication, against the socket owned by this service.
			if os.Geteuid() == 0 {
				a.env.Socket = api.DefaultSocket
			}
			if err := checkServiceRestart(a.quickTunnel(cmd.Context())); err != nil {
				return err
			}
			if os.Geteuid() != 0 {
				return a.escalate("service", "install", "--uid", u.Uid)
			}
			self, err := os.Executable()
			if err != nil {
				return err
			}
			if err := installFile(self, daemonBinary, 0o755); err != nil {
				return fmt.Errorf("install %s: %w", daemonBinary, err)
			}
			os.MkdirAll(filepath.Dir(logPath), 0o755)
			if err := os.WriteFile(plistPath, []byte(p), 0o644); err != nil {
				return err
			}
			if out, err := restartService(); err != nil {
				return failure("launchctl_failed", out, "see "+logPath)
			}
			if err := waitForSocket(a.env.Socket, 10*time.Second); err != nil {
				return failure("daemon_not_started", err.Error(), "see "+logPath)
			}
			if linkCLI(self) {
				data["cli"] = cliLink
			}
			return a.ok(data, func(w io.Writer) {
				fmt.Fprintf(w, "installed and started the daemon for %s\n", u.Username)
			}, "celare status", "celare nodes list")
		},
	}
	cmd.Flags().BoolVar(&dryRun, "dry-run", false, "show what would be installed")
	cmd.Flags().IntVar(&uid, "uid", -1, "install for this user id instead of the one running sudo")
	return cmd
}

// linkCLI puts celare on the PATH for people who installed only the app:
// when this binary runs from a downloaded Celare.app (Homebrew links its
// own), /usr/local/bin/celare points at the root-owned installed copy,
// which survives moving or replacing the app.
func linkCLI(self string) bool {
	fromApp := strings.Contains(self, ".app/Contents/Resources/")
	fromBrew := strings.Contains(self, "/Cellar/") || strings.HasPrefix(self, "/opt/homebrew/")
	if !fromApp || fromBrew {
		return false
	}
	// The Homebrew cask already links celare on Apple Silicon.
	if _, err := os.Lstat("/opt/homebrew/bin/celare"); err == nil {
		return false
	}
	if target, err := os.Readlink(cliLink); err == nil && target != daemonBinary {
		return false // someone else's celare; leave it
	}
	if _, err := os.Lstat(cliLink); err == nil {
		os.Remove(cliLink)
	} else if !errors.Is(err, os.ErrNotExist) {
		return false
	}
	os.MkdirAll(filepath.Dir(cliLink), 0o755)
	return os.Symlink(daemonBinary, cliLink) == nil
}

func installFile(src, dst string, mode os.FileMode) error {
	b, err := os.ReadFile(src)
	if err != nil {
		return err
	}
	if err := os.MkdirAll(filepath.Dir(dst), 0o755); err != nil {
		return err
	}
	tmp := dst + ".tmp"
	if err := os.WriteFile(tmp, b, mode); err != nil {
		return err
	}
	if err := os.Chown(tmp, 0, 0); err != nil {
		return err
	}
	return os.Rename(tmp, dst)
}

// restartService replaces the running daemon with the installed one.
// bootout returns while the old daemon is still taking the tunnel down,
// and bootstrap fails (5: Input/output error) until it has exited.
func restartService() (string, error) {
	exec.Command("launchctl", "bootout", "system/"+serviceLabel).Run()
	for deadline := time.Now().Add(15 * time.Second); time.Now().Before(deadline); time.Sleep(200 * time.Millisecond) {
		if exec.Command("launchctl", "print", "system/"+serviceLabel).Run() != nil {
			break
		}
	}
	var out []byte
	var err error
	for range 5 {
		if out, err = exec.Command("launchctl", "bootstrap", "system", plistPath).CombinedOutput(); err == nil {
			return "", nil
		}
		time.Sleep(time.Second)
	}
	return strings.TrimSpace(string(out)), err
}

func waitForSocket(path string, within time.Duration) error {
	deadline := time.Now().Add(within)
	for time.Now().Before(deadline) {
		if c, err := net.Dial("unix", path); err == nil {
			c.Close()
			return nil
		}
		time.Sleep(200 * time.Millisecond)
	}
	return fmt.Errorf("the daemon did not open %s within %s", path, within)
}

func (a *app) serviceUninstallCmd() *cobra.Command {
	return &cobra.Command{
		Use:   "uninstall",
		Short: "Stop and remove the daemon, restoring routes and DNS (asks for your password)",
		Args:  exactArgs(0, "no arguments"),
		RunE: func(cmd *cobra.Command, _ []string) error {
			if os.Geteuid() != 0 {
				return a.escalate("service", "uninstall")
			}
			// Stopping the daemon takes the tunnel down cleanly.
			exec.Command("launchctl", "bootout", "system/"+serviceLabel).Run()
			recoverErr := (&system.Tunnel{RestorePath: filepath.Join(supportDir, "restore.json")}).Recover()
			for _, p := range []string{plistPath, daemonBinary, a.env.Socket} {
				os.Remove(p)
			}
			if target, err := os.Readlink(cliLink); err == nil && target == daemonBinary {
				os.Remove(cliLink)
			}
			if recoverErr != nil {
				return failure("restore_failed", recoverErr.Error(), "check DNS in System Settings → Network")
			}
			return a.ok(map[string]any{"removed": []string{plistPath, daemonBinary}}, func(w io.Writer) {
				fmt.Fprintln(w, "removed the daemon; config.toml was kept")
			})
		},
	}
}

type serviceStatus struct {
	Installed bool   `json:"installed"`
	Running   bool   `json:"running"`
	PID       int    `json:"pid,omitempty"`
	Reachable bool   `json:"reachable"`
	Log       string `json:"log"`
}

func (a *app) serviceStatus(ctx context.Context) serviceStatus {
	st := serviceStatus{Log: logPath}
	if _, err := os.Stat(plistPath); err == nil {
		st.Installed = true
	}
	if out, err := exec.Command("launchctl", "print", "system/"+serviceLabel).Output(); err == nil {
		for _, line := range strings.Split(string(out), "\n") {
			line = strings.TrimSpace(line)
			if line == "state = running" {
				st.Running = true
			}
			if pid, ok := strings.CutPrefix(line, "pid = "); ok {
				st.PID, _ = strconv.Atoi(pid)
			}
		}
	}
	if _, err := a.client().Tunnel(ctx); err == nil {
		st.Reachable = true
	}
	return st
}

func (a *app) serviceStatusCmd() *cobra.Command {
	return &cobra.Command{
		Use:   "status",
		Short: "Show whether the daemon is installed, running and reachable",
		Args:  exactArgs(0, "no arguments"),
		RunE: func(cmd *cobra.Command, _ []string) error {
			st := a.serviceStatus(cmd.Context())
			var next []string
			if !st.Installed {
				next = []string{"celare service install"}
			}
			return a.ok(st, func(w io.Writer) {
				fmt.Fprintf(w, "installed: %v  running: %v  reachable: %v\nlog: %s\n", st.Installed, st.Running, st.Reachable, st.Log)
			}, next...)
		},
	}
}

func (a *app) serviceRunCmd() *cobra.Command {
	var configDir string
	var owner int
	cmd := &cobra.Command{
		Use:    "run",
		Short:  "Run the daemon in the foreground (launchd does this)",
		Hidden: true,
		Args:   exactArgs(0, "no arguments"),
		RunE: func(cmd *cobra.Command, _ []string) error {
			if err := requireRoot("celare service run"); err != nil {
				return err
			}
			return runDaemon(cmd.Context(), configDir, owner, a.env.Socket)
		},
	}
	cmd.Flags().StringVar(&configDir, "config", "", "the user's config directory")
	cmd.Flags().IntVar(&owner, "owner", -1, "uid allowed to use the socket")
	cmd.MarkFlagRequired("config")
	cmd.MarkFlagRequired("owner")
	return cmd
}

// serviceXrayCmd is the child process the daemon runs each tunnel's Xray
// in, so stopping a tunnel ends a process and releases its utun.
func (a *app) serviceXrayCmd() *cobra.Command {
	var routed bool
	command := &cobra.Command{
		Use:    "xray",
		Short:  "Run one tunnel's Xray (the daemon starts this)",
		Hidden: true,
		Args:   exactArgs(0, "no arguments"),
		RunE: func(cmd *cobra.Command, _ []string) error {
			var err error
			if routed {
				err = engine.ServeRoutedChild(os.Stdin, os.Stdout, os.NewFile(3, "continuity-flows"))
			} else {
				err = engine.ServeChild(os.Stdin, os.Stdout)
			}
			if err != nil {
				return exitCode(exitError)
			}
			return exitCode(exitOK)
		},
	}
	command.Flags().BoolVar(&routed, "continuity-flows", false, "Route proxy flows through the private Continuity channel")
	return command
}

// serviceFlowCmd is the unprivileged child process the daemon or probe runs
// Continuity Flow in, inheriting the private flowbridge socket on fd 3.
func (a *app) serviceFlowCmd() *cobra.Command {
	var managedFlows bool
	command := &cobra.Command{
		Use:    "flow",
		Short:  "Run one tunnel's Continuity Flow transport (the daemon starts this)",
		Hidden: true,
		Args:   exactArgs(0, "no arguments"),
		RunE: func(cmd *cobra.Command, _ []string) error {
			if !managedFlows {
				return exitCode(exitError)
			}
			flowcore.SetClientTLSDialer(flowChromeTLSDialer)
			if err := flowcore.RunManagedFlows(cmd.Context(), os.Stdin, os.Stdout, 3); err != nil {
				fmt.Fprintln(os.Stderr, err)
				return exitCode(exitError)
			}
			return exitCode(exitOK)
		},
	}
	command.Flags().BoolVar(&managedFlows, "managed-flows", false, "Serve routed flows over the inherited control socket")
	return command
}

type wallClock struct{}

func (wallClock) Now() time.Time { return time.Now() }
func (wallClock) AfterFunc(d time.Duration, f func()) func() bool {
	return time.AfterFunc(d, f).Stop
}

// systemProbe checks the new tunnel the way any app would use it, and
// says which stage failed.
type systemProbe struct{}

func (systemProbe) Probe(ctx context.Context, url string) error {
	start := time.Now()
	err := probe.System(ctx, url)
	log.Printf("traffic check %s, success=%t", time.Since(start).Round(time.Millisecond), err == nil)
	// A custom URL doesn't grant permission to contact another endpoint.
	// A response from the built-in one already proves reachability.
	if _, answered := err.(probe.ResponseError); err != nil && (url != probe.DefaultURL || answered) {
		return fmt.Errorf("%w: %s", daemon.ErrProbeTarget, err)
	}
	return err
}

// diagnose runs after the tunnel's traffic check failed and the previous
// state is back: it tries the node on its own over the same upstream the
// tunnel used, to tell a bad node from a tunnel fault.
func diagnose(t *system.Tunnel) func(context.Context, *daemon.Spec) string {
	return func(ctx context.Context, spec *daemon.Spec) string {
		if spec.Node.Protocol == node.Continuity {
			if spec.Node.Packet.Flow {
				return "check the Continuity identity, gateway permissions and DNS. Run `celare status` for recent flow counts"
			}
			return "check the continuity-core installation, identity, gateway permissions and DNS. Run `celare status` for recent flow counts"
		}
		n, up, err := t.ResolveUpstream(spec.Node, "")
		if err != nil {
			return err.Error()
		}
		r := probe.Node(ctx, n, probe.DefaultURL, 6*time.Second, up.Interface)
		if r.OK {
			return fmt.Sprintf("%s works on its own over %s (%d ms), so traffic broke inside celare's tunnel; /Library/Logs/celare/xray.log has the details", spec.NodeName, up.Interface, r.LatencyMs)
		}
		return fmt.Sprintf("%s doesn't work over %s on its own either (%s); try another node, `celare nodes test` checks them all", spec.NodeName, up.Interface, r.Error)
	}
}

func runDaemon(ctx context.Context, configDir string, owner int, socket string) error {
	log.SetFlags(log.LstdFlags)
	os.MkdirAll(supportDir, 0o755)
	useGeoDir(configDir)

	self, err := os.Executable()
	if err != nil {
		return err
	}
	// Avoid starting an unused legacy child for packet-only sessions.
	var engines *engine.Pool
	defer func() {
		if engines != nil {
			engines.Close()
		}
	}()
	statsCtx, stopStats := context.WithCancel(ctx)
	defer stopStats()
	stats := packetstats.New(statsCtx)
	startRouter := func(cfg []byte, control *os.File, directIndex int) (system.Engine, error) {
		return engine.StartRouted(engine.Command{Argv: []string{self, "service", "xray", "--continuity-flows"}}, cfg, control, directIndex)
	}
	tunnel := &system.Tunnel{
		StartPacket: system.PacketLauncher(configDir, owner, stats, startRouter),
		StartEngine: func(cfg []byte) (system.Engine, error) {
			if engines == nil {
				engines = engine.NewPool(engine.Command{Argv: []string{self, "service", "xray"}})
			}
			return engines.Start(cfg)
		},
		XrayLog:        filepath.Join(filepath.Dir(logPath), "xray.log"),
		Lookup:         func(host string) ([]net.IP, error) { return net.LookupIP(host) },
		CanReach:       system.DialBound,
		RestorePath:    filepath.Join(supportDir, "restore.json"),
		Routes:         system.DefaultRoutes,
		UplinkSource:   system.UplinkSource,
		InspectCapture: system.InspectCapture,
		Interfaces:     system.InterfaceNames,
		Logf:           log.Printf,
	}
	engineExits := make(chan struct{}, 1)
	tunnel.OnEngineExit = func() {
		select {
		case engineExits <- struct{}{}:
		default:
		}
	}
	if err := tunnel.Recover(); err != nil {
		log.Printf("recovering a crashed session: %v", err)
	}
	d := daemon.New(tunnel, wallClock{}, systemProbe{})
	d.Preflight = system.IdentityPreflight(configDir, owner)
	d.Prepare = tunnel.PrepareSwitch(configDir, owner, stats, startRouter)
	srv := &api.Server{
		Diagnose:  diagnose(tunnel),
		Version:   Version,
		Daemon:    d,
		ConfigDir: configDir,
		StatePath: filepath.Join(supportDir, "state.json"),
		System: func() *api.SystemInfo {
			iface, tun, warning, uplink := tunnel.RuntimeInfo()
			return &api.SystemInfo{Interface: iface, Tun: tun, CaptureWarning: string(warning), UplinkWarning: string(uplink), RecentWarnings: d.RecentWarnings(), Continuity: stats.Snapshot()}
		},
	}
	if err := srv.Resume(ctx); err != nil {
		log.Printf("resuming the last tunnel: %v", err)
	}
	stop, err := srv.Listen(socket, owner)
	if err != nil {
		return err
	}
	log.Printf("listening on %s for uid %d, config in %s", socket, owner, configDir)

	ctx, cancel := signal.NotifyContext(ctx, syscall.SIGTERM, syscall.SIGINT)
	defer cancel()
	tunnel.UplinkHints = system.UplinkHints(ctx)
	watchTunnel(ctx, d, tunnel, engineExits)
	stop()
	// Restore routes and DNS but keep state.json: after a reboot the
	// tunnel comes back.
	if err := tunnel.Stop(); err != nil {
		log.Printf("stopping the tunnel: %v", err)
	}
	return nil
}

// watchTunnel recovers failed engines and changed interface bindings.
// A Continuity session may keep its own sockets on the same interface.
func watchTunnel(ctx context.Context, d *daemon.Daemon, t *system.Tunnel, engineExits <-chan struct{}) {
	tick := time.NewTicker(5 * time.Second)
	defer tick.Stop()
	var delay restartDelay
	var previous, recovering *daemon.Spec
	var retry <-chan time.Time
	var awaitingRoute bool
	var observed system.UplinkChange
	var availability routeHistory
	hints := t.UplinkHints
	var settle <-chan time.Time
	for {
		// An exit or a failed start leaves a target even after Stop has
		// detached the session. Keep polling for changes during backoff.
		target := d.Recovery()
		if target != nil && target != recovering {
			// Even an immediate retry ends this engine's observation history.
			availability = routeHistory{}
			observed = system.UplinkChange{}
			d.NoteWarning("reconnecting")
		} else if target == nil && recovering != nil {
			// An explicit disconnect or a different profile can also end
			// retries. Only the same requested session counts as restarted.
			if d.Current() == recovering {
				d.NoteWarning("session_restarted")
			} else {
				d.NoteWarning("retries_ended")
			}
		}
		recovering = target
		if target == nil {
			retry, awaitingRoute = nil, false
		} else {
			if target != previous {
				previous, delay, retry = target, restartDelay{}, nil
				if t.Interface() == "" {
					// A resume or network restart just failed.
					delay.last = time.Now()
				}
			}
			if retry == nil {
				wait := delay.next(time.Now())
				log.Printf("restarting the tunnel in %s", wait)
				retry = time.After(wait)
				awaitingRoute = wait > time.Second && waitingForRoute(t, target)
			}
		}
		quick := false
		select {
		case <-ctx.Done():
			return
		case _, ok := <-hints:
			if !ok {
				hints = nil // keep the periodic fallback
			} else if settle == nil {
				// Coalesce bursts of route and address notifications.
				settle = time.After(150 * time.Millisecond)
			}
			continue
		case <-settle:
			quick, settle = true, nil
		case <-engineExits:
			continue // recheck the actual engine, ignoring stale notifications
		case <-retry:
			// A returning route may have moved this attempt ahead of its timer.
			delay.last = time.Now()
			retry = nil
			if err := d.Restart("recovering the tunnel", func() bool {
				return ctx.Err() == nil && d.Recovery() == target
			}); err != nil {
				log.Print("tunnel recovery failed, check celare status")
			}
			continue
		case <-tick.C:
		}
		current := d.Current()
		if current == nil {
			availability = routeHistory{}
			observed = system.UplinkChange{}
			// Interrupt a long backoff only after a previously missing
			// route returns. Our own cleanup hints never suffice.
			if target != nil && delay.wait > time.Second && d.Recovery() == target {
				if !awaitingRoute {
					// A route may disappear during server backoff. Only arm a
					// late wake on a periodic check so flapping notifications
					// cannot turn an unavailable server into a rapid retry loop.
					if !quick {
						awaitingRoute = waitingForRoute(t, target)
					}
				} else if _, _, err := t.ResolveUpstream(target.Node, ""); err == nil {
					retry, awaitingRoute = time.After(0), false
				}
			}
			continue
		}
		if quick && current.Node.Protocol != node.Continuity {
			continue
		}
		if !quick {
			if warning, changed := t.PollCapture(); changed {
				if warning == "" {
					d.NoteWarning("capture_cleared")
				} else {
					d.NoteWarning(string(warning))
				}
			}
			// Never let a periodic tick shorten the confirmation interval.
			if settle != nil && current.Node.Protocol == node.Continuity {
				continue
			}
		}
		change, route := t.PollUplink(current.Node)
		if d.Current() != current {
			continue
		}
		confirm := availability.observe(d, current, route)
		// A brief switch of physical interfaces is common during wake.
		// Confirm it on the fast path without delaying legacy polling.
		fast := hints != nil && current.Node.Protocol == node.Continuity
		if !change.Ready(observed) || fast && observed != change {
			observed = change
			if fast && (confirm || change != (system.UplinkChange{})) {
				settle = time.After(350 * time.Millisecond)
			}
			continue
		}
		observed = system.UplinkChange{}
		if err := d.RestartObserved(ctx, "upstream route changed", func() bool {
			// The route or session can change while waiting for another operation.
			return ctx.Err() == nil && d.Current() == current && t.UplinkChange(current.Node) == change
		}, func() bool {
			// A direct-only repair cannot restart an unreachable gateway.
			return t.RepairUplink(current.Node, change) || route == system.RouteMissing
		}, func() {
			// A successful handoff can begin and end in this single call.
			// Keep this separate from the retry timer's previous target.
			recovering = current
			availability = routeHistory{}
			d.NoteWarning("reconnecting")
		}); err != nil && !errors.Is(err, context.Canceled) {
			log.Print("restart after network change failed, check celare status")
		}
	}
}

// Keep route loss separate from a missing tunnel route. While Wi-Fi is
// down the tunnel, DNS and its split routes can still be intact.
type routeHistory struct {
	session *daemon.Spec
	last    system.RouteStatus
	missing bool
}

func (h *routeHistory) observe(d *daemon.Daemon, session *daemon.Spec, status system.RouteStatus) bool {
	if h.session != session {
		*h = routeHistory{session: session}
	}
	previous := h.last
	h.last = status
	missing := status == system.RouteMissing
	if status == system.RouteUnknown || missing == h.missing {
		return false
	}
	if previous != status {
		return true
	}
	h.missing = missing
	if h.missing {
		d.NoteWarning("uplink_missing")
	} else {
		d.NoteWarning("uplink_returned")
	}
	return false
}

// Only a literal, pinned Continuity endpoint can wake a detached
// session. A failed route read or a slow server leaves backoff intact.
func waitingForRoute(t *system.Tunnel, target *daemon.Spec) bool {
	if target.Node.Protocol != node.Continuity || t.Interface() != "" {
		return false
	}
	_, _, err := t.ResolveUpstream(target.Node, "")
	return errors.Is(err, system.ErrNoDefaultRoute) || errors.Is(err, system.ErrNoIPv4Route) || errors.Is(err, system.ErrNoIPv6Route)
}

// restartDelay spaces out restarts of an engine that keeps exiting: the
// first restart is immediate, then the wait doubles up to a minute while
// the engine dies within a minute of its last restart.
type restartDelay struct {
	last time.Time
	wait time.Duration
}

func (r *restartDelay) next(now time.Time) time.Duration {
	if r.last.IsZero() || now.Sub(r.last) > time.Minute {
		r.wait = 0
	} else {
		r.wait = min(max(2*r.wait, time.Second), time.Minute)
	}
	r.last = now.Add(r.wait)
	return r.wait
}
