package engine

import (
	"bufio"
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"os/signal"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"
)

// Each tunnel gets its own process because Xray does not release its TUN
// descriptor on Close. Preparing the next process ahead of time keeps process
// launch and library initialization out of the connect path.
type Command struct {
	Argv []string
	Env  []string
}

const (
	directPrefix   = "celare-direct-v1 "
	directAccepted = directPrefix + "ok"
	directRejected = directPrefix + "no"
	waitingLine    = "celare-engine: waiting"
	readyLine      = "celare-engine: ready"
	errorLine      = "celare-engine: error: "
	startLimit     = 15 * time.Second
)

type Process struct {
	cmd    *exec.Cmd
	stdin  io.WriteCloser
	done   chan struct{}
	status chan error
	once   sync.Once
	direct chan bool
	broken bool
}

func prepare(c Command) (*Process, error) {
	return prepareWithFiles(c, nil)
}

// StartRouted starts a single-use routing child. It never enters the pool.
// Its private data path is independent of the stdin configuration/lifetime pipe.
func StartRouted(c Command, cfg []byte, control *os.File, directIndex int) (*Process, error) {
	if control == nil {
		return nil, errors.New("missing Continuity control socket")
	}
	p, err := prepareWithFiles(c, []*os.File{control})
	if err != nil {
		return nil, err
	}
	if directIndex > 0 {
		if _, err := fmt.Fprintf(p.stdin, "%s%d\n", directPrefix, directIndex); err != nil {
			p.Close()
			return nil, err
		}
	}
	return p.start(cfg)
}

func prepareWithFiles(c Command, files []*os.File) (*Process, error) {
	cmd := exec.Command(c.Argv[0], c.Argv[1:]...)
	cmd.ExtraFiles = files
	cmd.Env, cmd.Stderr = c.Env, os.Stderr
	stdin, err := cmd.StdinPipe()
	if err != nil {
		return nil, err
	}
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		stdin.Close()
		return nil, err
	}
	if err := cmd.Start(); err != nil {
		stdin.Close()
		stdout.Close()
		return nil, fmt.Errorf("start the engine process: %w", err)
	}
	p := &Process{cmd: cmd, stdin: stdin, done: make(chan struct{}), status: make(chan error, 2), direct: make(chan bool, 1)}
	go func() {
		defer close(p.status)
		scan := bufio.NewScanner(stdout)
		for scan.Scan() {
			switch line := scan.Text(); {
			case line == directAccepted, line == directRejected:
				select {
				case p.direct <- line == directAccepted:
				default:
				}
			case line == waitingLine, line == readyLine:
				p.status <- nil
			case strings.HasPrefix(line, errorLine):
				p.status <- errors.New(strings.TrimPrefix(line, errorLine))
			}
		}
		cmd.Wait()
		close(p.done)
	}()
	if err := p.wait(); err != nil {
		p.Close()
		return nil, err
	}
	return p, nil
}

func (p *Process) wait() error {
	timer := time.NewTimer(startLimit)
	defer timer.Stop()
	select {
	case err, ok := <-p.status:
		if !ok {
			return errors.New("the engine process exited before it was ready")
		}
		return err
	case <-timer.C:
		return fmt.Errorf("the engine process was not ready within %s", startLimit)
	}
}

func (p *Process) start(configJSON []byte) (*Process, error) {
	// One JSON value on stdin replaces the credential-bearing temporary file.
	var compact bytes.Buffer
	if err := json.Compact(&compact, configJSON); err != nil {
		p.Close()
		return nil, err
	}
	compact.WriteByte('\n')
	if _, err := p.stdin.Write(compact.Bytes()); err != nil {
		p.Close()
		return nil, err
	}
	if err := p.wait(); err != nil {
		p.Close()
		return nil, err
	}
	return p, nil
}

// Only the service operation lock may drive a live router. A missing
// acknowledgement poisons the channel so a late reply cannot be reused.
func (p *Process) DirectCommand(command string) (bool, error) {
	if !p.broken {
		if _, err := io.WriteString(p.stdin, command+"\n"); err == nil {
			select {
			case ok := <-p.direct:
				return ok, nil
			case <-p.done:
			case <-time.After(time.Second):
			}
		}
		p.broken = true
	}
	return false, errors.New("routing child did not acknowledge uplink change")
}

func (p *Process) PID() int { return p.cmd.Process.Pid }

// Done is closed once the process has exited, closed or not.
func (p *Process) Done() <-chan struct{} { return p.done }

// Close releases the process's sockets immediately. There is no persistent
// state inside Xray to flush, and the daemon has already restored DNS/routes.
func (p *Process) Close() error {
	p.once.Do(func() {
		p.stdin.Close()
		p.cmd.Process.Kill()
		<-p.done
	})
	return nil
}

// ServeChild waits for a config without opening a tunnel, then serves until
// signalled or its parent closes stdin. The process owns no on-disk secrets.
func ServeChild(stdin io.Reader, stdout io.Writer) error {
	return serveChild(stdin, stdout, nil)
}

type directControl interface {
	install(int) error
	serve(*bufio.Reader, io.Writer)
}

func serveChild(stdin io.Reader, stdout io.Writer, flows flowDialer) error {
	stop := make(chan os.Signal, 1)
	signal.Notify(stop, syscall.SIGTERM, syscall.SIGINT)
	defer signal.Stop(stop)
	fmt.Fprintln(stdout, waitingLine)
	reader := bufio.NewReader(stdin)
	cfg, err := reader.ReadBytes('\n')
	if err != nil {
		return err
	}
	var direct directControl
	if flows != nil && bytes.HasPrefix(cfg, []byte(directPrefix)) {
		index, e := strconv.Atoi(strings.TrimSpace(string(cfg[len(directPrefix):])))
		var ok bool
		direct, ok = flows.(directControl)
		if e != nil || index <= 0 || !ok {
			return errors.New("invalid initial direct binding")
		}
		if err = direct.install(index); err != nil {
			return err
		}
		cfg, err = reader.ReadBytes('\n')
		if err != nil {
			return err
		}
	}
	e, err := start(cfg, flows)
	if err != nil {
		fmt.Fprintln(stdout, errorLine+err.Error())
		return err
	}
	fmt.Fprintln(stdout, readyLine)
	parentGone := make(chan struct{})
	go func() {
		defer close(parentGone)
		if direct != nil {
			direct.serve(reader, stdout)
		} else {
			io.Copy(io.Discard, reader)
		}
	}()
	select {
	case <-stop:
	case <-parentGone:
	}
	return e.Close()
}
