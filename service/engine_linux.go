package main

import (
	"maps"
	"os"
	"os/exec"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"
)

type engineWorker struct {
	cmd       *exec.Cmd
	done      chan struct{}
	mu        sync.Mutex
	latest    map[string]string
	confirmed bool
	line      []byte
}

// Consume only bounded stage and catalogue indices from the child. Discard
// diagnostic messages, including any network data, without logging them.
func (w *engineWorker) Write(data []byte) (int, error) {
	for _, b := range data {
		if b != '\n' {
			if len(w.line) < 64 {
				w.line = append(w.line, b)
			}
			continue
		}
		if len(w.line) < 64 {
			fields := strings.Fields(string(w.line))
			if len(fields) == 3 && (fields[0] == "DV" || fields[0] == "DV_OK") {
				options := automatic[fields[1]]
				if i, err := strconv.Atoi(fields[2]); err == nil && i > 0 && i <= len(options) {
					w.mu.Lock()
					if fields[0] == "DV" {
						if fields[1] == "Discovery" && w.latest[fields[1]] != options[i-1] {
							w.confirmed = false
						}
						w.latest[fields[1]] = options[i-1]
					} else if fields[1] == "Discovery" && w.latest["Discovery"] == options[i-1] {
						w.confirmed = true
					}
					w.mu.Unlock()
				}
			}
		}
		w.line = w.line[:0]
	}
	return len(data), nil
}

func (w *engineWorker) choices() (map[string]string, bool) {
	w.mu.Lock()
	defer w.mu.Unlock()
	return maps.Clone(w.latest), w.confirmed
}

func (w *engineWorker) alive() bool {
	select {
	case <-w.done:
		return false
	default:
		return true
	}
}

func (w *engineWorker) close() {
	if w.alive() {
		_ = w.cmd.Process.Kill()
	}
	<-w.done
}

// An existing listener must never be treated as ours, even if its queue
// happens to have the same number. The kernel exposes the netlink port ID
// of the listener in column two. nfqws2's first NETFILTER socket uses its PID.
func ownsQueue(table string, number uint16, pid int) bool {
	for _, row := range strings.Split(table, "\n") {
		f := strings.Fields(row)
		if len(f) >= 5 && f[0] == strconv.Itoa(int(number)) {
			return f[1] == strconv.Itoa(pid) && f[3] == "2"
		}
	}
	return false
}

// Check the child's liveness independently of incoming traffic. A stopped
// listener still owns its queue, so nft's bypass alone would not protect LAN.
func (w *engineWorker) healthy(id uint16) bool {
	if !w.alive() {
		return false
	}
	pid := w.cmd.Process.Pid
	stat, err := os.ReadFile("/proc/" + strconv.Itoa(pid) + "/stat")
	if err != nil {
		return false
	}
	state := strings.LastIndexByte(string(stat), ')') + 2
	if state < 2 || state >= len(stat) || !strings.ContainsRune("RSD", rune(stat[state])) {
		return false
	}
	table, err := os.ReadFile("/proc/net/netfilter/nfnetlink_queue")
	return err == nil && ownsQueue(string(table), nativeQueue(id), pid)
}

func startEngine(profile string, id uint16) *engineWorker {
	args := engineArgs(profile, id)
	if len(args) == 0 {
		return nil
	}
	cmd := exec.Command(engineDir+"nfqws2", args...)
	cmd.Env = []string{"LC_ALL=C"}
	cmd.Dir = engineDir
	// Enter an unprivileged identity before exec. Only NFQUEUE and raw
	// sockets require capabilities. No shell, inherited environment, log
	// files, listening ports or writable configuration for the worker.
	cmd.SysProcAttr = &syscall.SysProcAttr{
		Credential:  &syscall.Credential{Uid: 65534, Gid: 65534},
		AmbientCaps: []uintptr{12, 13}, // CAP_NET_ADMIN, CAP_NET_RAW
		Pdeathsig:   syscall.SIGKILL,
	}
	w := &engineWorker{cmd: cmd, done: make(chan struct{})}
	if profile == "auto" {
		w.latest = map[string]string{}
		cmd.Stdout = w
	}
	started := make(chan error, 1)
	go func() {
		// Pdeathsig follows the creating Linux thread, not the process.
		runtime.LockOSThread()
		defer runtime.UnlockOSThread()
		defer close(w.done)
		err := cmd.Start()
		started <- err
		if err == nil {
			_ = cmd.Wait()
		}
	}()
	if <-started != nil {
		return nil
	}
	deadline := time.Now().Add(1800 * time.Millisecond)
	for w.alive() && time.Now().Before(deadline) {
		data, err := os.ReadFile("/proc/net/netfilter/nfnetlink_queue")
		if err == nil && ownsQueue(string(data), nativeQueue(id), cmd.Process.Pid) {
			return w
		}
		time.Sleep(15 * time.Millisecond)
	}
	w.close()
	return nil
}
