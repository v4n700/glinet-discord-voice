package main

import (
	"bufio"
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"net"
	"os"
	"os/exec"
	"os/signal"
	"syscall"
	"time"
)

const socketPath = runDir + "/panel.sock"

func execute(ctx context.Context, name string, args ...string) (string, error) {
	ctx, cancel := context.WithTimeout(ctx, 2*time.Second)
	defer cancel()
	c := exec.CommandContext(ctx, name, args...)
	c.Env = []string{"PATH=/usr/sbin:/usr/bin:/sbin:/bin", "LC_ALL=C"}
	out, err := c.Output()
	if ctx.Err() != nil {
		return "", ctx.Err()
	}
	return string(out), err
}
func compatible() bool {
	return readText("/tmp/sysinfo/model") == "GL.iNet GL-MT6000" && readText("/etc/glversion") == "4.11.5"
}
func reality() bool {
	return exists("/var/run/glinet-reality/active-lease") || exists("/etc/glinet-reality/tunnel-protection.json")
}
func private(dir string) bool {
	if err := os.Mkdir(dir, 0700); err != nil && !errors.Is(err, os.ErrExist) {
		return false
	}
	info, e := os.Lstat(dir)
	return e == nil && info.IsDir() && info.Mode().Perm() == 0700 && info.Sys().(*syscall.Stat_t).Uid == 0
}
func lockService(cleanup bool) *os.File {
	f, err := os.OpenFile(runDir+"/lock", os.O_CREATE|os.O_RDWR|syscall.O_NOFOLLOW, 0600)
	if err != nil {
		return nil
	}
	limit := time.Now().Add(10 * time.Second)
	for syscall.Flock(int(f.Fd()), syscall.LOCK_EX|syscall.LOCK_NB) != nil {
		if !cleanup || time.Now().After(limit) {
			f.Close()
			return nil
		}
		time.Sleep(100 * time.Millisecond)
	}
	return f
}
func serve(ctx context.Context, m *manager) bool {
	_ = os.Remove(socketPath)
	listener, e := net.ListenUnix("unix", &net.UnixAddr{Name: socketPath, Net: "unix"})
	if e != nil {
		return false
	}
	defer listener.Close()
	if os.Chmod(socketPath, 0600) != nil {
		return false
	}
	// A single event loop serializes writes, polls and removal. No open TCP port.
	next := time.Now()
	for ctx.Err() == nil {
		if !time.Now().Before(next) {
			next = time.Now().Add(interval)
			m.tick(ctx, time.Now())
			if !m.status.Config.Enabled && !m.dirty {
				next = time.Now().Add(15 * time.Second)
			}
			if time.Until(next) < time.Second {
				next = time.Now().Add(time.Second)
			}
		}
		_ = listener.SetDeadline(minTime(next, time.Now().Add(400*time.Millisecond)))
		c, err := listener.AcceptUnix()
		if err != nil {
			if n, ok := err.(net.Error); ok && n.Timeout() {
				continue
			}
			return false
		}
		_ = c.SetDeadline(time.Now().Add(600 * time.Millisecond))
		data, err := bufio.NewReaderSize(c, 8192).ReadSlice('\n')
		if err == nil && ctx.Err() == nil {
			_ = c.SetDeadline(time.Now().Add(10 * time.Second))
			prev := m.status.Config.Revision
			reply := m.request(ctx, data)
			if prev != m.status.Config.Revision {
				next = time.Now().Add(interval)
			}
			_ = json.NewEncoder(c).Encode(reply)
		}
		c.Close()
	}
	return true
}
func minTime(a, b time.Time) time.Time {
	if a.Before(b) {
		return a
	}
	return b
}
func start(cleanup bool) bool {
	syscall.Umask(0077)
	_ = os.Setenv("PATH", "/usr/sbin:/usr/bin:/sbin:/bin")
	if !private(runDir) {
		return false
	}
	lock := lockService(cleanup)
	if lock == nil {
		return false
	}
	defer lock.Close()
	fw := firewall{run: execute, dir: runDir, owner: readText(runDir + "/owner"), openQueue: openDirectQueue}
	if fw.recoverFiles() != nil {
		return false
	}
	m := manager{sys: system{run: execute, conflict: reality, supported: compatible, routes: verifyLinuxRoutes}, file: stateDir + "/config.json", boot: readText("/proc/sys/kernel/random/boot_id"), fw: fw}
	m.restoreIncident()
	m.fw.beforeRemove = m.recordIncident
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	why := m.fw.remove(ctx)
	cancel()
	if cleanup {
		_ = os.Remove(socketPath)
		return why == "" || why == "foreign"
	}
	if !compatible() || !private(stateDir) {
		return false
	}
	if !tag.MatchString(m.fw.owner) {
		var token [16]byte
		if _, e := rand.Read(token[:]); e != nil {
			return false
		}
		m.fw.owner = "owner_" + hex.EncodeToString(token[:])
		if writePrivate(runDir+"/owner", []byte(m.fw.owner)) != nil {
			return false
		}
	}
	m.dirty = why != ""
	if m.boot == "" {
		return false
	}
	settings, err := loadSettings(m.file, m.boot)
	m.status.Config = settings
	m.invalid = err != nil
	m.restoreStop()
	if recoverTemps(stateDir, false) != nil {
		return false
	}
	ctx, cancel = signal.NotifyContext(context.Background(), syscall.SIGTERM, syscall.SIGINT, syscall.SIGHUP)
	defer cancel()
	ok := serve(ctx, &m)
	m.dirty = true
	m.stop("off")
	return ok && !m.dirty
}
func main() {
	if len(os.Args) != 2 || os.Args[1] != "serve" && os.Args[1] != "cleanup" || !start(os.Args[1] == "cleanup") {
		os.Exit(1)
	}
}
