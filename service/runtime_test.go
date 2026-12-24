package main

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func applyConfig(m *manager, next Settings) Status {
	req, _ := json.Marshal(map[string]any{"action": "apply", "settings": next})
	return m.request(context.Background(), req)
}

func TestRuntimeIncident(t *testing.T) {
	m, f := rig(t)
	ctx := context.Background()
	if r := applyConfig(m, m.status.Config); r.State != "active" {
		t.Fatal(r)
	}
	f.wrong = true
	// A delayed renewal must not throw away the wrong-path counter.
	m.tick(ctx, time.Now().Add(31*time.Second))
	if m.status.Reason != "path" || f.installed || m.status.Counters.Other != 1 {
		t.Fatal(m.status)
	}
	if data := readText(m.runtimeFile("incident")); data == "" || strings.Contains(data, mac1) || strings.Contains(data, "192.168.") {
		t.Fatal("bad incident storage")
	}
	f.wrong = false
	m.blocked = nil
	m.restoreIncident()
	old := f.neigh
	f.neigh = ""
	m.tick(ctx, time.Now())
	f.neigh = old
	m.tick(ctx, time.Now())
	if m.status.Reason != "path" || m.status.Counters.Other != 1 || f.installed {
		t.Fatal(m.status)
	}
	cfg := m.status.Config
	cfg.Autostart = true
	if r := applyConfig(m, cfg); r.Reason != "path" || r.Config.Revision != 2 || f.installed {
		t.Fatal(r)
	}
	for _, bad := range []string{
		`{"action":"retry","settings":{},"revision":2}`,
		`{"action":"retry","revision":null}`,
		`{"action":"retry","revision":-1}`,
		`{"action":"retry"}`,
		`{"action":"get_status","revision":1}`,
	} {
		if r := m.request(ctx, []byte(bad)); r.Error != "invalid" {
			t.Fatal(r)
		}
	}
	if r := m.request(ctx, []byte(`{"action":"retry","revision":1}`)); r.Error != "conflict" || f.installed {
		t.Fatal(r)
	}
	retry := []byte(`{"action":"retry","revision":2}`)
	if r := m.request(ctx, retry); r.State != "active" || !f.installed || r.Config.Revision != 2 || !r.Config.Autostart || exists(m.runtimeFile("incident")) {
		t.Fatal(r)
	}
	if r := m.request(ctx, retry); r.Error != "conflict" {
		t.Fatal(r)
	}
}

func TestIncompleteIncident(t *testing.T) {
	m, f := rig(t)
	m.status.Config.Revision = 1
	if err := os.WriteFile(m.runtimeFile("incident"), []byte("{"), 0600); err != nil {
		t.Fatal(err)
	}
	m.restoreIncident()
	m.tick(context.Background(), time.Now())
	if f.installed || m.status.Reason != "incident" {
		t.Fatal(m.status)
	}
	if r := m.request(context.Background(), []byte(`{"action":"retry","revision":1}`)); r.State != "active" {
		t.Fatal(r)
	}
}

func TestPathChangeMustBeVerified(t *testing.T) {
	m, f := rig(t)
	ctx := context.Background()
	tick := func() { m.tick(ctx, time.Now()) }
	tick()
	f.wrong = true
	tick()
	f.wrong = false
	// A cosmetic policy edit and transient switch must not release the path.
	f.extra = `,"name":"changed"`
	tick()
	if f.installed || m.status.Reason != "path" {
		t.Fatal(m.status)
	}
	f.kind = "wg"
	m.fw.run = func(ctx context.Context, exe string, args ...string) (string, error) {
		if exe == "nft" && args[0] == "-c" {
			f.kind = "awg"
		}
		return f.run(ctx, exe, args...)
	}
	tick()
	tick()
	if f.installed || m.status.Reason != "path" {
		t.Fatal(m.status)
	}
	m.fw.run = f.run
	f.kind = "wg"
	tick()
	if !f.installed || exists(m.runtimeFile("incident")) {
		t.Fatal(m.status)
	}
}

func TestIncidentDuringCleanup(t *testing.T) {
	m, f := rig(t)
	m.fw.beforeRemove = m.recordIncident
	ctx := context.Background()
	m.tick(ctx, time.Now())
	reads := 0
	m.fw.run = func(ctx context.Context, exe string, args ...string) (string, error) {
		if exe == "nft" && args[0] == "-n" {
			reads++
			if reads == 2 {
				f.wrong = true
			}
		}
		return f.run(ctx, exe, args...)
	}
	m.tick(ctx, time.Now().Add(31*time.Second))
	if f.installed || f.creates != 1 || m.status.Reason != "path" || m.status.Counters.Other != 1 {
		t.Fatal(f, m.status)
	}
}

func TestStopWriteFailure(t *testing.T) {
	m, f := rig(t)
	ctx := context.Background()
	if r := applyConfig(m, m.status.Config); r.State != "active" {
		t.Fatal(r)
	}
	enabled := m.status.Config
	off := enabled
	off.Enabled = false
	file := m.file
	m.file = filepath.Join(m.fw.dir, "missing", "config.json")
	if r := applyConfig(m, off); r.Error != "storage" || f.installed {
		t.Fatal(r)
	}
	m.tick(ctx, time.Now())
	if m.status.Reason != "storage" || !exists(m.runtimeFile("disabled")) {
		t.Fatal(m.status)
	}
	cfg, e := loadSettings(file, m.boot)
	if e != nil || !cfg.Enabled {
		t.Fatal(cfg, e)
	}
	// Same boot, old file still enabled. A stale browser must not win.
	m.status.Config = cfg
	m.pendingStop = false
	m.restoreStop()
	m.file = file
	if r := applyConfig(m, enabled); r.Error != "storage" || f.installed || m.status.Config.Enabled {
		t.Fatal(r)
	}
	m.tick(ctx, time.Now())
	if m.status.State != "off" || f.installed || m.pendingStop || exists(m.runtimeFile("disabled")) {
		t.Fatal(m.status)
	}
	if r := applyConfig(m, enabled); r.Error != "conflict" {
		t.Fatal(r)
	}
	if got, e := loadSettings(file, m.boot); e != nil || got.Enabled {
		t.Fatal(got, e)
	}
}

func TestNeighborChangeDuringCheck(t *testing.T) {
	for _, change := range []string{"added", "removed", "changed"} {
		t.Run(change, func(t *testing.T) {
			m, f := rig(t)
			ctx := context.Background()
			m.tick(ctx, time.Now())
			seen := 0
			m.sys.run = func(ctx context.Context, exe string, args ...string) (string, error) {
				if exe+" "+strings.Join(args, " ") == "ip -4 neigh show dev br-home" {
					seen++
					if seen == 2 {
						switch change {
						case "added":
							f.neigh += "\n192.168.9.4 lladdr 02:00:00:00:00:04 REACHABLE"
						case "removed":
							f.neigh = strings.Replace(f.neigh, "REACHABLE", "FAILED", 1)
						case "changed":
							f.neigh = strings.Replace(f.neigh, mac1, "02:00:00:00:00:04", 1)
						}
					}
				}
				return f.run(ctx, exe, args...)
			}
			m.tick(ctx, time.Now())
			if !f.installed || f.removals != 0 || f.creates != 1 {
				t.Fatal(m.status)
			}
			if change == "added" && m.status.Count != 2 {
				t.Fatal("new pair admitted too early")
			}
			if change != "added" && m.fw.previous.Members[0].MAC == mac1 {
				t.Fatal("stale MAC retained")
			}
			m.tick(ctx, time.Now())
			if change == "added" && m.status.Count != 3 {
				t.Fatal(m.status)
			}
		})
	}
}

func TestRecoverPrivateFiles(t *testing.T) {
	m, _ := rig(t)
	for _, file := range []string{"batch-1", ".write-2345", "batch-extra", ".write-notes", "config.json"} {
		if err := os.WriteFile(m.runtimeFile(file), []byte("x"), 0600); err != nil {
			t.Fatal(err)
		}
	}
	if err := m.fw.recoverFiles(); err != nil {
		t.Fatal(err)
	}
	if exists(m.runtimeFile("batch-1")) || exists(m.runtimeFile(".write-2345")) {
		t.Fatal("temporary files remain")
	}
	for _, file := range []string{"batch-extra", ".write-notes", "config.json"} {
		if !exists(m.runtimeFile(file)) {
			t.Fatal(file)
		}
	}
}
