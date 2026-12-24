package main

import (
	"bytes"
	"embed"
	"encoding/binary"
	"net/netip"
	"time"
)

// Only local, build-time data. Neither the service nor the UI evaluates
// scripts, filenames or network addresses supplied by upstream profiles.
//
//go:embed profiles.json blobs/*.bin
var catalog embed.FS

type profile struct {
	Name  string
	Steps []struct {
		Blob    string
		Repeats int
	}
	packets [][]byte
}

var profiles = loadProfiles()

func loadProfiles() []profile {
	data, err := catalog.ReadFile("profiles.json")
	var list []profile
	if err != nil || !strict(data, &list) || len(list) == 0 || list[0].Name != "GENERAL" {
		panic("invalid built-in profile list")
	}
	used := map[string]bool{"auto": true, "": true}
	for i := range list {
		p := &list[i]
		if used[p.Name] || len(p.Steps) == 0 {
			panic("invalid built-in profile")
		}
		used[p.Name] = true
		for _, step := range p.Steps {
			blob, err := catalog.ReadFile("blobs/" + step.Blob + ".bin")
			if err != nil || len(blob) == 0 || len(blob) > 1250 || step.Repeats < 1 || step.Repeats > 10-len(p.packets) {
				panic("invalid built-in discovery data")
			}
			for j := 0; j < step.Repeats; j++ {
				p.packets = append(p.packets, blob)
			}
		}
	}
	return list
}

func validProfile(name string) bool {
	if name == "auto" {
		return true
	}
	for _, p := range profiles {
		if p.Name == name {
			return true
		}
	}
	return false
}

const responseWindow = 3 * time.Second

// One short observation window per WAN. Only actual client requests
// advance the selection. Concurrent requests use the same candidate.
// Match replies before reverse NAT, including both ports and the SSRC.
type attemptKey struct {
	server                 [4]byte
	clientPort, serverPort uint16
	ssrc                   uint32
}
type selection struct {
	fixed     bool
	index     int
	confirmed bool
	pending   map[attemptKey]bool
	until     time.Time
	advance   bool
}

func selectProfile(name string) selection {
	s := selection{fixed: name != "auto", pending: make(map[attemptKey]bool)}
	for i, p := range profiles {
		if p.Name == name {
			s.index = i
		}
	}
	return s
}

func (s *selection) expire(now time.Time) {
	if len(s.pending) > 0 && !now.Before(s.until) {
		clear(s.pending)
		s.confirmed = false
		s.advance = !s.fixed
	}
}

func (s *selection) request(ip []byte, now time.Time) profile {
	s.expire(now)
	be := binary.BigEndian
	k := attemptKey{[4]byte(ip[16:]), be.Uint16(ip[20:]), be.Uint16(ip[22:]), be.Uint32(ip[32:])}
	// A stream of overlapping attempts must not extend the window forever.
	// Wait for a real request before changing the profile shown in the UI.
	if len(s.pending) == 0 {
		if s.advance {
			s.index = (s.index + 1) % len(profiles)
			s.advance = false
		}
		s.until = now.Add(responseWindow)
	}
	if len(s.pending) < 512 {
		s.pending[k] = true
	}
	return profiles[s.index]
}

func (s *selection) reply(ip []byte, wan [4]byte, now time.Time) bool {
	be := binary.BigEndian
	if !discoveryPacket(ip, 2) || [4]byte(ip[16:]) != wan || be.Uint16(ip[100:]) == 0 {
		return false
	}
	k := attemptKey{[4]byte(ip[12:]), be.Uint16(ip[22:]), be.Uint16(ip[20:]), be.Uint32(ip[32:])}
	if !s.pending[k] || !now.Before(s.until) {
		return false
	}
	addr, _, found := bytes.Cut(ip[36:100], []byte{0})
	a, err := netip.ParseAddr(string(addr))
	if !found || err != nil || !wanUnicast(a) {
		return false
	}
	clear(s.pending)
	s.confirmed = true
	return true
}
