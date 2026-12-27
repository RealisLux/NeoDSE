// File purpose: Bounds HTTP delivery work and orders writes for each display.
// Copyright (c) 2026 RealisLux
// SPDX-License-Identifier: MIT
// Project: https://github.com/RealisLux/NeoDSE

package server

import (
	"errors"
	"sync"

	"github.com/RealisLux/NeoDSE/internal/instruction"
	"github.com/RealisLux/NeoDSE/internal/store"
	"github.com/RealisLux/NeoDSE/internal/wire"
)

const (
	maxDispatchWorkers = 8
	maxDispatchTargets = 2 * wire.MaxConnectedAgents
)

var errDispatchBusy = errors.New("delivery queue full or controller stopping")

type dispatcher struct {
	mu              sync.Mutex
	workers         sync.WaitGroup
	active, pending int
	queues          map[string][]func()
	ready           []string
}

func (s *Server) stopping() bool {
	s.httpMu.Lock()
	defer s.httpMu.Unlock()
	return s.httpClosing
}

// admit reserves room before the transaction and queues in commit order.
// A group may include every connected display. Offline targets stay in SQLite.
func (s *Server) admit(target string, commit func() error) error {
	d := &s.dispatch
	d.mu.Lock()
	defer d.mu.Unlock()
	needed := 1
	if target == broadcastTarget {
		needed = wire.MaxConnectedAgents
	}
	if d.pending+needed > maxDispatchTargets || s.stopping() {
		return errDispatchBusy
	}
	return commit()
}

// enqueue runs under admit. Only idle targets enter ready, so a blocked
// connection cannot occupy multiple workers or reorder its own commands.
func (d *dispatcher) enqueue(id string, send func()) {
	if d.queues == nil {
		d.queues = make(map[string][]func())
	}
	if len(d.queues[id]) == 0 {
		d.ready = append(d.ready, id)
		if d.active < maxDispatchWorkers {
			d.active++
			d.workers.Go(d.run)
		}
	}
	d.queues[id] = append(d.queues[id], send)
	d.pending++
}

func (d *dispatcher) run() {
	d.mu.Lock()
	defer d.mu.Unlock()
	for len(d.ready) != 0 {
		id := d.ready[0]
		d.ready = d.ready[1:]
		send := d.queues[id][0]
		d.mu.Unlock()
		send()
		d.mu.Lock()

		d.pending--
		queue := d.queues[id]
		queue[0] = nil
		if len(queue) == 1 {
			delete(d.queues, id)
		} else {
			d.queues[id] = queue[1:]
			d.ready = append(d.ready, id)
		}
	}
	d.active--
}

func (s *Server) enqueueDesired(records []store.DesiredRecord, eventID string) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	for _, record := range records {
		if s.sessions[record.AgentID] == nil {
			continue // Reconnect always loads the latest committed state.
		}
		apply := ""
		if record.PlaybackOnly {
			apply = "playback"
		}
		record.State = instruction.DesiredState{} // Reload at send time; don't retain playlists.
		s.dispatch.enqueue(record.AgentID, func() {
			if !s.stopping() {
				_ = s.publishDesiredStateWithApply(record, eventID, apply)
			}
		})
	}
}
