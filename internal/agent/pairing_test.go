// File purpose: Checks adaptive enrollment timing, outages and independent code expiry.
// Copyright (c) 2026 RealisLux
// SPDX-License-Identifier: MIT
// Project: https://github.com/RealisLux/NeoDSE

package agent

import (
	"testing"
	"time"

	"github.com/RealisLux/NeoDSE/internal/protocol"
)

func TestEnrollmentPollingSchedule(t *testing.T) {
	var w enrollmentWait
	start := time.Unix(1_800_000_000, 0)
	for _, tc := range []struct{ elapsed, interval time.Duration }{
		{0, 5 * time.Second},
		{time.Minute - time.Second, 5 * time.Second},
		{time.Minute, 15 * time.Second},
		{5*time.Minute - time.Second, 15 * time.Second},
		{5 * time.Minute, 30 * time.Second},
		{30*time.Minute - time.Second, 30 * time.Second},
		{30 * time.Minute, time.Minute},
		{24 * time.Hour, time.Minute},
	} {
		now := start.Add(tc.elapsed)
		reply := protocol.PairingReply{Code: "K7MP4XRT", ExpiresAt: now.Add(5 * time.Minute).Unix()}
		delay := w.next(now, reply, false)
		if delay < tc.interval*9/10 || delay > tc.interval*11/10 || !w.started.Equal(start) {
			t.Fatalf("after %v got %v, want about %v", tc.elapsed, delay, tc.interval)
		}
	}
	now := start.Add(25 * time.Hour)
	reply := protocol.PairingReply{Code: "AX7MP4XR", ExpiresAt: now.Add(time.Second).Unix()}
	if delay := w.next(now, reply, false); delay != time.Second {
		t.Fatal("renewal missed expiry", delay)
	}
	if delay := w.next(now, protocol.PairingReply{}, true); delay != time.Second || w.pending != reply {
		t.Fatal("outage lost active code", delay)
	}
	w.next(now.Add(time.Second), protocol.PairingReply{}, true)
	if w.pending.Code != "" {
		t.Fatal("expired code retained")
	}
}

func TestEnrollmentOutageAndDisabled(t *testing.T) {
	var w enrollmentWait
	now := time.Now()
	for _, s := range []int{2, 4, 8, 16, 32, 64, 120, 120} {
		expected := time.Duration(s) * time.Second
		delay := w.next(now, protocol.PairingReply{}, true)
		if delay < expected*9/10 || delay > expected*11/10 || delay > 2*time.Minute {
			t.Fatal("unexpected retry", delay)
		}
		now = now.Add(delay)
	}
	delay := w.next(now, protocol.PairingReply{Disabled: true}, false)
	if !w.pending.Disabled || delay < 270*time.Second || delay > 330*time.Second || w.backoff != 0 {
		t.Fatal("incorrect disabled delay", delay)
	}
	reply := protocol.PairingReply{Code: "K7MP4XRT", ExpiresAt: now.Add(5 * time.Minute).Unix()}
	delay = w.next(now, reply, false)
	if w.pending != reply || delay < 4500*time.Millisecond || delay > 5500*time.Millisecond {
		t.Fatal("did not resume normal polling", delay)
	}
}

func TestEnrollmentReplyValidation(t *testing.T) {
	expires := time.Now().Add(time.Minute).Unix()
	for _, reply := range []protocol.PairingReply{
		{Code: "K7MP4XRT", ExpiresAt: time.Now().Unix()},
		{Code: "K7MP4XRT", ExpiresAt: expires, Disabled: true},
		{Code: "K7MP4XRT", ExpiresAt: expires, AgentID: "screen"},
		{Code: "K7MP4XR!", ExpiresAt: expires},
		{Code: "K7MP4XRT", ExpiresAt: expires, FriendlyName: "premature"},
	} {
		if validEnrollment(reply) {
			t.Fatal("accepted ambiguous or invalid reply")
		}
	}
}
