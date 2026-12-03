// File purpose: Binds routing and session authority to an individual transport connection.
// Copyright (c) 2026 RealisLux
// SPDX-License-Identifier: MIT
// Project: https://github.com/RealisLux/NeoDSE

package server

func (s *Server) clearRouteSession(agentID, connectionID string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if session := s.sessions[agentID]; session != nil && session.connectionID == connectionID {
		s.removeSessionLocked(agentID)
	}
}
