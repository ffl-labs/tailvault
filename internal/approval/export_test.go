// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Tailvault Authors

package approval

// WaiterCount reports registered Await channels (test hook).
func (s *Service) WaiterCount() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	n := 0
	for _, w := range s.waiters {
		n += len(w)
	}
	return n
}

// HeaderSafe exposes headerSafe to tests.
func HeaderSafe(v string) string { return headerSafe(v) }
