/*
Copyright 2020 The Board of Trustees of The Leland Stanford Junior University

Licensed under the Apache License, Version 2.0 (the "License");
you may not use this file except in compliance with the License.
You may obtain a copy of the License at

    http://www.apache.org/licenses/LICENSE-2.0

Unless required by applicable law or agreed to in writing, software
distributed under the License is distributed on an "AS IS" BASIS,
WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
See the License for the specific language governing permissions and
limitations under the License.

This file also includes code from
https://github.com/orcaman/concurrent-map/blob/master/concurrent_map.go
which is licensed under the MIT license (Copyright (c) 2014 streamrail)
*/

// Modified by Anemon (2026): see NOTICE. Changes in this file: every state access under the shard lock; processing flags removed (per-connection workers serialise instead).

package ghostwire

import (
	"sync"
)

// SHARD_COUNT is the number of independently locked shards of the state map.
var SHARD_COUNT = 4096

// pState is a sharded map from a connection key (remote IP and port) to its
// state. Every read or change of a packet_state happens while its shard's lock
// is held (with, view); callers never keep a *packet_state outside a callback.
type pState []*pStateShared

type pStateShared struct {
	items        map[string]*packet_state
	sync.RWMutex // guards items, every packet_state in it, and updated
	updated      bool
}

func NewpState() pState {
	m := make(pState, SHARD_COUNT)
	for i := 0; i < SHARD_COUNT; i++ {
		m[i] = &pStateShared{items: make(map[string]*packet_state)}
	}
	return m
}

func (m pState) GetShard(key string) *pStateShared {
	return m[uint(fnv32(key))%uint(SHARD_COUNT)]
}

// with runs fn on the key's state under the shard's write lock. It reports
// whether the key was present; fn is not called when it is not.
func (m pState) with(key string, fn func(ps *packet_state)) bool {
	shard := m.GetShard(key)
	shard.Lock()
	defer shard.Unlock()
	ps, ok := shard.items[key]
	if !ok {
		return false
	}
	fn(ps)
	shard.updated = true
	return true
}

// upsert runs fn on the key's state under the write lock, creating it first
// when absent.
func (m pState) upsert(key string, create func() *packet_state, fn func(ps *packet_state)) {
	shard := m.GetShard(key)
	shard.Lock()
	defer shard.Unlock()
	ps, ok := shard.items[key]
	if !ok {
		ps = create()
		shard.items[key] = ps
	}
	if fn != nil {
		fn(ps)
	}
	shard.updated = true
}

// view runs fn on the key's state under the read lock; fn must not modify it.
func (m pState) view(key string, fn func(ps *packet_state)) bool {
	shard := m.GetShard(key)
	shard.RLock()
	defer shard.RUnlock()
	ps, ok := shard.items[key]
	if !ok {
		return false
	}
	fn(ps)
	return true
}

func (m pState) Count() int {
	count := 0
	for i := 0; i < SHARD_COUNT; i++ {
		shard := m[i]
		shard.RLock()
		count += len(shard.items)
		shard.RUnlock()
	}
	return count
}

func (m pState) IsEmpty() bool {
	return m.Count() == 0
}

func (m pState) Has(key string) bool {
	shard := m.GetShard(key)
	shard.RLock()
	_, ok := shard.items[key]
	shard.RUnlock()
	return ok
}

// take removes the key and returns its state as it was (nil when absent).
func (m pState) take(key string) *packet_state {
	shard := m.GetShard(key)
	shard.Lock()
	defer shard.Unlock()
	ps, ok := shard.items[key]
	if !ok {
		return nil
	}
	delete(shard.items, key)
	shard.updated = true
	return ps
}

func (m pState) HasUpdates() bool {
	for i := 0; i < SHARD_COUNT; i++ {
		shard := m[i]
		shard.RLock()
		u := shard.updated
		shard.RUnlock()
		if u {
			return true
		}
	}
	return false
}

func (m pState) ResetUpdates() {
	for i := 0; i < SHARD_COUNT; i++ {
		shard := m[i]
		shard.Lock()
		shard.updated = false
		shard.Unlock()
	}
}

// CountAndHasUpdates counts the entries and reports whether any shard changed
// since the last reset, resetting the flags.
func (m pState) CountAndHasUpdates() (int, bool) {
	count := 0
	changed := false
	for i := range SHARD_COUNT {
		shard := m[i]
		shard.Lock()
		count += len(shard.items)
		if shard.updated {
			changed = true
		}
		shard.updated = false
		shard.Unlock()
	}
	return count, changed
}

func fnv32(key string) uint32 {
	hash := uint32(2166136261)
	const prime32 = uint32(16777619)
	for i := 0; i < len(key); i++ {
		hash *= prime32
		hash ^= uint32(key[i])
	}
	return hash
}
