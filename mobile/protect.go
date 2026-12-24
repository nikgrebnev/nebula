package mobile

import (
	"sync"

	"github.com/slackhq/nebula/udp"
)

type protectManager struct {
	mu         sync.Mutex
	nextToken  uint64
	tokens     map[uint64]func(int) bool
	activeTok  uint64
	registerFn func(func(int) bool)
}

func newProtectManager(registerFn func(func(int) bool)) *protectManager {
	return &protectManager{
		tokens:     make(map[uint64]func(int) bool),
		registerFn: registerFn,
	}
}

var defaultProtectMgr = newProtectManager(udp.RegisterProtectFn)

func acquireProtect(cb PlatformCallback) uint64 {
	return defaultProtectMgr.acquire(cb)
}

func releaseProtect(token uint64) {
	defaultProtectMgr.release(token)
}

func (m *protectManager) acquire(cb PlatformCallback) uint64 {
	if m == nil {
		return 0
	}
	if cb == nil {
		m.mu.Lock()
		defer m.mu.Unlock()
		if len(m.tokens) == 0 && m.registerFn != nil {
			m.registerFn(nil)
		}
		return 0
	}

	fn := func(fd int) bool {
		return cb.ProtectSocket(fd)
	}

	m.mu.Lock()
	defer m.mu.Unlock()
	m.nextToken++
	tok := m.nextToken
	m.tokens[tok] = fn
	m.activeTok = tok
	if m.registerFn != nil {
		m.registerFn(fn)
	}
	return tok
}

func (m *protectManager) release(token uint64) {
	if m == nil || token == 0 {
		return
	}

	m.mu.Lock()
	defer m.mu.Unlock()
	if _, ok := m.tokens[token]; !ok {
		return
	}
	delete(m.tokens, token)

	var nextFn func(int) bool
	var clear bool
	if len(m.tokens) == 0 {
		m.activeTok = 0
		clear = true
	} else if m.activeTok == token {
		var best uint64
		for k := range m.tokens {
			if k > best {
				best = k
			}
		}
		m.activeTok = best
		nextFn = m.tokens[best]
	}
	if m.registerFn != nil {
		if clear {
			m.registerFn(nil)
		} else if nextFn != nil {
			m.registerFn(nextFn)
		}
	}
}
