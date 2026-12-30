package traework

import (
	"sync"
	"time"
)

// convSaltStore 是 T2 conversation_id 的账号级盐存储（移植自面板 ConvSaltStore）。
//
// conversation_id 强绑定创建它的账号：跨号复用同一 ID 会 4011 并级联全池冷却，
// 因此派生 scope 必须含 AccountUID + 盐。内存有界 + TTL；启动时混入进程级随机
// bootSalt，重启后自动避开陈旧会话。零持久化。
type convSaltStore struct {
	mu       sync.Mutex
	bootSalt string
	entries  map[string]*convSaltEntry
	cap      int
	ttl      time.Duration
	now      func() time.Time
}

type convSaltEntry struct {
	salt   string
	epoch  uint32
	usedAt time.Time
}

func newConvSaltStore() *convSaltStore {
	return &convSaltStore{
		bootSalt: av3RandHex(8),
		entries:  make(map[string]*convSaltEntry),
		cap:      10000,
		ttl:      2 * time.Hour,
		now:      time.Now,
	}
}

func convSaltKey(accountUID, clientKey string) string {
	return accountUID + "\x00" + clientKey
}

// Get 返回 (accountUID, clientKey) 的当前盐与 epoch；不存在则创建 epoch=0 的条目。
func (s *convSaltStore) Get(accountUID, clientKey string) (salt string, epoch uint32) {
	if s == nil {
		return "", 0
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	now := s.now()
	s.pruneLocked(now)
	k := convSaltKey(accountUID, clientKey)
	e := s.entries[k]
	if e == nil {
		e = &convSaltEntry{salt: s.bootSalt + "-" + av3RandHex(8)}
		s.entries[k] = e
	}
	e.usedAt = now
	return e.salt, e.epoch
}

// pruneLocked 惰性清理过期条目；超过 cap 时整表重置（最坏重来，安全）。
func (s *convSaltStore) pruneLocked(now time.Time) {
	for k, e := range s.entries {
		if now.Sub(e.usedAt) > s.ttl {
			delete(s.entries, k)
		}
	}
	if len(s.entries) >= s.cap {
		s.entries = make(map[string]*convSaltEntry)
	}
}
