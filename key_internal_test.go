package ndscrypt

import (
	"math/rand/v2"
	"testing"

	"github.com/stretchr/testify/assert"
)

func randomKey(t *testing.T) *Key {
	t.Helper()

	rng := rand.New(rand.NewPCG(1, 2)) //nolint:gosec

	k := new(Key)
	for i := range k.table {
		k.table[i] = rng.Uint32()
	}

	return k
}

func TestBlockRoundTrip(t *testing.T) {
	t.Parallel()

	k := randomKey(t)
	level2, level3 := k.schedule(0x45505841)

	assert.NotEqual(t, *level2, *level3)

	for _, kb := range []*keybuf{level2, level3} {
		for _, v := range [][2]uint32{{0, 0}, {0xdeadbeef, 0xcafebabe}, {0xffffffff, 1}} {
			got := v

			kb.encrypt(&got)
			assert.NotEqual(t, v, got)

			kb.decrypt(&got)
			assert.Equal(t, v, got)
		}
	}
}
