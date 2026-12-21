package ndscrypt

import (
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"math/bits"
)

const (
	// KeyTableSize is the size of the KEY1 Blowfish table, 18 P-array
	// entries followed by four 256 entry S-boxes.
	KeyTableSize = 0x1048

	// ARM7BIOSSize is the size of the Nintendo DS ARM7 BIOS.
	ARM7BIOSSize = 0x4000

	// ARM7BIOSKeyOffset is the offset of the KEY1 table within the
	// Nintendo DS ARM7 BIOS.
	ARM7BIOSKeyOffset = 0x30

	tableWords = KeyTableSize / 4
	pWords     = 18
	sBox0      = pWords
	sBox1      = sBox0 + 256
	sBox2      = sBox1 + 256
	sBox3      = sBox2 + 256
)

// ErrInvalidKey is returned when key material is neither a KEY1 table nor
// an ARM7 BIOS.
var ErrInvalidKey = errors.New("ndscrypt: key must be a KEY1 table or ARM7 BIOS")

// Key holds the Nintendo DS KEY1 table. It is not distributed with this
// package and must be supplied by the caller, either as the raw table (as
// used by ndstool as encr_data.bin) or as a dump of the ARM7 BIOS. A Key is
// safe for concurrent use.
type Key struct {
	table [tableWords]uint32
}

// NewKey returns a Key from b which must either be the KeyTableSize byte
// KEY1 table or the ARM7BIOSSize byte ARM7 BIOS.
func NewKey(b []byte) (*Key, error) {
	switch len(b) {
	case KeyTableSize:
	case ARM7BIOSSize:
		b = b[ARM7BIOSKeyOffset : ARM7BIOSKeyOffset+KeyTableSize]
	default:
		return nil, fmt.Errorf("%w: got %d bytes", ErrInvalidKey, len(b))
	}

	k := new(Key)

	for i := range k.table {
		k.table[i] = binary.LittleEndian.Uint32(b[i*4:])
	}

	return k, nil
}

// ReadKey is like NewKey but reads the key material from r.
func ReadKey(r io.Reader) (*Key, error) {
	b, err := io.ReadAll(io.LimitReader(r, ARM7BIOSSize+1))
	if err != nil {
		return nil, fmt.Errorf("ndscrypt: reading key: %w", err)
	}

	return NewKey(b)
}

// keybuf is a KEY1 Blowfish state after the keycode has been applied.
type keybuf [tableWords]uint32

func (k *keybuf) f(z uint32) uint32 {
	x := k[sBox0+(z>>24)]
	x += k[sBox1+(z>>16&0xff)]
	x ^= k[sBox2+(z>>8&0xff)]
	x += k[sBox3+(z&0xff)]

	return x
}

func (k *keybuf) encrypt(v *[2]uint32) {
	x, y := v[1], v[0]

	for i := range 16 {
		z := k[i] ^ x
		x = y ^ k.f(z)
		y = z
	}

	v[0] = x ^ k[16]
	v[1] = y ^ k[17]
}

func (k *keybuf) decrypt(v *[2]uint32) {
	x, y := v[1], v[0]

	for i := 17; i > 1; i-- {
		z := k[i] ^ x
		x = y ^ k.f(z)
		y = z
	}

	v[0] = x ^ k[1]
	v[1] = y ^ k[0]
}

// apply mixes the keycode into the state, using a modulo of 8 bytes as the
// secure area does.
func (k *keybuf) apply(keycode *[3]uint32) {
	k.encrypt((*[2]uint32)(keycode[1:3]))
	k.encrypt((*[2]uint32)(keycode[0:2]))

	for i := range pWords {
		k[i] ^= bits.ReverseBytes32(keycode[i%2])
	}

	var scratch [2]uint32

	for i := 0; i < tableWords; i += 2 {
		k.encrypt(&scratch)
		k[i], k[i+1] = scratch[1], scratch[0]
	}
}

// schedule returns the level 2 and level 3 KEY1 states for gamecode, which
// are needed for the secure area.
func (k *Key) schedule(gamecode uint32) (*keybuf, *keybuf) {
	level2 := keybuf(k.table)
	keycode := [3]uint32{gamecode, gamecode >> 1, gamecode << 1}

	level2.apply(&keycode)
	level2.apply(&keycode)

	level3 := level2

	keycode[1] <<= 1
	keycode[2] >>= 1

	level3.apply(&keycode)

	return &level2, &level3
}
