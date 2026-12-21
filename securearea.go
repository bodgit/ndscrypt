package ndscrypt

import (
	"bytes"
	"encoding/binary"
	"fmt"
)

const (
	// SecureAreaOffset is the offset of the secure area within a ROM.
	SecureAreaOffset = 0x4000

	// SecureAreaEncryptedSize is the number of bytes at the start of the
	// secure area that are encrypted.
	SecureAreaEncryptedSize = 0x800

	// PrefixSize is the number of bytes from the start of a ROM that
	// contain everything that differs between an encrypted and decrypted
	// ROM. Anything after this is identical.
	PrefixSize = SecureAreaOffset + SecureAreaEncryptedSize

	gamecodeOffset = 0x0c
	blockSize      = 8
)

//nolint:gochecknoglobals
var (
	encryObj      = []byte("encryObj")
	decryptedMark = []byte{0xff, 0xde, 0xff, 0xe7, 0xff, 0xde, 0xff, 0xe7}
)

// State describes the secure area of a ROM.
type State int

const (
	// StateNone means the ROM has no recognisable secure area, such as
	// homebrew, many prototypes, or a truncated file. Such ROMs are the
	// same in both encrypted and decrypted form.
	StateNone State = iota
	// StateEncrypted means the secure area is encrypted.
	StateEncrypted
	// StateDecrypted means the secure area is decrypted.
	StateDecrypted
)

func (s State) String() string {
	switch s {
	case StateNone:
		return "none"
	case StateEncrypted:
		return "encrypted"
	case StateDecrypted:
		return "decrypted"
	default:
		return fmt.Sprintf("State(%d)", int(s))
	}
}

func gamecode(rom []byte) uint32 {
	return binary.LittleEndian.Uint32(rom[gamecodeOffset:])
}

func getBlock(b []byte) [2]uint32 {
	return [2]uint32{binary.LittleEndian.Uint32(b), binary.LittleEndian.Uint32(b[4:])}
}

func putBlock(b []byte, v [2]uint32) {
	binary.LittleEndian.PutUint32(b, v[0])
	binary.LittleEndian.PutUint32(b[4:], v[1])
}

// Detect returns the State of the secure area in rom, which needs to be at
// least the first PrefixSize bytes of a ROM; anything shorter is StateNone.
func (k *Key) Detect(rom []byte) State {
	if len(rom) < PrefixSize {
		return StateNone
	}

	first := rom[SecureAreaOffset : SecureAreaOffset+blockSize]

	if bytes.Equal(first, decryptedMark) {
		return StateDecrypted
	}

	level2, level3 := k.schedule(gamecode(rom))

	v := getBlock(first)
	level2.decrypt(&v)
	level3.decrypt(&v)

	var b [blockSize]byte

	putBlock(b[:], v)

	if bytes.Equal(b[:], encryObj) {
		return StateEncrypted
	}

	return StateNone
}

// Decrypt decrypts the secure area of rom in place, which needs to be at
// least the first PrefixSize bytes of a ROM. It returns the State rom was
// in; rom is only changed if that is StateEncrypted.
func (k *Key) Decrypt(rom []byte) State {
	state := k.Detect(rom)
	if state != StateEncrypted {
		return state
	}

	k.decrypt(rom)
	copy(rom[SecureAreaOffset:], decryptedMark)

	return state
}

// Encrypt encrypts the secure area of rom in place, which needs to be at
// least the first PrefixSize bytes of a ROM. It returns the State rom was
// in; rom is only changed if that is StateDecrypted.
func (k *Key) Encrypt(rom []byte) State {
	state := k.Detect(rom)
	if state != StateDecrypted {
		return state
	}

	copy(rom[SecureAreaOffset:], encryObj)
	k.encrypt(rom)

	return state
}

// DecryptRaw decrypts the secure area of rom in place without checking for,
// or replacing, the "encryObj" marker. This is only for the few ROMs, such
// as some unlicensed cartridges, whose secure area is encrypted but has no
// marker; use Decrypt for anything else. rom needs to be at least the first
// PrefixSize bytes of a ROM, otherwise it is left unchanged. It returns the
// State rom was in before it was decrypted.
func (k *Key) DecryptRaw(rom []byte) State {
	state := k.Detect(rom)
	if len(rom) >= PrefixSize {
		k.decrypt(rom)
	}

	return state
}

// EncryptRaw is the inverse of DecryptRaw. It encrypts the secure area of
// rom in place without adding the "encryObj" marker. It returns the State
// rom was in before it was encrypted.
func (k *Key) EncryptRaw(rom []byte) State {
	state := k.Detect(rom)
	if len(rom) >= PrefixSize {
		k.encrypt(rom)
	}

	return state
}

func (k *Key) decrypt(rom []byte) {
	level2, level3 := k.schedule(gamecode(rom))
	area := rom[SecureAreaOffset:PrefixSize]

	v := getBlock(area)
	level2.decrypt(&v)
	putBlock(area, v)

	for i := 0; i < len(area); i += blockSize {
		v := getBlock(area[i:])
		level3.decrypt(&v)
		putBlock(area[i:], v)
	}
}

func (k *Key) encrypt(rom []byte) {
	level2, level3 := k.schedule(gamecode(rom))
	area := rom[SecureAreaOffset:PrefixSize]

	for i := 0; i < len(area); i += blockSize {
		v := getBlock(area[i:])
		level3.encrypt(&v)
		putBlock(area[i:], v)
	}

	v := getBlock(area)
	level2.encrypt(&v)
	putBlock(area, v)
}
