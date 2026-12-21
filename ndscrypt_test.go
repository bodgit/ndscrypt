package ndscrypt_test

import (
	"archive/zip"
	"bytes"
	"encoding/binary"
	"io"
	"math/rand/v2"
	"testing"
	"testing/iotest"

	"github.com/bodgit/ndscrypt"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

const romSize = 0x10000

// syntheticKey returns a Key made from random data. It is not the real KEY1
// table so it only proves the conversions are self-consistent; the real key
// is checked against the No-Intro datfiles.
func syntheticKey(t *testing.T) *ndscrypt.Key {
	t.Helper()

	rng := rand.New(rand.NewPCG(3, 4)) //nolint:gosec

	b := make([]byte, ndscrypt.KeyTableSize)
	for i := 0; i < len(b); i += 4 {
		binary.LittleEndian.PutUint32(b[i:], rng.Uint32())
	}

	k, err := ndscrypt.NewKey(b)
	require.NoError(t, err)

	return k
}

// decryptedROM returns a fake ROM with a decrypted secure area.
func decryptedROM(t *testing.T) []byte {
	t.Helper()

	rng := rand.New(rand.NewPCG(5, 6)) //nolint:gosec

	rom := make([]byte, romSize)
	for i := 0; i < len(rom); i += 4 {
		binary.LittleEndian.PutUint32(rom[i:], rng.Uint32())
	}

	copy(rom[0x0c:], "ATSE")
	binary.LittleEndian.PutUint32(rom[ndscrypt.SecureAreaOffset:], 0xe7ffdeff)
	binary.LittleEndian.PutUint32(rom[ndscrypt.SecureAreaOffset+4:], 0xe7ffdeff)

	return rom
}

func TestNewKey(t *testing.T) {
	t.Parallel()

	bios := make([]byte, ndscrypt.ARM7BIOSSize)
	copy(bios[ndscrypt.ARM7BIOSKeyOffset:], bytes.Repeat([]byte{1}, ndscrypt.KeyTableSize))

	fromBIOS, err := ndscrypt.NewKey(bios)
	require.NoError(t, err)

	fromTable, err := ndscrypt.ReadKey(bytes.NewReader(bios[ndscrypt.ARM7BIOSKeyOffset:][:ndscrypt.KeyTableSize]))
	require.NoError(t, err)

	assert.Equal(t, fromTable, fromBIOS)

	_, err = ndscrypt.NewKey(make([]byte, 100))
	require.ErrorIs(t, err, ndscrypt.ErrInvalidKey)

	_, err = ndscrypt.ReadKey(bytes.NewReader(make([]byte, ndscrypt.ARM7BIOSSize+1)))
	require.ErrorIs(t, err, ndscrypt.ErrInvalidKey)
}

func TestRoundTrip(t *testing.T) {
	t.Parallel()

	const start, end = ndscrypt.SecureAreaOffset, ndscrypt.PrefixSize

	k := syntheticKey(t)
	plain := decryptedROM(t)

	rom := bytes.Clone(plain)
	assert.Equal(t, ndscrypt.StateDecrypted, k.Detect(rom))

	assert.Equal(t, ndscrypt.StateDecrypted, k.Encrypt(rom))
	assert.Equal(t, ndscrypt.StateEncrypted, k.Detect(rom))
	assert.Equal(t, plain[:start], rom[:start])
	assert.NotEqual(t, plain[start:end], rom[start:end])
	assert.Equal(t, plain[end:], rom[end:])

	// Already encrypted, nothing should change
	encrypted := bytes.Clone(rom)
	assert.Equal(t, ndscrypt.StateEncrypted, k.Encrypt(rom))
	assert.Equal(t, encrypted, rom)

	assert.Equal(t, ndscrypt.StateEncrypted, k.Decrypt(rom))
	assert.Equal(t, plain, rom)
}

func TestNone(t *testing.T) {
	t.Parallel()

	k := syntheticKey(t)

	for name, rom := range map[string][]byte{
		"empty":     {},
		"truncated": decryptedROM(t)[:ndscrypt.PrefixSize-1],
		"zeroes":    make([]byte, romSize),
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			orig := bytes.Clone(rom)

			assert.Equal(t, ndscrypt.StateNone, k.Decrypt(rom))
			assert.Equal(t, ndscrypt.StateNone, k.Encrypt(rom))
			assert.Equal(t, orig, rom)
		})
	}
}

func readAll(t *testing.T, r io.Reader, newReader func(io.Reader) (*ndscrypt.Reader, error)) ([]byte, ndscrypt.State) {
	t.Helper()

	cr, err := newReader(r)
	require.NoError(t, err)

	b, err := io.ReadAll(cr)
	require.NoError(t, err)

	return b, cr.State()
}

func TestReader(t *testing.T) {
	t.Parallel()

	k := syntheticKey(t)
	plain := decryptedROM(t)

	encrypted := bytes.Clone(plain)
	k.Encrypt(encrypted)

	tests := map[string]struct {
		in      []byte
		convert func(io.Reader) (*ndscrypt.Reader, error)
		state   ndscrypt.State
		out     []byte
	}{
		"decrypt":           {encrypted, k.NewDecryptReader, ndscrypt.StateEncrypted, plain},
		"encrypt":           {plain, k.NewEncryptReader, ndscrypt.StateDecrypted, encrypted},
		"already decrypted": {plain, k.NewDecryptReader, ndscrypt.StateDecrypted, plain},
		"already encrypted": {encrypted, k.NewEncryptReader, ndscrypt.StateEncrypted, encrypted},
		"short":             {plain[:100], k.NewEncryptReader, ndscrypt.StateNone, plain[:100]},
		"empty":             {[]byte{}, k.NewDecryptReader, ndscrypt.StateNone, []byte{}},
	}

	for name, tt := range tests {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			for _, r := range []io.Reader{
				bytes.NewReader(tt.in),
				iotest.OneByteReader(bytes.NewReader(tt.in)),
				iotest.DataErrReader(bytes.NewReader(tt.in)),
			} {
				out, state := readAll(t, r, tt.convert)
				assert.Equal(t, tt.state, state)
				assert.Equal(t, tt.out, out)
			}
		})
	}
}

func TestReaderError(t *testing.T) {
	t.Parallel()

	_, err := syntheticKey(t).NewDecryptReader(iotest.ErrReader(io.ErrClosedPipe))
	require.ErrorIs(t, err, io.ErrClosedPipe)
}

func TestReaderZip(t *testing.T) {
	t.Parallel()

	k := syntheticKey(t)
	plain := decryptedROM(t)

	buf := new(bytes.Buffer)
	zw := zip.NewWriter(buf)

	w, err := zw.Create("game.nds")
	require.NoError(t, err)

	_, err = w.Write(plain)
	require.NoError(t, err)
	require.NoError(t, zw.Close())

	zr, err := zip.NewReader(bytes.NewReader(buf.Bytes()), int64(buf.Len()))
	require.NoError(t, err)

	rc, err := zr.File[0].Open()
	require.NoError(t, err)

	defer func() {
		_ = rc.Close()
	}()

	encrypted, state := readAll(t, rc, k.NewEncryptReader)
	assert.Equal(t, ndscrypt.StateDecrypted, state)

	decrypted, state := readAll(t, bytes.NewReader(encrypted), k.NewDecryptReader)
	assert.Equal(t, ndscrypt.StateEncrypted, state)
	assert.Equal(t, plain, decrypted)
}

func TestRaw(t *testing.T) {
	t.Parallel()

	k := syntheticKey(t)
	plain := decryptedROM(t)

	// Without a marker neither form can be detected
	copy(plain[ndscrypt.SecureAreaOffset:], "noMarker")

	rom := bytes.Clone(plain)
	assert.Equal(t, ndscrypt.StateNone, k.Encrypt(rom))
	assert.Equal(t, plain, rom)

	assert.Equal(t, ndscrypt.StateNone, k.EncryptRaw(rom))
	assert.NotEqual(t, plain, rom)
	assert.Equal(t, plain[ndscrypt.PrefixSize:], rom[ndscrypt.PrefixSize:])

	encrypted := bytes.Clone(rom)

	assert.Equal(t, ndscrypt.StateNone, k.DecryptRaw(rom))
	assert.Equal(t, plain, rom)

	out, state := readAll(t, bytes.NewReader(encrypted), k.NewRawDecryptReader)
	assert.Equal(t, ndscrypt.StateNone, state)
	assert.Equal(t, plain, out)

	out, _ = readAll(t, bytes.NewReader(plain), k.NewRawEncryptReader)
	assert.Equal(t, encrypted, out)

	// Raw decryption of a normal ROM leaves the decrypted marker alone
	rom = decryptedROM(t)
	k.Encrypt(rom)
	assert.Equal(t, ndscrypt.StateEncrypted, k.DecryptRaw(rom))
	assert.Equal(t, "encryObj", string(rom[ndscrypt.SecureAreaOffset:ndscrypt.SecureAreaOffset+8]))

	// Too short to have a secure area
	short := plain[:100]
	assert.Equal(t, ndscrypt.StateNone, k.DecryptRaw(short))
	assert.Equal(t, plain[:100], short)
}
