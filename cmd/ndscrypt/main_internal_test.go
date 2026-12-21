package main

import (
	"archive/zip"
	"bytes"
	"encoding/binary"
	"math/rand/v2"
	"os"
	"path/filepath"
	"testing"

	"github.com/bodgit/ndscrypt"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

const (
	cmdDecrypt = "decrypt"
	cmdEncrypt = "encrypt"
	cmdInfo    = "info"
)

// fixture is a random key and a fake ROM in both forms. The key isn't the
// real KEY1 table; the library tests check against real ROMs.
type fixture struct {
	dir       string
	key       string
	decrypted []byte
	encrypted []byte
}

func newFixture(t *testing.T) fixture {
	t.Helper()

	rng := rand.New(rand.NewPCG(7, 8)) //nolint:gosec

	random := func(n int) []byte {
		b := make([]byte, n)
		for i := 0; i < n; i += 4 {
			binary.LittleEndian.PutUint32(b[i:], rng.Uint32())
		}

		return b
	}

	fx := fixture{dir: t.TempDir()}

	table := random(ndscrypt.KeyTableSize)
	fx.key = fx.write(t, "key.bin", table)

	k, err := ndscrypt.NewKey(table)
	require.NoError(t, err)

	fx.decrypted = random(0x10000)
	copy(fx.decrypted[0x0c:], "ATSE")
	copy(fx.decrypted[ndscrypt.SecureAreaOffset:], []byte{0xff, 0xde, 0xff, 0xe7, 0xff, 0xde, 0xff, 0xe7})

	fx.encrypted = bytes.Clone(fx.decrypted)
	require.Equal(t, ndscrypt.StateDecrypted, k.Encrypt(fx.encrypted))

	return fx
}

func (fx fixture) write(t *testing.T, name string, b []byte) string {
	t.Helper()

	path := filepath.Join(fx.dir, name)
	require.NoError(t, os.WriteFile(path, b, 0o600))

	return path
}

func (fx fixture) zip(t *testing.T, name string, files map[string][]byte) string {
	t.Helper()

	buf := new(bytes.Buffer)
	zw := zip.NewWriter(buf)

	for n, b := range files {
		w, err := zw.Create(n)
		require.NoError(t, err)

		_, err = w.Write(b)
		require.NoError(t, err)
	}

	require.NoError(t, zw.Close())

	return fx.write(t, name, buf.Bytes())
}

func (fx fixture) run(t *testing.T, stdin []byte, args ...string) (string, string, error) {
	t.Helper()

	cmd := newRootCommand()

	stdout, stderr := new(bytes.Buffer), new(bytes.Buffer)

	cmd.SetOut(stdout)
	cmd.SetErr(stderr)
	cmd.SetArgs(append([]string{"--key", fx.key}, args...))

	if stdin != nil {
		r, w, err := os.Pipe()
		require.NoError(t, err)

		go func() {
			_, _ = w.Write(stdin)
			_ = w.Close()
		}()

		orig := os.Stdin
		os.Stdin = r

		defer func() {
			os.Stdin = orig
		}()
	}

	err := cmd.Execute()

	return stdout.String(), stderr.String(), err
}

func readFile(t *testing.T, path string) []byte {
	t.Helper()

	b, err := os.ReadFile(path) //nolint:gosec
	require.NoError(t, err)

	return b
}

func TestConvert(t *testing.T) {
	t.Parallel()

	fx := newFixture(t)
	enc := fx.write(t, "enc.nds", fx.encrypted)
	dec := filepath.Join(fx.dir, "dec.nds")

	_, stderr, err := fx.run(t, nil, cmdDecrypt, enc, dec)
	require.NoError(t, err)
	assert.Empty(t, stderr)
	assert.Equal(t, fx.decrypted, readFile(t, dec))

	again := filepath.Join(fx.dir, "again.nds")

	_, stderr, err = fx.run(t, nil, cmdEncrypt, dec, again)
	require.NoError(t, err)
	assert.Empty(t, stderr)
	assert.Equal(t, fx.encrypted, readFile(t, again))
}

func TestConvertZip(t *testing.T) {
	t.Parallel()

	fx := newFixture(t)
	src := fx.zip(t, "game.zip", map[string][]byte{"game.nds": fx.encrypted, "readme.txt": []byte("hi")})
	dst := filepath.Join(fx.dir, "game.nds")

	_, _, err := fx.run(t, nil, cmdDecrypt, src, dst)
	require.NoError(t, err)
	assert.Equal(t, fx.decrypted, readFile(t, dst))
}

//nolint:paralleltest // replaces os.Stdin
func TestConvertStdio(t *testing.T) {
	fx := newFixture(t)

	stdout, _, err := fx.run(t, fx.encrypted, cmdDecrypt, "-", "-")
	require.NoError(t, err)
	assert.Equal(t, fx.decrypted, []byte(stdout))
}

func TestConvertInPlace(t *testing.T) {
	t.Parallel()

	fx := newFixture(t)
	a := fx.write(t, "a.nds", fx.encrypted)
	b := fx.write(t, "b.nds", fx.encrypted)

	_, _, err := fx.run(t, nil, cmdDecrypt, "--in-place", a, b)
	require.NoError(t, err)
	assert.Equal(t, fx.decrypted, readFile(t, a))
	assert.Equal(t, fx.decrypted, readFile(t, b))

	_, _, err = fx.run(t, nil, cmdEncrypt, "-i", a)
	require.NoError(t, err)
	assert.Equal(t, fx.encrypted, readFile(t, a))

	short := fx.write(t, "short.nds", fx.encrypted[:100])

	_, stderr, err := fx.run(t, nil, cmdDecrypt, "-i", short)
	require.NoError(t, err)
	assert.Contains(t, stderr, "no secure area found")
	assert.Equal(t, fx.encrypted[:100], readFile(t, short))
}

func TestWarnings(t *testing.T) {
	t.Parallel()

	fx := newFixture(t)
	dec := fx.write(t, "dec.nds", fx.decrypted)
	out := filepath.Join(fx.dir, "out.nds")

	_, stderr, err := fx.run(t, nil, cmdDecrypt, dec, out)
	require.NoError(t, err)
	assert.Contains(t, stderr, "already decrypted")
	assert.Equal(t, fx.decrypted, readFile(t, out))

	none := fx.write(t, "none.nds", make([]byte, 0x10000))

	_, stderr, err = fx.run(t, nil, cmdEncrypt, none, out)
	require.NoError(t, err)
	assert.Contains(t, stderr, "try --raw")

	// --raw converts regardless, without a warning
	_, stderr, err = fx.run(t, nil, cmdEncrypt, "--raw", none, out)
	require.NoError(t, err)
	assert.Empty(t, stderr)
	assert.NotEqual(t, make([]byte, 0x10000), readFile(t, out))

	_, _, err = fx.run(t, nil, cmdDecrypt, "--raw", out, filepath.Join(fx.dir, "back.nds"))
	require.NoError(t, err)
	assert.Equal(t, make([]byte, 0x10000), readFile(t, filepath.Join(fx.dir, "back.nds")))
}

func TestInfo(t *testing.T) {
	t.Parallel()

	fx := newFixture(t)
	enc := fx.write(t, "enc.nds", fx.encrypted)
	src := fx.zip(t, "set.zip", map[string][]byte{"dec.nds": fx.decrypted, "short.nds": {1, 2}})

	stdout, _, err := fx.run(t, nil, cmdInfo, enc, src)
	require.NoError(t, err)
	assert.Contains(t, stdout, enc+`: encrypted (game code "ATSE")`)
	assert.Contains(t, stdout, src+`/dec.nds: decrypted (game code "ATSE")`)
	assert.Contains(t, stdout, src+"/short.nds: none (game code unknown)")
}

func TestErrors(t *testing.T) {
	t.Parallel()

	fx := newFixture(t)
	enc := fx.write(t, "enc.nds", fx.encrypted)
	two := fx.zip(t, "two.zip", map[string][]byte{"a.nds": fx.encrypted, "b.nds": fx.encrypted})
	empty := fx.zip(t, "empty.zip", map[string][]byte{"readme.txt": nil})
	out := filepath.Join(fx.dir, "out.nds")

	tests := map[string]struct {
		args []string
		err  error
	}{
		"same file":         {[]string{cmdDecrypt, enc, enc}, errSameFile},
		"in-place archive":  {[]string{cmdDecrypt, "-i", two}, errNotFile},
		"in-place stdin":    {[]string{cmdDecrypt, "-i", "-"}, errNotFile},
		"many ROMs":         {[]string{cmdDecrypt, two, out}, errManyROMs},
		"no ROMs":           {[]string{cmdDecrypt, empty, out}, errNoROM},
		"missing source":    {[]string{cmdDecrypt, filepath.Join(fx.dir, "missing.nds"), out}, os.ErrNotExist},
		"bad key":           {[]string{"--key", enc, cmdInfo, enc}, ndscrypt.ErrInvalidKey},
		"missing info args": {[]string{cmdInfo}, nil},
		"missing target":    {[]string{cmdDecrypt, enc}, nil},
	}

	for name, tt := range tests {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			_, stderr, err := fx.run(t, nil, tt.args...)
			require.Error(t, err)
			assert.Contains(t, stderr, "Error:")

			if tt.err != nil {
				require.ErrorIs(t, err, tt.err)
			}
		})
	}

	// The failed conversion mustn't leave a partial target behind or warn
	_, err := os.Stat(out)
	require.ErrorIs(t, err, os.ErrNotExist)
}

func TestKeyFromEnvironment(t *testing.T) {
	fx := newFixture(t)
	enc := fx.write(t, "enc.nds", fx.encrypted)

	cmd := newRootCommand()
	stdout := new(bytes.Buffer)

	cmd.SetOut(stdout)
	cmd.SetErr(new(bytes.Buffer))
	cmd.SetArgs([]string{cmdInfo, enc})

	t.Setenv(envPrefix+"_KEY", fx.key)
	require.NoError(t, cmd.Execute())
	assert.Contains(t, stdout.String(), "encrypted")

	t.Setenv(envPrefix+"_KEY", "")
	cmd.SetArgs([]string{cmdInfo, enc})
	require.ErrorIs(t, cmd.Execute(), errNoKey)
}
