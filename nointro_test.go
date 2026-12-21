package ndscrypt_test

import (
	"archive/zip"
	"bufio"
	"crypto/sha1" //nolint:gosec
	"encoding/hex"
	"encoding/xml"
	"errors"
	"hash"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/bodgit/ndscrypt"
	"github.com/bodgit/sevenzip"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// Environment variables used by TestNoIntro.
const (
	envKey          = "NDSCRYPT_KEY"           // ARM7 BIOS or KEY1 table
	envEncryptedDAT = "NDSCRYPT_ENCRYPTED_DAT" // Nintendo - Nintendo DS (Encrypted)
	envDecryptedDAT = "NDSCRYPT_DECRYPTED_DAT" // Nintendo - Nintendo DS (Decrypted)
	envROMs         = "NDSCRYPT_ROMS"          // directory of .nds, .zip or .7z files
)

type datfile struct {
	Header struct {
		Version string `xml:"version"`
	} `xml:"header"`
	Game []struct {
		ID   string `xml:"id,attr"`
		Name string `xml:"name,attr"`
		ROM  []struct {
			Name string `xml:"name,attr"`
			SHA1 string `xml:"sha1,attr"`
		} `xml:"rom"`
	} `xml:"game"`
}

// set maps ROMs to SHA1 and back for one datfile. A ROM is keyed by its
// game's No-Intro id, which survives renames so datfiles of slightly
// different dates still pair up, plus the ROM name minus the game name, as
// some games have more than one ROM.
type set struct {
	version string            // datfile version, e.g. 20261212-193635
	sha1    map[string]string // key to SHA1
	key     map[string]string // SHA1 to key
	display map[string]string // key to game and ROM name
}

func romKey(id, game, rom string) string {
	if id == "" {
		id = game
	}

	return id + ":" + strings.TrimPrefix(rom, game)
}

func loadDAT(t *testing.T, file string) set {
	t.Helper()

	b, err := os.ReadFile(file) //nolint:gosec
	require.NoError(t, err)

	var dat datfile
	require.NoError(t, xml.Unmarshal(b, &dat))

	s := set{
		version: dat.Header.Version,
		sha1:    make(map[string]string),
		key:     make(map[string]string),
		display: make(map[string]string),
	}

	for _, g := range dat.Game {
		for _, r := range g.ROM {
			sum := strings.ToLower(r.SHA1)
			key := romKey(g.ID, g.Name, r.Name)
			s.sha1[key] = sum
			s.key[sum] = key
			s.display[key] = g.Name + "/" + r.Name
		}
	}

	require.NotEmpty(t, s.sha1, file)

	return s
}

func getenv(t *testing.T, name string) string {
	t.Helper()

	v := os.Getenv(name)
	if v == "" {
		t.Skipf("%s not set", name)
	}

	return v
}

func loadKey(t *testing.T, encrypted set) *ndscrypt.Key {
	t.Helper()

	b, err := os.ReadFile(getenv(t, envKey))
	require.NoError(t, err)

	if len(b) == ndscrypt.ARM7BIOSSize {
		sum := sha1.Sum(b) //nolint:gosec
		if key, ok := encrypted.key[hex.EncodeToString(sum[:])]; ok {
			t.Logf("using %s", encrypted.display[key])
		} else {
			t.Log("ARM7 BIOS is not in the datfile, it can't be verified")
		}
	}

	k, err := ndscrypt.NewKey(b)
	require.NoError(t, err)

	return k
}

type opener struct {
	name string
	open func() (io.ReadCloser, error)
}

// walkROMs calls fn for every ROM file found under dir, including those
// within ZIP and 7-Zip archives.
func walkROMs(t *testing.T, dir string, fn func(path string, open func() ([]opener, io.Closer, error))) {
	t.Helper()

	err := filepath.WalkDir(dir, func(path string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() {
			return err
		}

		switch strings.ToLower(filepath.Ext(path)) {
		case ".nds", ".ids", ".dsi", ".srl":
			fn(path, func() ([]opener, io.Closer, error) {
				return []opener{{filepath.Base(path), func() (io.ReadCloser, error) {
					return os.Open(path) //nolint:gosec
				}}}, io.NopCloser(nil), nil
			})
		case ".zip":
			fn(path, func() ([]opener, io.Closer, error) {
				zr, err := zip.OpenReader(path)
				if err != nil {
					return nil, nil, err //nolint:wrapcheck
				}

				openers := make([]opener, 0, len(zr.File))
				for _, f := range zr.File {
					openers = append(openers, opener{f.Name, f.Open})
				}

				return openers, zr, nil
			})
		case ".7z":
			fn(path, func() ([]opener, io.Closer, error) {
				sr, err := sevenzip.OpenReader(path)
				if err != nil {
					return nil, nil, err //nolint:wrapcheck
				}

				openers := make([]opener, 0, len(sr.File))
				for _, f := range sr.File {
					openers = append(openers, opener{f.Name, f.Open})
				}

				return openers, sr, nil
			})
		}

		return nil
	})
	require.NoError(t, err)
}

func sum(h hash.Hash) string {
	return hex.EncodeToString(h.Sum(nil))
}

type convertFunc func(io.Reader) (*ndscrypt.Reader, error)

// convertTwice streams r through a conversion and then back again, returning
// the SHA1 of the original, the converted, and the reconverted ROM along with
// the original State. choose picks the conversions from the original State.
func convertTwice(t *testing.T, k *ndscrypt.Key, r io.Reader,
	choose func(ndscrypt.State) (convertFunc, convertFunc),
) (string, string, string, ndscrypt.State) {
	t.Helper()

	in, mid, out := sha1.New(), sha1.New(), sha1.New() //nolint:gosec

	br := bufio.NewReaderSize(io.TeeReader(r, in), ndscrypt.PrefixSize)

	prefix, err := br.Peek(ndscrypt.PrefixSize)
	if err != nil && !errors.Is(err, io.EOF) {
		require.NoError(t, err)
	}

	state := k.Detect(prefix)
	there, back := choose(state)

	r1, err := there(br)
	require.NoError(t, err)

	r2, err := back(io.TeeReader(r1, mid))
	require.NoError(t, err)

	_, err = io.Copy(out, r2)
	require.NoError(t, err)

	return sum(in), sum(mid), sum(out), state
}

func convertOpener(t *testing.T, k *ndscrypt.Key, o opener,
	choose func(ndscrypt.State) (convertFunc, convertFunc),
) (string, string, string, ndscrypt.State) {
	t.Helper()

	rc, err := o.open()
	require.NoError(t, err)

	defer func() {
		_ = rc.Close()
	}()

	return convertTwice(t, k, rc, choose)
}

// TestNoIntro converts every ROM it can find in both directions and checks
// the results against the No-Intro encrypted and decrypted datfiles. ROMs
// can be from either set, or a mixture of both. Something like the following
// is needed:
//
//	NDSCRYPT_KEY=biosnds7.rom \
//	NDSCRYPT_ENCRYPTED_DAT="Nintendo - Nintendo DS (Encrypted) (...).dat" \
//	NDSCRYPT_DECRYPTED_DAT="Nintendo - Nintendo DS (Decrypted) (...).dat" \
//	NDSCRYPT_ROMS=/path/to/roms \
//	go test -run TestNoIntro -timeout 0 .
//
// Use encrypted and decrypted datfiles of the same, or a similar, version.
// The further apart they are, the more games will have been added, removed
// or redumped in one but not the other, and so get skipped or fail.
func TestNoIntro(t *testing.T) {
	t.Parallel()

	if testing.Short() {
		t.Skip()
	}

	encrypted := loadDAT(t, getenv(t, envEncryptedDAT))
	decrypted := loadDAT(t, getenv(t, envDecryptedDAT))

	if encrypted.version != decrypted.version {
		t.Logf("WARNING: encrypted datfile is version %s but decrypted datfile is version %s, "+
			"use versions as close as possible", encrypted.version, decrypted.version)
	}

	key := loadKey(t, encrypted)
	dir := getenv(t, envROMs)

	walkROMs(t, dir, func(path string, open func() ([]opener, io.Closer, error)) {
		rel, _ := filepath.Rel(dir, path)

		t.Run(rel, func(t *testing.T) {
			t.Parallel()

			openers, c, err := open()
			require.NoError(t, err)

			defer func() {
				_ = c.Close()
			}()

			for _, o := range openers {
				testROM(t, key, encrypted, decrypted, o)
			}
		})
	})
}

// chooseConversion returns the conversion to the other form and back again.
func chooseConversion(k *ndscrypt.Key, decrypted, raw bool) (convertFunc, convertFunc) {
	decrypt, encrypt := k.NewDecryptReader, k.NewEncryptReader
	if raw {
		decrypt, encrypt = k.NewRawDecryptReader, k.NewRawEncryptReader
	}

	if decrypted {
		return encrypt, decrypt
	}

	return decrypt, encrypt
}

// match is where a ROM was found in the datfiles.
type match struct {
	name        string // game and ROM name
	expected    string // SHA1 of the ROM in the other form
	isEncrypted bool   // ROM is in the encrypted datfile
	isDecrypted bool   // ROM is in the decrypted datfile
}

func lookup(t *testing.T, encrypted, decrypted set, o opener, in string) (match, bool) {
	t.Helper()

	from, to := encrypted, decrypted
	if _, ok := encrypted.key[in]; !ok {
		from, to = decrypted, encrypted
	}

	key, ok := from.key[in]
	if !ok {
		t.Logf("%s: %s not in either datfile, skipping", o.name, in)

		return match{}, false
	}

	name := from.display[key]

	expected, ok := to.sha1[key]
	if !ok {
		t.Logf("%s: %s only in one datfile, skipping", o.name, name)

		return match{}, false
	}

	_, isEncrypted := encrypted.key[in]
	_, isDecrypted := decrypted.key[in]

	return match{name, expected, isEncrypted, isDecrypted}, true
}

func testROM(t *testing.T, k *ndscrypt.Key, encrypted, decrypted set, o opener) {
	t.Helper()

	in, mid, out, state := convertOpener(t, k, o, func(state ndscrypt.State) (convertFunc, convertFunc) {
		return chooseConversion(k, state == ndscrypt.StateDecrypted, false)
	})

	m, ok := lookup(t, encrypted, decrypted, o, in)
	if !ok {
		return
	}

	name, expected, isEncrypted, isDecrypted := m.name, m.expected, m.isEncrypted, m.isDecrypted

	switch {
	case state == ndscrypt.StateNone && expected != in:
		// No marker but the datfiles differ, so try the raw conversion
		// in the direction given by which datfile the ROM is in
		t.Logf("%s: no secure area found but datfiles differ, trying raw conversion", name)

		_, mid, out, _ = convertOpener(t, k, o, func(ndscrypt.State) (convertFunc, convertFunc) {
			return chooseConversion(k, !isEncrypted, true)
		})
	case state != ndscrypt.StateNone && expected == in:
		// Both datfiles have the same ROM even though it has a secure
		// area, so one of them is wrong. Clueless Fashion (Europe)
		// (Proto) is like this: the encrypted ROM is in both. Only the
		// round trip can be checked.
		t.Logf("%s: WARNING: %s but both datfiles list the same SHA1 %s, datfile error?", name, state, in)

		expected = mid
	case state == ndscrypt.StateEncrypted && !isEncrypted, state == ndscrypt.StateDecrypted && !isDecrypted:
		t.Errorf("%s: detected as %s but matches the other datfile", name, state)
	}

	assert.Equal(t, expected, mid, "%s: converted %s ROM does not match datfile", name, state)
	assert.Equal(t, in, out, "%s: converting %s ROM back again did not round trip", name, state)
}
