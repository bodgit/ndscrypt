package main

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"

	"github.com/bodgit/ndscrypt"
)

var (
	errSameFile = errors.New("source and target are the same file, use --in-place instead")
	errNotFile  = errors.New("--in-place needs a ROM file, not an archive or stdin")
)

// conversion is either decryption or encryption.
type conversion struct {
	decrypt bool
	raw     bool
	key     *ndscrypt.Key
}

func (c conversion) convert() func([]byte) ndscrypt.State {
	switch {
	case c.decrypt && c.raw:
		return c.key.DecryptRaw
	case c.decrypt:
		return c.key.Decrypt
	case c.raw:
		return c.key.EncryptRaw
	default:
		return c.key.Encrypt
	}
}

func (c conversion) newReader() func(io.Reader) (*ndscrypt.Reader, error) {
	switch {
	case c.decrypt && c.raw:
		return c.key.NewRawDecryptReader
	case c.decrypt:
		return c.key.NewDecryptReader
	case c.raw:
		return c.key.NewRawEncryptReader
	default:
		return c.key.NewEncryptReader
	}
}

// warning returns why a ROM in state was not converted, if it wasn't.
func (c conversion) warning(state ndscrypt.State) string {
	from, to := ndscrypt.StateDecrypted, "encrypt"
	if c.decrypt {
		from, to = ndscrypt.StateEncrypted, "decrypt"
	}

	switch {
	case c.raw || state == from:
		return ""
	case state == ndscrypt.StateNone:
		return fmt.Sprintf("no secure area found, nothing to %s; "+
			"if this is an unlicensed cart with an encrypted secure area, try --raw", to)
	default:
		return fmt.Sprintf("already %s, nothing to %s", state, to)
	}
}

func sameFile(a, b string) bool {
	ai, err := os.Stat(a)
	if err != nil {
		return false
	}

	bi, err := os.Stat(b)
	if err != nil {
		return false
	}

	return os.SameFile(ai, bi)
}

// convertFile converts src to dst. Either can be "-" for stdin or stdout and
// src can also be an archive containing one ROM.
func (c conversion) convertFile(src, dst string, stdout io.Writer) (ndscrypt.State, error) {
	if src != stdio && dst != stdio && sameFile(src, dst) {
		return ndscrypt.StateNone, errSameFile
	}

	rc, err := openSource(src)
	if err != nil {
		return ndscrypt.StateNone, err
	}

	defer func() {
		_ = rc.Close()
	}()

	r, err := c.newReader()(rc)
	if err != nil {
		return ndscrypt.StateNone, fmt.Errorf("reading %s: %w", src, err)
	}

	if dst == stdio {
		if _, err = io.Copy(stdout, r); err != nil {
			return r.State(), fmt.Errorf("writing %s: %w", src, err)
		}

		return r.State(), nil
	}

	return r.State(), writeFile(dst, r)
}

// writeFile writes r to path, removing it again on error so a partial ROM is
// never left behind.
func writeFile(path string, r io.Reader) (err error) {
	f, err := os.Create(filepath.Clean(path))
	if err != nil {
		return fmt.Errorf("creating target: %w", err)
	}

	defer func() {
		if cerr := f.Close(); cerr != nil && err == nil {
			err = fmt.Errorf("closing target: %w", cerr)
		}

		if err != nil {
			_ = os.Remove(path)
		}
	}()

	if _, err = io.Copy(f, r); err != nil {
		return fmt.Errorf("writing target: %w", err)
	}

	return nil
}

// convertInPlace converts the ROM at path, rewriting only the secure area.
func (c conversion) convertInPlace(path string) (_ ndscrypt.State, err error) {
	if path == stdio || isArchive(path) {
		return ndscrypt.StateNone, errNotFile
	}

	f, err := os.OpenFile(filepath.Clean(path), os.O_RDWR, 0)
	if err != nil {
		return ndscrypt.StateNone, fmt.Errorf("opening ROM: %w", err)
	}

	// A failure to close may mean the secure area wasn't written
	defer func() {
		if cerr := f.Close(); cerr != nil && err == nil {
			err = fmt.Errorf("closing ROM: %w", cerr)
		}
	}()

	return c.convertAt(f)
}

// convertAt converts the ROM in f, rewriting only the secure area and only
// if it has changed.
func (c conversion) convertAt(f interface {
	io.ReaderAt
	io.WriterAt
},
) (ndscrypt.State, error) {
	prefix := make([]byte, ndscrypt.PrefixSize)

	n, err := f.ReadAt(prefix, 0)
	if err != nil && !errors.Is(err, io.EOF) {
		return ndscrypt.StateNone, fmt.Errorf("reading ROM: %w", err)
	}

	if n < ndscrypt.PrefixSize {
		return ndscrypt.StateNone, nil
	}

	area := prefix[ndscrypt.SecureAreaOffset:]
	orig := bytes.Clone(area)

	state := c.convert()(prefix)

	if !bytes.Equal(orig, area) {
		if _, err := f.WriteAt(area, ndscrypt.SecureAreaOffset); err != nil {
			return state, fmt.Errorf("writing ROM: %w", err)
		}
	}

	return state, nil
}

const gamecodeOffset = 0x0c

// info writes the State of every ROM in sources, including every ROM in an
// archive, to w.
func info(key *ndscrypt.Key, sources []string, w io.Writer) error {
	for _, src := range sources {
		entries := []entry{{src, func() (io.ReadCloser, error) { return openSource(src) }}}

		var closer io.Closer = io.NopCloser(nil)

		if isArchive(src) {
			var err error

			if entries, closer, err = archiveEntries(src); err != nil {
				return err
			}
		}

		err := infoEntries(key, entries, w)
		_ = closer.Close()

		if err != nil {
			return err
		}
	}

	return nil
}

func infoEntries(key *ndscrypt.Key, entries []entry, w io.Writer) error {
	for _, e := range entries {
		rc, err := e.open()
		if err != nil {
			return fmt.Errorf("opening %s: %w", e.name, err)
		}

		prefix, err := io.ReadAll(io.LimitReader(rc, ndscrypt.PrefixSize))
		_ = rc.Close()

		if err != nil {
			return fmt.Errorf("reading %s: %w", e.name, err)
		}

		gamecode := "unknown"
		if len(prefix) >= gamecodeOffset+4 {
			gamecode = fmt.Sprintf("%q", prefix[gamecodeOffset:gamecodeOffset+4])
		}

		if _, err := fmt.Fprintf(w, "%s: %s (game code %s)\n", e.name, key.Detect(prefix), gamecode); err != nil {
			return fmt.Errorf("writing: %w", err)
		}
	}

	return nil
}
