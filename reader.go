package ndscrypt

import (
	"bytes"
	"errors"
	"fmt"
	"io"
)

// Reader converts a ROM as it is read. Only the first PrefixSize bytes are
// buffered; the rest is passed straight through from the underlying reader,
// so a ROM can be streamed from, for example, a ZIP archive.
type Reader struct {
	r     io.Reader
	state State
}

// NewDecryptReader returns a Reader that reads a ROM from r with its secure
// area decrypted. A ROM that is not encrypted passes through unchanged;
// check State to find out what the ROM was.
func (k *Key) NewDecryptReader(r io.Reader) (*Reader, error) {
	return newReader(r, k.Decrypt)
}

// NewEncryptReader returns a Reader that reads a ROM from r with its secure
// area encrypted. A ROM that is not decrypted passes through unchanged;
// check State to find out what the ROM was.
func (k *Key) NewEncryptReader(r io.Reader) (*Reader, error) {
	return newReader(r, k.Encrypt)
}

// NewRawDecryptReader is like NewDecryptReader but decrypts with DecryptRaw.
func (k *Key) NewRawDecryptReader(r io.Reader) (*Reader, error) {
	return newReader(r, k.DecryptRaw)
}

// NewRawEncryptReader is like NewEncryptReader but encrypts with EncryptRaw.
func (k *Key) NewRawEncryptReader(r io.Reader) (*Reader, error) {
	return newReader(r, k.EncryptRaw)
}

func newReader(r io.Reader, convert func([]byte) State) (*Reader, error) {
	prefix := make([]byte, PrefixSize)

	n, err := io.ReadFull(r, prefix)
	if err != nil && !errors.Is(err, io.ErrUnexpectedEOF) && !errors.Is(err, io.EOF) {
		return nil, fmt.Errorf("ndscrypt: reading ROM: %w", err)
	}

	prefix = prefix[:n]

	return &Reader{
		r:     io.MultiReader(bytes.NewReader(prefix), r),
		state: convert(prefix),
	}, nil
}

// State returns the State of the ROM as it was read from the underlying
// reader.
func (r *Reader) State() State {
	return r.state
}

// Read implements io.Reader.
func (r *Reader) Read(p []byte) (int, error) {
	return r.r.Read(p) //nolint:wrapcheck
}

// WriteTo implements io.WriterTo.
func (r *Reader) WriteTo(w io.Writer) (int64, error) {
	return io.Copy(w, r.r) //nolint:wrapcheck
}
