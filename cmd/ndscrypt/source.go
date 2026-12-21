package main

import (
	"archive/zip"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strings"

	"github.com/bodgit/sevenzip"
)

// stdio as a source or target means stdin or stdout.
const stdio = "-"

var (
	errNoROM    = errors.New("archive contains no ROM")
	errManyROMs = errors.New("archive contains more than one ROM")
)

func isROM(name string) bool {
	return slices.Contains([]string{".nds", ".dsi", ".srl", ".ids"}, strings.ToLower(filepath.Ext(name)))
}

func isArchive(name string) bool {
	return slices.Contains([]string{".zip", ".7z"}, strings.ToLower(filepath.Ext(name)))
}

// entry is a ROM that can be opened, possibly from within an archive.
type entry struct {
	name string
	open func() (io.ReadCloser, error)
}

type archiveFile interface {
	Open() (io.ReadCloser, error)
}

func entriesOf[F archiveFile](path string, files []F, name func(F) string) []entry {
	entries := make([]entry, 0, len(files))

	for _, f := range files {
		if isROM(name(f)) {
			entries = append(entries, entry{path + "/" + name(f), f.Open})
		}
	}

	return entries
}

// archiveEntries returns the ROMs in the ZIP or 7-Zip archive at path. The
// returned io.Closer closes the archive.
func archiveEntries(path string) ([]entry, io.Closer, error) {
	if strings.EqualFold(filepath.Ext(path), ".7z") {
		r, err := sevenzip.OpenReader(path)
		if err != nil {
			return nil, nil, fmt.Errorf("opening %s: %w", path, err)
		}

		return entriesOf(path, r.File, func(f *sevenzip.File) string { return f.Name }), r, nil
	}

	r, err := zip.OpenReader(path)
	if err != nil {
		return nil, nil, fmt.Errorf("opening %s: %w", path, err)
	}

	return entriesOf(path, r.File, func(f *zip.File) string { return f.Name }), r, nil
}

// readCloser closes the ROM and then the archive it came from.
type readCloser struct {
	io.ReadCloser

	archive io.Closer
}

func (rc *readCloser) Close() error {
	return errors.Join(rc.ReadCloser.Close(), rc.archive.Close())
}

// openSource opens src, which is either "-" for stdin, a ROM, or a ZIP or
// 7-Zip archive containing exactly one ROM.
func openSource(src string) (io.ReadCloser, error) {
	if src == stdio {
		return io.NopCloser(os.Stdin), nil
	}

	if !isArchive(src) {
		f, err := os.Open(filepath.Clean(src))
		if err != nil {
			return nil, fmt.Errorf("opening source: %w", err)
		}

		return f, nil
	}

	entries, closer, err := archiveEntries(src)
	if err != nil {
		return nil, err
	}

	if len(entries) != 1 {
		_ = closer.Close()

		if len(entries) == 0 {
			return nil, fmt.Errorf("%w: %s", errNoROM, src)
		}

		return nil, fmt.Errorf("%w: %s", errManyROMs, src)
	}

	rc, err := entries[0].open()
	if err != nil {
		_ = closer.Close()

		return nil, fmt.Errorf("opening %s: %w", entries[0].name, err)
	}

	return &readCloser{rc, closer}, nil
}
