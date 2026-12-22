[![GitHub release](https://img.shields.io/github/v/release/bodgit/ndscrypt)](https://github.com/bodgit/ndscrypt/releases)
[![Build Status](https://img.shields.io/github/actions/workflow/status/bodgit/ndscrypt/build.yml?branch=main)](https://github.com/bodgit/ndscrypt/actions?query=workflow%3ABuild)
[![Coverage Status](https://coveralls.io/repos/github/bodgit/ndscrypt/badge.svg?branch=main)](https://coveralls.io/github/bodgit/ndscrypt?branch=main)
[![GoDoc](https://godoc.org/github.com/bodgit/ndscrypt?status.svg)](https://godoc.org/github.com/bodgit/ndscrypt)
![GitHub go.mod Go version](https://img.shields.io/github/go-mod/go-version/bodgit/ndscrypt)

# ndscrypt

A Golang library for converting Nintendo DS ROMs between the encrypted and
decrypted forms catalogued by the No-Intro
`Nintendo - Nintendo DS (Encrypted)` and `(Decrypted)` datfiles.

The two forms differ only in the first 2 KiB of the secure area at offset
0x4000. Conversion only needs to buffer the first 0x4800 bytes, so ROMs can be
streamed through an `io.Reader`, for example straight out of a ZIP archive.

The KEY1 table is not included. Supply it as either the 0x1048 byte table or
an ARM7 BIOS dump (`biosnds7.rom`), which contains it at offset 0x30.

```go
key, err := ndscrypt.ReadKey(biosFile)
if err != nil {
	return err
}

r, err := key.NewDecryptReader(zipEntry) // or NewEncryptReader
if err != nil {
	return err
}

if _, err := io.Copy(w, r); err != nil {
	return err
}

fmt.Println("ROM was", r.State()) // encrypted, decrypted or none
```

A ROM that is already in the requested form, or that has no secure area
(homebrew, many prototypes and some unlicensed cartridges), passes through
unchanged. `Key.Detect`, `Key.Decrypt` and `Key.Encrypt` work on a `[]byte`
in memory.

Some unlicensed carts (Action Replay DS, AceKard 2, EDGE, Max Media Player)
have an encrypted secure area but no marker, so they can't be detected. The
`Raw` variants (`DecryptRaw`, `EncryptRaw`, `NewRawDecryptReader`,
`NewRawEncryptReader`) apply the cipher unconditionally and match No-Intro for
these. Only use them when you know a ROM needs it.

## Command line

```sh
go install github.com/bodgit/ndscrypt/cmd/ndscrypt@latest
```

The key is given with `--key` (`-k`) or the `NDSCRYPT_KEY` environment
variable:

```sh
export NDSCRYPT_KEY=/path/to/biosnds7.rom

ndscrypt info game.zip                   # encrypted, decrypted or none
ndscrypt decrypt game.zip game.nds       # from a ZIP or 7-Zip archive
ndscrypt encrypt game.nds game-enc.nds
ndscrypt decrypt --in-place *.nds        # rewrites only the secure area
ndscrypt decrypt - - < in.nds > out.nds  # stdin to stdout
```

A source can be a ROM, an archive containing one ROM, or `-` for stdin.
`info` lists every ROM in an archive. A ROM that's already in the requested
form, or has no secure area, is left unchanged with a warning. Use `--raw` for
the unlicensed carts described above.

## Testing

`go test -short` only uses a random key, so it shows the conversions are
self-consistent but not that they are correct. `TestNoIntro` checks real ROMs
against the No-Intro datfiles. It converts each ROM to the other form,
checks that result against the other datfile, then converts it back and
checks it matches the original. You can use ROMs from either set, or a mix of
both:

```sh
NDSCRYPT_KEY=/path/to/biosnds7.rom \
NDSCRYPT_ENCRYPTED_DAT="/path/to/Nintendo - Nintendo DS (Encrypted) (...).dat" \
NDSCRYPT_DECRYPTED_DAT="/path/to/Nintendo - Nintendo DS (Decrypted) (...).dat" \
NDSCRYPT_ROMS=/path/to/roms \
go test -run TestNoIntro -timeout 0 .
```

`NDSCRYPT_ROMS` is searched recursively for `.nds` files and for `.zip` and
`.7z` archives. If the key is an ARM7 BIOS, the test also checks it against
the BIOS entry in the encrypted datfile. When a ROM has no marker but the two
datfiles differ, the test retries the raw conversion.

Use encrypted and decrypted datfiles of the same version, or as close as
possible. No-Intro usually releases both together. Games added, removed or
redumped in one datfile but not the other will be skipped, or fail. The test
logs a warning if the two versions differ.

Entries in the two datfiles are paired by their No-Intro game id rather than
by name, so a game renamed in one datfile but not yet in the other still pairs
up. That only covers renames, though, not other changes between versions.

Results against the 2026-12 datfiles: all of the DS and DSi sets match in
both directions. The one exception is a datfile error.
`Clueless Fashion (Europe) (Proto)` has a valid encrypted secure area, but
both datfiles list the encrypted dump, so the "decrypted" ROM is still
encrypted. It's still wrong in the 2026-12-20 decrypted datfile. The test
logs a warning for any ROM like this and only checks the
round trip.
