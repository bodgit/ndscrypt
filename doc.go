/*
Package ndscrypt converts Nintendo DS ROMs between their encrypted and
decrypted forms, matching the two sets in the No-Intro datfiles.

The only difference between the two forms is the first 2 KiB of the secure
area at offset 0x4000. A cartridge stores it encrypted with KEY1, a Blowfish
variant keyed from the game code in the ROM header. A decrypted ROM has it
decrypted with the "encryObj" marker replaced by 0xE7FFDEFF 0xE7FFDEFF.

The KEY1 table is Nintendo's and is not included here. Supply it with NewKey
or ReadKey, either as the 0x1048 byte table or as a dump of the ARM7 BIOS
which contains it.

A ROM can be converted in memory with Key.Decrypt and Key.Encrypt, or as it
is read with Key.NewDecryptReader and Key.NewEncryptReader. The readers only
buffer the first PrefixSize bytes, so a ROM can be streamed from somewhere
like a ZIP archive:

	key, err := ndscrypt.NewKey(bios)
	if err != nil {
		return err
	}

	rc, err := zipFile.Open()
	if err != nil {
		return err
	}
	defer rc.Close()

	r, err := key.NewDecryptReader(rc)
	if err != nil {
		return err
	}

	if _, err := io.Copy(w, r); err != nil {
		return err
	}

A ROM that is already in the requested form, or that has no secure area to
convert (homebrew, many prototypes and some unlicensed cartridges), passes
through unchanged. State reports which of these the ROM was.

A few unlicensed cartridges, such as the Action Replay DS, have an encrypted
secure area without the "encryObj" marker, so neither form can be detected.
No-Intro decrypts these without touching the marker. Key.DecryptRaw,
Key.EncryptRaw, Key.NewRawDecryptReader and Key.NewRawEncryptReader convert
those unconditionally; only use them for ROMs known to need it.
*/
package ndscrypt
