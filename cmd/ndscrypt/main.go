// Command ndscrypt converts Nintendo DS ROMs between their encrypted and
// decrypted forms.
package main

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"github.com/bodgit/ndscrypt"
	"github.com/spf13/cobra"
	"github.com/spf13/viper"
)

const envPrefix = "NDSCRYPT"

var (
	version = "dev"
	commit  = "none"    //nolint:gochecknoglobals
	date    = "unknown" //nolint:gochecknoglobals
)

var errNoKey = errors.New("no key given, use --key or set " + envPrefix + "_KEY")

// bindFlags makes every flag of cmd settable from the environment as
// NDSCRYPT_<FLAG>, e.g. NDSCRYPT_KEY for --key.
func bindFlags(v *viper.Viper, cmd *cobra.Command) error {
	v.SetEnvPrefix(envPrefix)
	v.SetEnvKeyReplacer(strings.NewReplacer("-", "_"))
	v.AutomaticEnv()

	if err := v.BindPFlags(cmd.Flags()); err != nil {
		return fmt.Errorf("binding flags: %w", err)
	}

	return nil
}

func loadKey(v *viper.Viper) (*ndscrypt.Key, error) {
	path := v.GetString("key")
	if path == "" {
		return nil, errNoKey
	}

	f, err := os.Open(filepath.Clean(path))
	if err != nil {
		return nil, fmt.Errorf("opening key: %w", err)
	}

	defer func() {
		_ = f.Close()
	}()

	key, err := ndscrypt.ReadKey(f)
	if err != nil {
		return nil, fmt.Errorf("reading key %s: %w", path, err)
	}

	return key, nil
}

func newConvertCommand(v *viper.Viper, decrypt bool) *cobra.Command {
	verb, other := "encrypt", "decrypted"
	if decrypt {
		verb, other = "decrypt", "encrypted"
	}

	cmd := &cobra.Command{
		Use:   verb + " SOURCE TARGET",
		Short: strings.ToUpper(verb[:1]) + verb[1:] + " the secure area of a ROM",
		Long: "Convert an " + other + " ROM to its " + verb + "ed form.\n\n" +
			"SOURCE can be a ROM, a ZIP or 7-Zip archive containing one ROM, or - for stdin.\n" +
			"TARGET can be - for stdout. With --in-place, each ROM file is rewritten instead;\n" +
			"only the 2 KiB secure area is changed.\n\n" +
			"A ROM that is already " + verb + "ed, or has no secure area, is left unchanged with a\nwarning.",
		Example: "  ndscrypt " + verb + " -k biosnds7.rom game.zip game.nds\n" +
			"  ndscrypt " + verb + " -k biosnds7.rom --in-place *.nds",
		Args: func(cmd *cobra.Command, args []string) error {
			if inPlace, _ := cmd.Flags().GetBool("in-place"); inPlace {
				return cobra.MinimumNArgs(1)(cmd, args)
			}

			return cobra.ExactArgs(2)(cmd, args) //nolint:mnd
		},
		RunE: func(cmd *cobra.Command, args []string) error {
			key, err := loadKey(v)
			if err != nil {
				return err
			}

			c := conversion{decrypt: decrypt, raw: v.GetBool("raw"), key: key}

			if inPlace, _ := cmd.Flags().GetBool("in-place"); !inPlace {
				state, err := c.convertFile(args[0], args[1], cmd.OutOrStdout())
				if err != nil {
					return err
				}

				warn(cmd, args[0], c.warning(state))

				return nil
			}

			for _, path := range args {
				state, err := c.convertInPlace(path)
				if err != nil {
					return fmt.Errorf("%s: %w", path, err)
				}

				warn(cmd, path, c.warning(state))
			}

			return nil
		},
	}

	cmd.Flags().BoolP("in-place", "i", false, "rewrite each ROM in place")
	cmd.Flags().Bool("raw", false,
		"convert without checking for the encryObj marker, only for unlicensed carts that need it")

	return cmd
}

func warn(cmd *cobra.Command, name, msg string) {
	if msg != "" {
		cmd.PrintErrf("warning: %s: %s\n", name, msg)
	}
}

func newInfoCommand(v *viper.Viper) *cobra.Command {
	return &cobra.Command{
		Use:   "info SOURCE...",
		Short: "Show whether ROMs are encrypted or decrypted",
		Long: "Show whether each ROM is encrypted, decrypted, or has no secure area (none).\n" +
			"SOURCE can be a ROM, a ZIP or 7-Zip archive, in which case every ROM in it is\n" +
			"shown, or - for stdin.",
		Args: cobra.MinimumNArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			key, err := loadKey(v)
			if err != nil {
				return err
			}

			return info(key, args, cmd.OutOrStdout())
		},
	}
}

func newRootCommand() *cobra.Command {
	v := viper.New()

	cmd := &cobra.Command{
		Use:     "ndscrypt",
		Short:   "Convert Nintendo DS ROMs between encrypted and decrypted forms",
		Version: fmt.Sprintf("%s, commit %s, built at %s", version, commit, date),
		PersistentPreRunE: func(cmd *cobra.Command, _ []string) error {
			return bindFlags(v, cmd)
		},
		SilenceUsage: true,
	}

	cmd.PersistentFlags().StringP("key", "k", "",
		"KEY1 table or ARM7 BIOS file, can also be set with "+envPrefix+"_KEY")

	cmd.AddCommand(newConvertCommand(v, true), newConvertCommand(v, false), newInfoCommand(v))

	return cmd
}

func main() {
	if err := newRootCommand().Execute(); err != nil {
		os.Exit(1)
	}
}
