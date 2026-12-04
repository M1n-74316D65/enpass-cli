package main

import (
	"flag"
	"fmt"

	"github.com/hazcod/enpass-cli/pkg/gen"
	"github.com/sirupsen/logrus"
)

func runGenerateCommand(logger *logrus.Logger, args *Args) {
	fs := flag.NewFlagSet(cmdGenerate, flag.ExitOnError)
	length := fs.Int("length", 24, "Password length.")
	noSymbols := fs.Bool("no-symbols", false, "Exclude symbol characters.")
	noDigits := fs.Bool("no-digits", false, "Exclude digits.")
	noUpper := fs.Bool("no-upper", false, "Exclude uppercase letters.")
	noLower := fs.Bool("no-lower", false, "Exclude lowercase letters.")
	noAmbiguous := fs.Bool("no-ambiguous", false, "Exclude ambiguous characters (0, O, 1, l, I).")
	passphrase := fs.Bool("passphrase", false, "Generate a Diceware passphrase instead of random characters.")
	words := fs.Int("words", 5, "Number of words for passphrase mode.")
	sep := fs.String("sep", "-", "Word separator for passphrase mode.")
	capitalize := fs.Bool("capitalize", false, "Capitalize each word in passphrase mode.")
	addNumber := fs.Bool("number", false, "Append a random number in passphrase mode.")
	copyFlag := fs.Bool("copy", false, "Copy generated secret to clipboard.")
	if err := fs.Parse(reorderFlagsForFlagSet(fs, args.filters)); err != nil {
		logger.WithError(err).Fatal("could not parse generate flags")
	}

	var (
		secret string
		err    error
	)
	if *passphrase {
		secret, err = gen.Passphrase(gen.PassphraseOptions{
			Words:      *words,
			Separator:  *sep,
			Capitalize: *capitalize,
			AddNumber:  *addNumber,
		})
	} else {
		secret, err = gen.Password(gen.PasswordOptions{
			Length:      *length,
			Upper:       !*noUpper,
			Lower:       !*noLower,
			Digits:      !*noDigits,
			Symbols:     !*noSymbols,
			NoAmbiguous: *noAmbiguous,
		})
	}
	if err != nil {
		logger.WithError(err).Fatal("could not generate secret")
	}

	if *copyFlag {
		copySecretWithAutoClear(logger, args, secret, true)
		return
	}
	fmt.Println(secret)
}
