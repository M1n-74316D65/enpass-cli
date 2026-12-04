package enpass

import (
	"encoding/hex"
	"encoding/xml"
	"os"
	"strings"

	"github.com/pkg/errors"
)

type Keyfile struct {
	Key string `xml:",innerxml"`
}

func loadKeyFilePassword(path string) ([]byte, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, errors.Wrap(err, "could not load keyfile")
	}
	defer clear(raw)

	var kf Keyfile
	if err := xml.Unmarshal(raw, &kf); err != nil {
		return nil, errors.Wrap(err, "could not decode keyfile")
	}

	keyBytes, err := hex.DecodeString(strings.TrimSpace(kf.Key))
	if err != nil {
		return nil, errors.Wrap(err, "could not decode keyfile hex byte")
	}

	return keyBytes, nil
}
