package netmap

import (
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"fmt"
)

// Signed is a map or a people list as the owner signed it. The signature
// covers the kind too, so one cannot be passed off as the other.
type Signed struct {
	Kind string `json:"kind"`
	Body []byte `json:"body"`
	Sig  []byte `json:"sig"`
}

func signedBytes(kind string, body []byte) []byte {
	return append([]byte(kind+"\n"), body...)
}

func Sign(kind string, v any, priv ed25519.PrivateKey) (Signed, error) {
	body, err := json.Marshal(v)
	if err != nil {
		return Signed{}, err
	}
	return Signed{Kind: kind, Body: body, Sig: ed25519.Sign(priv, signedBytes(kind, body))}, nil
}

// Open checks the owner's signature and the kind, and only then decodes.
func Open(s Signed, kind string, pub ed25519.PublicKey, v any) error {
	if s.Kind != kind {
		return fmt.Errorf("ждали %s, пришло %q", kind, s.Kind)
	}
	if len(pub) != ed25519.PublicKeySize || !ed25519.Verify(pub, signedBytes(s.Kind, s.Body), s.Sig) {
		return errors.New("подпись не владельца")
	}
	return json.Unmarshal(s.Body, v)
}
