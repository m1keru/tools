package keys

import (
	"encoding/base64"
	"encoding/hex"
	"strings"
	"testing"
)

// RFC 7748 section 6.1: the public key must be the one every other X25519
// implementation derives, or REALITY and VLESS Encryption will not connect.
func TestX25519MatchesRFC7748(t *testing.T) {
	priv, _ := hex.DecodeString("77076d0a7318a57d3c16c17251b26645df4c2f87ebc0992ab177fba51db92c2a")
	_, pub, err := X25519FromBytes(priv)
	if err != nil {
		t.Fatal(err)
	}
	got, err := base64.RawURLEncoding.DecodeString(pub)
	if err != nil {
		t.Fatal(err)
	}
	if want := "8520f0098930a754748b7ddcb43ef75a0dbf3a0d26381af4eba4a98eaa9b4e6a"; hex.EncodeToString(got) != want {
		t.Fatalf("public key %x, want %s", got, want)
	}
}

func TestX25519PrivateKeyIsClamped(t *testing.T) {
	for i := 0; i < 32; i++ {
		priv, _, err := NewX25519()
		if err != nil {
			t.Fatal(err)
		}
		b, err := base64.RawURLEncoding.DecodeString(priv)
		if err != nil || len(b) != 32 {
			t.Fatalf("private key %q: %v, %d bytes", priv, err, len(b))
		}
		if b[0]&7 != 0 || b[31]&0x80 != 0 || b[31]&0x40 == 0 {
			t.Fatalf("private key not clamped: %x", b)
		}
	}
}

func TestUUIDIsVersion4(t *testing.T) {
	id, err := NewUUID()
	if err != nil {
		t.Fatal(err)
	}
	if len(id) != 36 || id[14] != '4' || !strings.ContainsRune("89ab", rune(id[19])) {
		t.Fatalf("not a v4 UUID: %s", id)
	}
}
