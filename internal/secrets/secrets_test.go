package secrets

import "testing"

func TestBoxAndPasswords(t *testing.T) {
	box := NewBox("k1")
	enc := box.Encrypt("hunter2")
	if enc == box.Encrypt("hunter2") {
		t.Fatal("IV not random")
	}
	if got, err := box.Decrypt(enc); err != nil || got != "hunter2" {
		t.Fatalf("decrypt: %q %v", got, err)
	}
	if _, err := NewBox("k2").Decrypt(enc); err == nil {
		t.Fatal("wrong key decrypted")
	}
	h := HashPassword("correct horse")
	if !VerifyPassword("correct horse", h) || VerifyPassword("wrong", h) {
		t.Fatal("password hash")
	}
}

// Values written by the Node.js version of Alertmux: existing /data volumes must keep working.
func TestNodeCompatibility(t *testing.T) {
	if got, err := NewBox("compat-key").Decrypt("v1:C0q6KcbDpVjo4CAK+C48iw1TJ4si8Zpaldqnv3Y3mQKyOXY="); err != nil || got != "hunter2" {
		t.Fatalf("decrypt: %q %v", got, err)
	}
	if !VerifyPassword("correct horse", "scrypt$a48WHt9pDvpI1fNpwi3yRA==$6S1suDBBMzbCq3gcG5+e/BsYw411vUBd/QEe5a7Py40=") {
		t.Fatal("scrypt hash from Node not accepted")
	}
}
