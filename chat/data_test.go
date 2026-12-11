package chat

import (
	"bytes"
	"crypto/cipher"
	"crypto/rand"
	"errors"
	"testing"

	"golang.org/x/crypto/chacha20poly1305"
)

// newTestAEAD returns an AEAD under a fresh random key
func newTestAEAD(t *testing.T) cipher.AEAD {
	t.Helper()
	key := make([]byte, chacha20poly1305.KeySize)
	rand.Read(key)
	aead, err := chacha20poly1305.NewX(key)
	if err != nil {
		t.Fatalf("NewX: %v", err)
	}
	return aead
}

// TestOpenRejectsTamperedBody checks if OpenData correctly rejects a tampered body
func TestOpenRejectsTamperedBody(t *testing.T) {
	aead := newTestAEAD(t)
	plaintext := Plaintext{Flag: FlagMessage, Payload: []byte("hello, glorp")}
	f, err := SealData(aead, plaintext)
	if err != nil {
		t.Fatalf("SealData: %v", err)
	}

	// control: open the frame with no errors
	_, err = OpenData(aead, f)
	if err != nil {
		t.Fatalf("OpenData: %v", err)
	}

	// flip one bit at start and end of each part, and check that OpenData rejects it
	bitsToFlip := []int{0, NonceSize - 1, NonceSize, NonceSize + PlaintextSize - 1, NonceSize + PlaintextSize, BodySize - 1}
	for _, i := range bitsToFlip {
		f.Body[i] ^= 1
		_, err := OpenData(aead, f)

		if !errors.Is(err, ErrOpen) {
			t.Errorf("tampered body at %d: got %v, want ErrOpen", i, err)
		}

		f.Body[i] ^= 1 // flip back to test each individually
	}
}

// TestOpenRejectsChangedAD checks if OpenData correctly rejects a frame with a different AD
func TestOpenRejectsChangedAD(t *testing.T) {
	aead := newTestAEAD(t)
	plaintext := Plaintext{Flag: FlagMessage, Payload: []byte("hello, gleeb")}
	f, err := SealData(aead, plaintext)
	if err != nil {
		t.Fatalf("SealData: %v", err)
	}

	// control: open the frame with expected AD
	controlAd := []byte{byte(KindData)}
	controlNonce := f.Body[:NonceSize]
	_, err = aead.Open(nil, controlNonce, f.Body[NonceSize:], controlAd)
	if err != nil {
		t.Fatalf("aead.Open: %v", err)
	}

	// open with a different type byte
	ad := []byte{byte(KindRelayControl)}
	nonce := f.Body[:NonceSize]
	_, err = aead.Open(nil, nonce, f.Body[NonceSize:], ad)
	if err == nil {
		t.Error("aead.Open accepted a frame with a different type byte")
	}
}

// TestOpenRejectsWrongKey checks if OpenData correctly rejects a frame when given a different key
func TestOpenRejectsWrongKey(t *testing.T) {
	aead := newTestAEAD(t)
	plaintext := Plaintext{Flag: FlagMessage, Payload: []byte("hello, gnarp")}
	f, err := SealData(aead, plaintext)
	if err != nil {
		t.Fatalf("SealData: %v", err)
	}

	// control: open the frame with no errors
	_, err = OpenData(aead, f)
	if err != nil {
		t.Fatalf("OpenData: %v", err)
	}

	newAEAD := newTestAEAD(t)
	_, err = OpenData(newAEAD, f)
	if !errors.Is(err, ErrOpen) {
		t.Error("OpenData accepted a frame with a different key")
	}
}

// TestOpenRejectsFiller checks if OpenData correctly rejects a KindData frame with filler as its body
func TestOpenRejectsFiller(t *testing.T) {
	var filler [BodySize]byte
	_, _ = rand.Read(filler[:])

	frame := Frame{
		Kind: KindData,
		Body: filler,
	}

	aead := newTestAEAD(t)
	_, err := OpenData(aead, frame)
	if !errors.Is(err, ErrOpen) {
		t.Error("OpenData accepted a frame with filler")
	}
}

// TestDummiesDiffer checks if two dummies created in a row with the same key have different bodies
func TestDummiesDiffer(t *testing.T) {
	aead := newTestAEAD(t)

	// seal two dummies in a row
	var frames [2]Frame
	for i := range frames {
		plaintext := Plaintext{Flag: FlagDummy}
		f, err := SealData(aead, plaintext)
		if err != nil {
			t.Fatalf("SealData: %v", err)
		}
		frames[i] = f
	}

	if bytes.Equal(frames[0].Body[:], frames[1].Body[:]) {
		t.Error("two dummies sealed in a row had the same nonce")
	}
}

var controlCharacterCases = []struct {
	description string
	name        string
	text        string
	wantRefused bool
}{
	{description: "clean name and text", name: "alice", text: "hello", wantRefused: false},
	{description: "ESC in the name", name: "alice\x1b[31m", text: "hello", wantRefused: true},
	{description: "ESC in the text", name: "alice", text: "red \x1b[31mred", wantRefused: true},
}

// TestParseBodyRejectsControlCharacters checks that ParseBody drops a body with a
// control character in the name or in the text
func TestParseBodyRejectsControlCharacters(t *testing.T) {
	for _, testCase := range controlCharacterCases {
		var body []byte
		body = append(body, byte(len(testCase.name)))
		body = append(body, testCase.name...)
		body = append(body, testCase.text...)

		_, _, err := ParseBody(body)
		if testCase.wantRefused && err == nil {
			t.Errorf("%s: parsed a body with a control character in the name or in the text: %v", testCase.description, err)
		}
		if !testCase.wantRefused && err != nil {
			t.Errorf("%s: failed to parse a body with a clean name and text: %v", testCase.description, err)
		}
	}
}

// TestBuildBodyRefusesControlCharacters checks that BuildBody refuses a control
// character in the name or in the text
func TestBuildBodyRefusesControlCharacters(t *testing.T) {
	for _, testCase := range controlCharacterCases {
		_, err := BuildBody(testCase.name, testCase.text)
		if testCase.wantRefused && err == nil {
			t.Errorf("%s: built a body with a control character in the name or in the text: %v", testCase.description, err)
		}
		if !testCase.wantRefused && err != nil {
			t.Errorf("%s: failed to build a body with a clean name and text: %v", testCase.description, err)
		}
	}
}
