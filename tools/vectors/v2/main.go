// Command v2 derives the request fixtures of protocol version 2 from
// docs/spec/protocol-v2.md. It uses only the Go standard library and no Kryptex code.
package main

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"crypto/hkdf"
	"crypto/hpke"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"flag"
	"fmt"
	"log"
	"os"
	"path/filepath"
)

const (
	bucket         = 4096
	clientNotAfter = 1800003600
	serverExpires  = 1800003000
	encLength      = 1120
	keyLength      = 1216
)

func must[T any](value T, err error) T {
	if err != nil {
		log.Fatal(err)
	}
	return value
}

func sequence(start, length int) []byte {
	out := make([]byte, length)
	for i := range out {
		out[i] = byte(start + i)
	}
	return out
}

func digest(data []byte) []byte {
	sum := sha256.Sum256(data)
	return sum[:]
}

func b64(data []byte) string { return base64.RawURLEncoding.EncodeToString(data) }

func join(parts ...[]byte) []byte { return bytes.Join(parts, nil) }

func u16(v int) []byte { return binary.BigEndian.AppendUint16(nil, uint16(v)) }
func u32(v int) []byte { return binary.BigEndian.AppendUint32(nil, uint32(v)) }
func u64(v int) []byte { return binary.BigEndian.AppendUint64(nil, uint64(v)) }

func extract(label string, ikm []byte) []byte {
	return must(hkdf.Extract(sha256.New, ikm, digest([]byte(label))))
}

func expand(prk []byte, label string) []byte {
	return must(hkdf.Expand(sha256.New, prk, label, 32))
}

// canonical serializes the ASCII fixtures the way RFC 8785 requires: sorted keys, no whitespace, no HTML escapes.
func canonical(value any) []byte {
	var out bytes.Buffer
	encoder := json.NewEncoder(&out)
	encoder.SetEscapeHTML(false)
	if err := encoder.Encode(value); err != nil {
		log.Fatal(err)
	}
	return bytes.TrimSuffix(out.Bytes(), []byte("\n"))
}

func pad(payload []byte, offset int) []byte {
	return join(u32(len(payload)), payload, sequence(offset, bucket-4-len(payload)))
}

func aead(key []byte) cipher.AEAD {
	return must(cipher.NewGCM(must(aes.NewCipher(key))))
}

type schedule struct {
	FactorMode          int    `json:"factorMode"`
	FactorModeName      string `json:"factorModeName"`
	FactorHex           string `json:"factorHex"`
	SchemaKeyHex        string `json:"schemaKeyHex"`
	WriteTokenBase64url string `json:"writeTokenBase64url"`
}

type bundle struct {
	ID         string `json:"id"`
	Kind       int    `json:"kind"`
	FactorMode *int   `json:"factorMode,omitempty"`
	Base64url  string `json:"base64url"`
}

type form struct {
	ID                string `json:"id"`
	ContentMode       int    `json:"contentMode"`
	FactorMode        int    `json:"factorMode"`
	NonceHex          string `json:"nonceHex"`
	PaddingOffset     int    `json:"paddingOffset"`
	EnvelopeBase64url string `json:"envelopeBase64url"`
}

type answer struct {
	InfoHex           string `json:"infoHex"`
	PaddingOffset     int    `json:"paddingOffset"`
	EnvelopeBase64url string `json:"envelopeBase64url"`
	ReceiptBase64url  string `json:"receiptBase64url"`
}

type malformed struct {
	ID             string `json:"id"`
	Container      string `json:"container"`
	ValueBase64url string `json:"valueBase64url"`
}

type owner struct {
	OwnerTokenBase64url         string `json:"ownerTokenBase64url"`
	RecipientPrivateKeyHex      string `json:"recipientPrivateKeyHex"`
	RecipientPublicKeyBase64url string `json:"recipientPublicKeyBase64url"`
	RecipientPublicKeyDigestHex string `json:"recipientPublicKeyDigestHex"`
}

type fixtures struct {
	FixtureSchema   string      `json:"fixtureSchema"`
	ProtocolVersion int         `json:"protocolVersion"`
	Warning         string      `json:"warning"`
	RequestLocator  string      `json:"requestLocatorHex"`
	WriteSeed       string      `json:"writeSeedHex"`
	OwnerSeed       string      `json:"ownerSeedHex"`
	PassphraseSalt  string      `json:"passphraseSaltHex"`
	ClientNotAfter  int         `json:"clientNotAfter"`
	ServerExpiresAt int         `json:"serverExpiresAt"`
	Write           []schedule  `json:"write"`
	Owner           owner       `json:"owner"`
	SchemaJCS       string      `json:"schemaJcs"`
	SchemaDigestHex string      `json:"schemaDigestHex"`
	ResponseJCS     string      `json:"responseJcs"`
	Bundles         []bundle    `json:"bundles"`
	KXE1            []form      `json:"kxe1"`
	KXR2            answer      `json:"kxr2"`
	Malformed       []malformed `json:"malformedContainers"`
}

// v1Factors reads the factor inputs, which version 2 takes over unchanged.
func v1Factors(root string) [3]string {
	var keys struct {
		Request []struct{ FactorHex string }
	}
	raw := must(os.ReadFile(filepath.Join(root, "v1", "key-schedules.json")))
	if err := json.Unmarshal(raw, &keys); err != nil || len(keys.Request) != 3 {
		log.Fatal("cannot read the version 1 factors")
	}
	return [3]string{keys.Request[0].FactorHex, keys.Request[1].FactorHex, keys.Request[2].FactorHex}
}

func answerParts(envelope []byte) (header, enc, ciphertext []byte) {
	return envelope[:54+encLength], envelope[54 : 54+encLength], envelope[54+encLength:]
}

func changed(source []byte, offset int, values ...byte) []byte {
	out := bytes.Clone(source)
	copy(out[offset:], values)
	return out
}

// derive rebuilds every fixture. Encapsulation is randomized, so an existing KXR2 envelope is opened and kept.
func derive(root string, existing []byte) fixtures {
	locator, writeSeed, ownerSeed := sequence(0x70, 16), sequence(0x80, 32), sequence(0xa0, 32)
	salt, zeroSalt := sequence(0x60, 16), make([]byte, 16)

	ownerPrk := extract("kryptex/v2/request/owner-token", ownerSeed)
	privateSeed := expand(ownerPrk, "kryptex/v2/request/xwing-private-key")
	kem := hpke.MLKEM768X25519()
	private := must(kem.NewPrivateKey(privateSeed))
	public := private.PublicKey().Bytes()
	if len(public) != keyLength {
		log.Fatal("unexpected public key length")
	}

	schema := map[string]any{
		"fields": []any{
			map[string]any{"help": "Paste the token without surrounding spaces.", "id": "apitoken", "label": "API token", "required": true, "type": "secret"},
			map[string]any{"help": "", "id": "context1", "label": "Optional context", "required": false, "type": "long-text"},
			map[string]any{"help": "Do not include an account password.", "id": "warning1", "label": "Security note", "required": false, "type": "instruction"},
		},
		"kind": "request-schema-v2", "recipientPublicKey": b64(public), "title": "Deployment credential",
	}
	response := map[string]any{
		"answers": []any{
			map[string]any{"id": "apitoken", "value": "kx_live_a9c5e1"},
			map[string]any{"id": "context1", "value": "Rotate after the deployment."},
		},
		"kind": "request-response", "schema": schema,
	}
	schemaBytes, responseBytes := canonical(schema), canonical(response)
	schemaDigest := digest(schemaBytes)

	out := fixtures{
		FixtureSchema: "kryptex-protocol-vectors/v2", ProtocolVersion: 2,
		Warning:        "Sequential entropy and patterned padding are deterministic test inputs only.",
		RequestLocator: hex.EncodeToString(locator), WriteSeed: hex.EncodeToString(writeSeed), OwnerSeed: hex.EncodeToString(ownerSeed),
		PassphraseSalt: hex.EncodeToString(salt), ClientNotAfter: clientNotAfter, ServerExpiresAt: serverExpires,
		Owner: owner{
			OwnerTokenBase64url:         b64(expand(ownerPrk, "kryptex/v2/request/owner-token")),
			RecipientPrivateKeyHex:      hex.EncodeToString(privateSeed),
			RecipientPublicKeyBase64url: b64(public),
			RecipientPublicKeyDigestHex: hex.EncodeToString(digest(public)),
		},
		SchemaJCS: string(schemaBytes), SchemaDigestHex: hex.EncodeToString(schemaDigest), ResponseJCS: string(responseBytes),
	}

	var writeBundle, formEnvelope []byte
	factors := v1Factors(root)
	for mode, name := range []string{"none", "passphrase", "random-factor"} {
		factor := must(hex.DecodeString(factors[mode]))
		prk := extract("kryptex/v2/request/write-master/"+name, join(writeSeed, factor))
		schemaKey := expand(prk, "kryptex/v2/request/schema-key")
		out.Write = append(out.Write, schedule{mode, name, factors[mode], hex.EncodeToString(schemaKey), b64(expand(prk, "kryptex/v2/request/write-token"))})

		bundleSalt := zeroSalt
		if mode == 1 {
			bundleSalt = salt
		}
		encoded := join([]byte{'K', 'X', 'B', '1', 3, 2}, u16(105), locator, writeSeed, []byte{byte(mode)}, bundleSalt, digest(public), u64(serverExpires))
		out.Bundles = append(out.Bundles, bundle{"request-write-" + name, 3, &mode, b64(encoded)})

		nonce, padding := sequence(0x10*(mode+1), 12), 0xa0+mode
		header := join([]byte{'K', 'X', 'E', '1', 1, 3, byte(mode), 0}, u64(clientNotAfter), u16(0), schemaDigest, nonce)
		envelope := aead(schemaKey).Seal(bytes.Clone(header), nonce, pad(schemaBytes, padding), header)
		out.KXE1 = append(out.KXE1, form{"request-schema-" + name, 3, mode, hex.EncodeToString(nonce), padding, b64(envelope)})
		if mode == 0 {
			writeBundle, formEnvelope = encoded, envelope
		}
	}
	pickup := join([]byte{'K', 'X', 'B', '1', 4, 2}, u16(56), locator, ownerSeed, u64(serverExpires))
	out.Bundles = append(out.Bundles, bundle{"request-pickup", 4, nil, b64(pickup)})

	info := join([]byte("kryptex/v2/request/response"), locator, schemaDigest)
	plaintext := pad(responseBytes, 0xd0)
	envelope := existing
	if envelope == nil {
		enc, sender, err := hpke.NewSender(private.PublicKey(), hpke.HKDFSHA256(), hpke.AES256GCM(), info)
		if err != nil {
			log.Fatal(err)
		}
		header := join([]byte{'K', 'X', 'R', '2', 1, 0, 0, 0}, u64(clientNotAfter), schemaDigest, u16(encLength), u32(bucket+16), enc)
		envelope = join(header, must(sender.Seal(header, plaintext)))
	}
	header, enc, ciphertext := answerParts(envelope)
	recipient := must(hpke.NewRecipient(enc, private, hpke.HKDFSHA256(), hpke.AES256GCM(), info))
	if !bytes.Equal(must(recipient.Open(header, ciphertext)), plaintext) {
		log.Fatal("the KXR2 envelope does not hold the response fixture")
	}
	out.KXR2 = answer{hex.EncodeToString(info), 0xd0, b64(envelope), b64(digest(envelope))}

	send := join([]byte{'K', 'X', 'B', '1', 1, 2}, u16(57), sequence(0, 32), make([]byte, 17), u64(serverExpires))
	manage := join([]byte{'K', 'X', 'B', '1', 2, 2}, u16(56), sequence(0x70, 16), sequence(0x20, 32), u64(serverExpires))
	for _, entry := range []struct {
		id, container string
		value         []byte
	}{
		{"kxb-send-recipient-version-2", "KXB1", send},
		{"kxb-send-management-version-2", "KXB1", manage},
		{"kxb-write-version-3", "KXB1", changed(writeBundle, 5, 3)},
		{"kxb-write-version-0", "KXB1", changed(writeBundle, 5, 0)},
		{"kxb-write-trailing-byte", "KXB1", join(writeBundle, []byte{0})},
		{"kxb-pickup-version-3", "KXB1", changed(pickup, 5, 3)},
		{"kxe-content-mode-4", "KXE1", changed(formEnvelope, 5, 4)},
		{"kxe-nonzero-retrievals", "KXE1", changed(formEnvelope, 17, 1)},
		{"kxr-magic-of-version-1", "KXR2", changed(envelope, 3, '1')},
		{"kxr-magic-of-version-3", "KXR2", changed(envelope, 3, '3')},
		{"kxr-bad-suite", "KXR2", changed(envelope, 4, 2)},
		{"kxr-nonzero-flags", "KXR2", changed(envelope, 5, 1)},
		{"kxr-nonzero-reserved", "KXR2", changed(envelope, 7, 1)},
		{"kxr-unsafe-timestamp", "KXR2", changed(envelope, 8, 0, 0x20, 0, 0, 0, 0, 0, 0)},
		{"kxr-version-1-enc-length", "KXR2", changed(envelope, 48, 0, 32)},
		{"kxr-bad-ciphertext-length", "KXR2", changed(envelope, 53, 0x11)},
		{"kxr-truncated", "KXR2", envelope[:len(envelope)-1]},
		{"kxr-trailing-byte", "KXR2", join(envelope, []byte{0})},
	} {
		out.Malformed = append(out.Malformed, malformed{entry.id, entry.container, b64(entry.value)})
	}
	return out
}

func main() {
	check := flag.Bool("check", false, "compare with the checked-in fixtures instead of writing them")
	root := flag.String("vectors", "../../../vectors", "the vectors directory")
	flag.Parse()
	path := filepath.Join(*root, "v2", "request.json")

	var existing []byte
	if *check {
		var stored fixtures
		if err := json.Unmarshal(must(os.ReadFile(path)), &stored); err != nil {
			log.Fatal(err)
		}
		existing = must(base64.RawURLEncoding.Strict().DecodeString(stored.KXR2.EnvelopeBase64url))
	}
	var encoded bytes.Buffer
	encoder := json.NewEncoder(&encoded)
	encoder.SetEscapeHTML(false)
	encoder.SetIndent("", "  ")
	if err := encoder.Encode(derive(*root, existing)); err != nil {
		log.Fatal(err)
	}
	if *check {
		if !bytes.Equal(encoded.Bytes(), must(os.ReadFile(path))) {
			log.Fatal("vectors/v2/request.json differs from the derivation")
		}
		fmt.Println("vectors/v2/request.json matches")
		return
	}
	if err := os.WriteFile(path, encoded.Bytes(), 0o644); err != nil {
		log.Fatal(err)
	}
}
