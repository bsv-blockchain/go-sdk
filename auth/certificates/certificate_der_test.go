package certificates

import (
	"math/big"
	"testing"

	"github.com/stretchr/testify/require"

	ec "github.com/bsv-blockchain/go-sdk/primitives/ec"
)

func TestCertificateHighSSignatureBytesPreserved(t *testing.T) {
	cert := buildSignedCert(t)

	parsed, err := ec.ParseSignature(cert.Signature)
	require.NoError(t, err)

	halfOrder := new(big.Int).Rsh(new(big.Int).Set(ec.S256().N), 1)
	require.LessOrEqual(t, parsed.S.Cmp(halfOrder), 0, "fresh signatures are produced in low-S form")

	highS := &ec.Signature{
		R: new(big.Int).Set(parsed.R),
		S: new(big.Int).Sub(ec.S256().N, parsed.S),
	}
	require.Positive(t, highS.S.Cmp(halfOrder), "replacement S must be the high-S counterpart")

	highDER, err := highS.ToDER()
	require.NoError(t, err)
	require.NotEqual(t, []byte(cert.Signature), highDER)

	reparsed, err := ec.ParseSignature(highDER)
	require.NoError(t, err)
	require.Equal(t, 0, reparsed.S.Cmp(highS.S), "ParseSignature must keep the high-S scalar")
	reencoded, err := reparsed.ToDER()
	require.NoError(t, err)
	require.Equal(t, highDER, reencoded)
	require.NotEqual(t, highDER, reparsed.Serialize(), "Serialize still normalizes high S")

	cert.Signature = highDER
	require.NoError(t, cert.Verify(t.Context()))

	walletCert, err := cert.ToWalletCertificate()
	require.NoError(t, err)
	require.NotNil(t, walletCert.Signature)
	require.Equal(t, 0, walletCert.Signature.S.Cmp(highS.S))

	converted, err := FromWalletCertificate(walletCert)
	require.NoError(t, err)
	require.Equal(t, highDER, []byte(converted.Signature))
	require.NoError(t, converted.Verify(t.Context()))

	binary, err := cert.ToBinary(true)
	require.NoError(t, err)
	require.GreaterOrEqual(t, len(binary), len(highDER))
	require.Equal(t, highDER, binary[len(binary)-len(highDER):])

	restored, err := CertificateFromBinary(binary)
	require.NoError(t, err)
	require.Equal(t, highDER, []byte(restored.Signature))
	require.NoError(t, restored.Verify(t.Context()))

	roundTrip, err := restored.ToBinary(true)
	require.NoError(t, err)
	require.Equal(t, binary, roundTrip)
}

// ParseSignature ignores bytes after the signature; they must not be carried
// into a converted or serialized certificate.
func TestCertificateSignatureTrailingBytesDropped(t *testing.T) {
	cert := buildSignedCert(t)
	der := append([]byte(nil), cert.Signature...)
	want, err := cert.ToBinary(true)
	require.NoError(t, err)

	cert.Signature = append(append([]byte(nil), der...), 0xde, 0xad)

	walletCert, err := cert.ToWalletCertificate()
	require.NoError(t, err)
	converted, err := FromWalletCertificate(walletCert)
	require.NoError(t, err)
	require.Equal(t, der, []byte(converted.Signature))

	binary, err := cert.ToBinary(true)
	require.NoError(t, err)
	require.Equal(t, want, binary)
}

func TestCertificateMalformedBERSignatureRejected(t *testing.T) {
	cert := buildSignedCert(t)
	require.GreaterOrEqual(t, len(cert.Signature), 2)

	unsigned, err := cert.ToBinary(false)
	require.NoError(t, err)

	// Non-minimal BER outer length: 30 81 <len> instead of the short DER form.
	malformed := append([]byte{0x30, 0x81, cert.Signature[1]}, cert.Signature[2:]...)
	_, err = ec.ParseSignature(malformed)
	require.Error(t, err)

	cert.Signature = malformed
	_, err = cert.ToBinary(true)
	require.Error(t, err)

	_, err = CertificateFromBinary(append(append([]byte(nil), unsigned...), malformed...))
	require.Error(t, err)
}
