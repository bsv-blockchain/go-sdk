package serializer

import (
	"math/big"
	"testing"

	"github.com/stretchr/testify/require"

	ec "github.com/bsv-blockchain/go-sdk/primitives/ec"
	tu "github.com/bsv-blockchain/go-sdk/util/test_util"
	"github.com/bsv-blockchain/go-sdk/wallet"
)

// A certificate's valid high-S signature must keep its DER bytes in every
// wire message that carries one.
func TestCertificateWireKeepsHighSSignature(t *testing.T) {
	pk := tu.GetPKFromBytes([]byte{1})
	highS := &ec.Signature{R: big.NewInt(7), S: new(big.Int).Sub(ec.S256().N, big.NewInt(5))}
	der, err := highS.ToDER()
	require.NoError(t, err)
	require.NotEqual(t, der, highS.Serialize())

	outpoint := tu.OutpointFromString(t, "a755810c21e17183ff6db6685f0de239fd3a0a3c0d4ba7773b0b0d1748541e2b.0")
	cert := wallet.Certificate{
		Type:               [32]byte{1},
		SerialNumber:       [32]byte{2},
		Subject:            pk,
		Certifier:          pk,
		RevocationOutpoint: outpoint,
		Signature:          highS,
	}

	t.Run("Certificate", func(t *testing.T) {
		data, err := SerializeCertificate(&cert)
		require.NoError(t, err)
		require.Contains(t, string(data), string(der))

		got, err := DeserializeCertificate(data)
		require.NoError(t, err)
		require.Equal(t, highS, got.Signature)
	})

	t.Run("ProveCertificateArgs", func(t *testing.T) {
		data, err := SerializeProveCertificateArgs(&wallet.ProveCertificateArgs{
			Certificate: cert,
			Verifier:    pk,
		})
		require.NoError(t, err)
		require.Contains(t, string(data), string(der))

		got, err := DeserializeProveCertificateArgs(data)
		require.NoError(t, err)
		require.Equal(t, highS, got.Certificate.Signature)
	})

	t.Run("AcquireCertificateArgs", func(t *testing.T) {
		data, err := SerializeAcquireCertificateArgs(&wallet.AcquireCertificateArgs{
			Type:                cert.Type,
			Certifier:           pk,
			AcquisitionProtocol: wallet.AcquisitionProtocolDirect,
			SerialNumber:        &cert.SerialNumber,
			RevocationOutpoint:  outpoint,
			Signature:           highS,
			KeyringRevealer:     &wallet.KeyringRevealer{Certifier: true},
		})
		require.NoError(t, err)
		require.Contains(t, string(data), string(der))

		got, err := DeserializeAcquireCertificateArgs(data)
		require.NoError(t, err)
		require.Equal(t, highS, got.Signature)
	})
}
