package auth_test

import (
	"context"
	"encoding/json"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/bsv-blockchain/go-sdk/auth"
	"github.com/bsv-blockchain/go-sdk/auth/certificates"
	"github.com/bsv-blockchain/go-sdk/auth/utils"
	ec "github.com/bsv-blockchain/go-sdk/primitives/ec"
	"github.com/bsv-blockchain/go-sdk/wallet"
	"github.com/bsv-blockchain/go-sdk/wallet/testcertificates"
)

const malloryPrivKeyHex = "5a4f1b2c3d4e5f60718293a4b5c6d7e8f90a1b2c3d4e5f60718293a4b5c6d7e8"

// mallorysMessageOnAlicesSession builds a message of the given type from
// Mallory that names Bob's session with Alice in YourNonce. Mallory signs
// data with her own key for counterparty Bob, the way an honest sender
// would, so the signature checks out against the IdentityKey she claims.
func mallorysMessageOnAlicesSession(t *testing.T, bob *Actor, bobsSessionNonce string, msgType auth.MessageType, data []byte) *auth.AuthMessage {
	t.Helper()
	malloryKey, err := ec.PrivateKeyFromHex(malloryPrivKeyHex)
	require.NoError(t, err)
	malloryWallet := wallet.NewTestWallet(t, malloryKey, wallet.WithTestWalletName("Mallory"))

	nonce := string(utils.RandomBase64(32))
	sig, err := malloryWallet.CreateSignature(t.Context(), wallet.CreateSignatureArgs{
		EncryptionArgs: wallet.EncryptionArgs{
			ProtocolID: wallet.Protocol{
				SecurityLevel: wallet.SecurityLevelEveryAppAndCounterparty,
				Protocol:      auth.AUTH_PROTOCOL_ID,
			},
			KeyID: nonce + " " + bobsSessionNonce,
			Counterparty: wallet.Counterparty{
				Type:         wallet.CounterpartyTypeOther,
				Counterparty: bob.IdentityKey,
			},
		},
		Data: data,
	}, "")
	require.NoError(t, err)

	return &auth.AuthMessage{
		Version:     auth.AUTH_VERSION,
		MessageType: msgType,
		IdentityKey: malloryKey.PubKey(),
		Nonce:       nonce,
		YourNonce:   bobsSessionNonce,
		Signature:   sig.Signature.Serialize(),
	}
}

// injectIntoBob delivers message to Bob as if it arrived on his transport.
func injectIntoBob(t *testing.T, bob *Actor, message *auth.AuthMessage) error {
	t.Helper()
	onData, err := bob.Transport.GetRegisteredOnData()
	require.NoError(t, err)
	return onData(t.Context(), message)
}

func TestGeneralMessageFromAnotherIdentityOnASessionIsRejected(t *testing.T) {
	_, bob, session := bobsSessionWithAlice(t)

	received := make(chan *ec.PublicKey, 1)
	bob.ListenForGeneralMessages(func(_ context.Context, sender *ec.PublicKey, _ []byte) error {
		received <- sender
		return nil
	})

	payload := []byte("request from Mallory on Alice's session")
	message := mallorysMessageOnAlicesSession(t, bob, session.SessionNonce, auth.MessageTypeGeneral, payload)
	message.Payload = payload

	err := injectIntoBob(t, bob, message)
	require.ErrorIs(t, err, auth.ErrSessionPeerMismatch)

	select {
	case sender := <-received:
		require.Failf(t, "Bob accepted Mallory's message on Alice's session", "sender %s", sender.ToDERHex())
	case <-time.After(100 * time.Millisecond):
	}
}

func TestCertificateRequestFromAnotherIdentityOnASessionIsRejected(t *testing.T) {
	_, bob, session := bobsSessionWithAlice(t)

	requested := make(chan struct{}, 1)
	bob.ListenForCertificatesRequested(func(context.Context, *ec.PublicKey, utils.RequestedCertificateSet) error {
		requested <- struct{}{}
		return nil
	})

	certTypeID := wallet.CertificateType{}
	copy(certTypeID[:], "contact")
	request := utils.RequestedCertificateSet{
		Certifiers:       []*ec.PublicKey{bob.IdentityKey},
		CertificateTypes: utils.RequestedCertificateTypeIDAndFieldList{certTypeID: {"name"}},
	}
	data, err := json.Marshal(request)
	require.NoError(t, err)
	message := mallorysMessageOnAlicesSession(t, bob, session.SessionNonce, auth.MessageTypeCertificateRequest, data)
	message.RequestedCertificates = request

	err = injectIntoBob(t, bob, message)
	require.ErrorIs(t, err, auth.ErrSessionPeerMismatch)

	select {
	case <-requested:
		require.Fail(t, "Bob handled Mallory's certificate request on Alice's session")
	case <-time.After(100 * time.Millisecond):
	}
}

func TestCertificateResponseFromAnotherIdentityOnASessionIsRejected(t *testing.T) {
	_, bob, session := bobsSessionWithAlice(t)

	var certs []*certificates.VerifiableCertificate
	data, err := json.Marshal(certs)
	require.NoError(t, err)
	message := mallorysMessageOnAlicesSession(t, bob, session.SessionNonce, auth.MessageTypeCertificateResponse, data)
	message.Certificates = certs

	before := session.LoadLastUpdate()
	err = injectIntoBob(t, bob, message)
	require.ErrorIs(t, err, auth.ErrSessionPeerMismatch)
	require.Equal(t, before, session.LoadLastUpdate(), "a rejected message must not touch the session")
}

// A handshake started without the peer's identity key leaves the initiator's
// session unbound until the initial response arrives, and a responder asked
// for certificates sends them before that response. The session-peer check
// must let that certificate response through.
func TestCertificatesRequestedBySenderWithoutKnownPeerIdentity(t *testing.T) {
	alice, bob := CreateActorsPair(t)

	bobsCert := testcertificates.NewManager(t, bob.Wallet).CertificateForTest().WithType(contactCertTypeName).
		WithFieldValue(emailField, bobName+"@example.com").
		Issue()

	certsReceived := make(chan *ec.PublicKey, 1)
	alice.ListenForCertificatesReceived(func(_ context.Context, sender *ec.PublicKey, _ []*certificates.VerifiableCertificate) error {
		certsReceived <- sender
		return nil
	})
	messageReceived := make(chan struct{}, 1)
	bob.ListenForGeneralMessages(func(context.Context, *ec.PublicKey, []byte) error {
		messageReceived <- struct{}{}
		return nil
	})

	alice.CertificatesToRequest = &utils.RequestedCertificateSet{
		Certifiers: []*ec.PublicKey{bobsCert.WalletCert.Certifier},
		CertificateTypes: utils.RequestedCertificateTypeIDAndFieldList{
			bobsCert.WalletCert.Type: []string{emailField},
		},
	}

	require.NoError(t, alice.ToPeer(t.Context(), anyMessage, nil, 5000))

	select {
	case sender := <-certsReceived:
		require.True(t, sender.IsEqual(bob.IdentityKey))
	case <-time.After(500 * time.Millisecond):
		require.Fail(t, "Alice never accepted Bob's certificates")
	}
	select {
	case <-messageReceived:
	case <-time.After(500 * time.Millisecond):
		require.Fail(t, "Bob never received Alice's message")
	}
}
