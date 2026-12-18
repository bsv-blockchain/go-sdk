package substrates

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	ec "github.com/bsv-blockchain/go-sdk/primitives/ec"
	"github.com/bsv-blockchain/go-sdk/wallet"
)

func TestHTTPWalletJSONGetPublicKey(t *testing.T) {
	privKey, err := ec.NewPrivateKey()
	require.NoError(t, err)

	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		assert.Equal(t, "/getPublicKey", r.URL.Path)

		// Don't decode args - EncryptionArgs has a custom protocolID format
		resp := wallet.GetPublicKeyResult{PublicKey: privKey.PubKey()}
		w.Header().Set("Content-Type", "application/json")
		encodeErr := json.NewEncoder(w).Encode(&resp)
		assert.NoError(t, encodeErr)
	}))
	defer ts.Close()

	client := NewHTTPWalletJSON("", ts.URL, nil)
	result, err := client.GetPublicKey(t.Context(), wallet.GetPublicKeyArgs{IdentityKey: true})
	require.NoError(t, err)
	require.NotNil(t, result.PublicKey)
}

// TestHTTPWalletJSONKeyMethodsEmitBRC100JSON checks the request body each
// key-based HTTPWalletJSON method posts. protocolID must be a [level, name]
// array and counterparty must be "self", matching the TypeScript client.
// GetPublicKey passes its args by value; the captured body must still round-trip
// through GetPublicKeyArgs.
func TestHTTPWalletJSONKeyMethodsEmitBRC100JSON(t *testing.T) {
	enc := wallet.EncryptionArgs{
		ProtocolID: wallet.Protocol{
			SecurityLevel: wallet.SecurityLevelEveryAppAndCounterparty,
			Protocol:      "repro protocol",
		},
		KeyID:        "1",
		Counterparty: wallet.Counterparty{Type: wallet.CounterpartyTypeSelf},
	}
	const derived = `{"protocolID":[2,"repro protocol"],"keyID":"1","counterparty":"self"}`

	responses := map[string]string{
		"/getPublicKey": `{"publicKey":"0279be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798"}`,
		"/createHmac":   `{"hmac":[0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0]}`,
		// A minimal DER signature (r = 1, s = 1): an answer without one is an error.
		"/createSignature": `{"signature":[48,6,2,1,1,2,1,1]}`,
	}
	var gotPath string
	var gotBody []byte
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, readErr := io.ReadAll(r.Body)
		assert.NoError(t, readErr)
		gotPath = r.URL.Path
		gotBody = body
		w.Header().Set("Content-Type", "application/json")
		resp, ok := responses[r.URL.Path]
		if !ok {
			resp = `{}`
		}
		_, writeErr := w.Write([]byte(resp))
		assert.NoError(t, writeErr)
	}))
	defer ts.Close()

	client := NewHTTPWalletJSON("repro", ts.URL, nil)
	tests := []struct {
		name string
		path string
		want string
		call func() error
	}{
		{
			name: "GetPublicKey",
			path: "/getPublicKey",
			want: derived,
			call: func() error {
				_, err := client.GetPublicKey(t.Context(), wallet.GetPublicKeyArgs{EncryptionArgs: enc})
				return err
			},
		},
		{
			name: "Encrypt",
			path: "/encrypt",
			want: `{"protocolID":[2,"repro protocol"],"keyID":"1","counterparty":"self","plaintext":[1]}`,
			call: func() error {
				_, err := client.Encrypt(t.Context(), wallet.EncryptArgs{EncryptionArgs: enc, Plaintext: []byte{1}})
				return err
			},
		},
		{
			name: "Decrypt",
			path: "/decrypt",
			want: `{"protocolID":[2,"repro protocol"],"keyID":"1","counterparty":"self","ciphertext":[1]}`,
			call: func() error {
				_, err := client.Decrypt(t.Context(), wallet.DecryptArgs{EncryptionArgs: enc, Ciphertext: []byte{1}})
				return err
			},
		},
		{
			name: "CreateHMAC",
			path: "/createHmac",
			want: `{"protocolID":[2,"repro protocol"],"keyID":"1","counterparty":"self","data":[1]}`,
			call: func() error {
				_, err := client.CreateHMAC(t.Context(), wallet.CreateHMACArgs{EncryptionArgs: enc, Data: []byte{1}})
				return err
			},
		},
		{
			name: "CreateSignature",
			path: "/createSignature",
			want: `{"protocolID":[2,"repro protocol"],"keyID":"1","counterparty":"self","data":[1,2,3]}`,
			call: func() error {
				args := wallet.CreateSignatureArgs{EncryptionArgs: enc, Data: []byte{1, 2, 3}}
				_, err := client.CreateSignature(t.Context(), args)
				return err
			},
		},
		{
			name: "RevealSpecificKeyLinkage",
			path: "/revealSpecificKeyLinkage",
			want: `{"counterparty":"self","verifier":null,"protocolID":[2,"repro protocol"],"keyID":"1"}`,
			call: func() error {
				_, err := client.RevealSpecificKeyLinkage(t.Context(), wallet.RevealSpecificKeyLinkageArgs{
					Counterparty: enc.Counterparty,
					ProtocolID:   enc.ProtocolID,
					KeyID:        enc.KeyID,
				})
				return err
			},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			callErr := tt.call()
			require.Equal(t, tt.path, gotPath)
			require.JSONEq(t, tt.want, string(gotBody))
			require.NoError(t, callErr)
			if tt.name != "GetPublicKey" {
				return
			}
			var back wallet.GetPublicKeyArgs
			require.NoError(t, json.Unmarshal(gotBody, &back))
			require.Equal(t, enc.ProtocolID, back.ProtocolID)
			require.Equal(t, enc.KeyID, back.KeyID)
			require.Equal(t, wallet.CounterpartyTypeSelf, back.Counterparty.Type)
		})
	}
}

// TestHTTPWalletJSONAPIErrorBranches drives every wallet method against a server
// that always returns HTTP 500, exercising each method's "api error" return path.
func TestHTTPWalletJSONAPIErrorBranches(t *testing.T) {
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusInternalServerError)
		_, _ = w.Write([]byte(`{"message":"boom"}`))
	}))
	defer ts.Close()

	client := NewHTTPWalletJSON("", ts.URL, nil)
	ctx := context.Background()

	privKey, err := ec.NewPrivateKey()
	require.NoError(t, err)
	sig, err := privKey.Sign(make([]byte, 32))
	require.NoError(t, err)

	checks := map[string]func() error{
		"CreateAction":      func() error { _, e := client.CreateAction(ctx, wallet.CreateActionArgs{}); return e },
		"SignAction":        func() error { _, e := client.SignAction(ctx, &wallet.SignActionArgs{}); return e },
		"AbortAction":       func() error { _, e := client.AbortAction(ctx, wallet.AbortActionArgs{}); return e },
		"ListActions":       func() error { _, e := client.ListActions(ctx, wallet.ListActionsArgs{}); return e },
		"InternalizeAction": func() error { _, e := client.InternalizeAction(ctx, wallet.InternalizeActionArgs{}); return e },
		"ListOutputs":       func() error { _, e := client.ListOutputs(ctx, wallet.ListOutputsArgs{}); return e },
		"RelinquishOutput":  func() error { _, e := client.RelinquishOutput(ctx, &wallet.RelinquishOutputArgs{}); return e },
		"GetPublicKey":      func() error { _, e := client.GetPublicKey(ctx, wallet.GetPublicKeyArgs{IdentityKey: true}); return e },
		"RevealCounterpartyKeyLinkage": func() error {
			_, e := client.RevealCounterpartyKeyLinkage(ctx, wallet.RevealCounterpartyKeyLinkageArgs{})
			return e
		},
		"RevealSpecificKeyLinkage": func() error {
			_, e := client.RevealSpecificKeyLinkage(ctx, wallet.RevealSpecificKeyLinkageArgs{})
			return e
		},
		"Encrypt":    func() error { _, e := client.Encrypt(ctx, wallet.EncryptArgs{}); return e },
		"Decrypt":    func() error { _, e := client.Decrypt(ctx, wallet.DecryptArgs{}); return e },
		"CreateHMAC": func() error { _, e := client.CreateHMAC(ctx, wallet.CreateHMACArgs{}); return e },
		"VerifyHMAC": func() error { _, e := client.VerifyHMAC(ctx, wallet.VerifyHMACArgs{}); return e },
		"CreateSignature": func() error {
			_, e := client.CreateSignature(ctx, wallet.CreateSignatureArgs{})
			return e
		},
		"VerifySignature": func() error {
			_, e := client.VerifySignature(ctx, wallet.VerifySignatureArgs{Signature: sig})
			return e
		},
		"AcquireCertificate": func() error {
			_, e := client.AcquireCertificate(ctx, &wallet.AcquireCertificateArgs{})
			return e
		},
		"ListCertificates": func() error { _, e := client.ListCertificates(ctx, wallet.ListCertificatesArgs{}); return e },
		"ProveCertificate": func() error {
			_, e := client.ProveCertificate(ctx, &wallet.ProveCertificateArgs{})
			return e
		},
		"RelinquishCertificate": func() error {
			_, e := client.RelinquishCertificate(ctx, &wallet.RelinquishCertificateArgs{})
			return e
		},
		"DiscoverByIdentityKey": func() error {
			_, e := client.DiscoverByIdentityKey(ctx, &wallet.DiscoverByIdentityKeyArgs{})
			return e
		},
		"DiscoverByAttributes": func() error {
			_, e := client.DiscoverByAttributes(ctx, wallet.DiscoverByAttributesArgs{})
			return e
		},
		"IsAuthenticated":       func() error { _, e := client.IsAuthenticated(ctx, nil); return e },
		"WaitForAuthentication": func() error { _, e := client.WaitForAuthentication(ctx, nil); return e },
		"GetHeight":             func() error { _, e := client.GetHeight(ctx, nil); return e },
		"GetHeaderForHeight":    func() error { _, e := client.GetHeaderForHeight(ctx, wallet.GetHeaderArgs{}); return e },
		"GetNetwork":            func() error { _, e := client.GetNetwork(ctx, nil); return e },
		"GetVersion":            func() error { _, e := client.GetVersion(ctx, nil); return e },
	}

	for name, fn := range checks {
		t.Run(name, func(t *testing.T) {
			err := fn()
			require.Error(t, err)
			assert.Contains(t, err.Error(), "500")
		})
	}
}
