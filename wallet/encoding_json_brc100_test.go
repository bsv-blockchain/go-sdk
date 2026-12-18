package wallet_test

import (
	"encoding/json"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/bsv-blockchain/go-sdk/wallet"
)

// These tests pin the JSON a wallet that validates its arguments accepts
// (the TypeScript wallets do, through @bsv/sdk's validation helpers): byte
// arrays as arrays of byte values, and optional members absent instead of
// null or empty.

func TestCreateActionArgsInputBEEFIsByteArray(t *testing.T) {
	b, err := json.Marshal(wallet.CreateActionArgs{Description: "x", InputBEEF: []byte{1, 2, 3}})
	require.NoError(t, err)
	require.JSONEq(t, `{"description":"x","inputBEEF":[1,2,3]}`, string(b))

	b, err = json.Marshal(wallet.CreateActionArgs{Description: "x"})
	require.NoError(t, err)
	require.JSONEq(t, `{"description":"x"}`, string(b))

	// Both forms are read: the array, and the base64 string older SDKs sent.
	for _, in := range []string{`{"description":"x","inputBEEF":[1,2,3]}`, `{"description":"x","inputBEEF":"AQID"}`} {
		var got wallet.CreateActionArgs
		require.NoError(t, json.Unmarshal([]byte(in), &got))
		require.Equal(t, []byte{1, 2, 3}, got.InputBEEF)
		require.Equal(t, "x", got.Description)
	}
}

func TestInternalizeActionArgsOmitsNilLabels(t *testing.T) {
	b, err := json.Marshal(wallet.InternalizeActionArgs{Tx: []byte{1}, Description: "x"})
	require.NoError(t, err)
	require.NotContains(t, string(b), `"labels"`)

	b, err = json.Marshal(wallet.InternalizeActionArgs{Tx: []byte{1}, Description: "x", Labels: []string{"a"}})
	require.NoError(t, err)
	require.Contains(t, string(b), `"labels":["a"]`)
}

func TestListOutputsArgsOmitsUnsetMembers(t *testing.T) {
	b, err := json.Marshal(wallet.ListOutputsArgs{Basket: "default"})
	require.NoError(t, err)
	require.JSONEq(t, `{"basket":"default"}`, string(b))

	b, err = json.Marshal(wallet.ListOutputsArgs{
		Basket:       "default",
		Tags:         []string{"t"},
		TagQueryMode: wallet.QueryModeAll,
		Include:      wallet.OutputIncludeLockingScripts,
	})
	require.NoError(t, err)
	require.JSONEq(t, `{"basket":"default","tags":["t"],"tagQueryMode":"all","include":"locking scripts"}`, string(b))
}

func TestGetPublicKeyArgsIdentityKeyOmitsDerivation(t *testing.T) {
	forSelf := true
	b, err := json.Marshal(wallet.GetPublicKeyArgs{IdentityKey: true})
	require.NoError(t, err)
	require.JSONEq(t, `{"identityKey":true}`, string(b))

	b, err = json.Marshal(wallet.GetPublicKeyArgs{
		EncryptionArgs: wallet.EncryptionArgs{Privileged: true, PrivilegedReason: "why"},
		IdentityKey:    true,
		ForSelf:        &forSelf,
	})
	require.NoError(t, err)
	require.JSONEq(t, `{"identityKey":true,"forSelf":true,"privileged":true,"privilegedReason":"why"}`, string(b))

	// A derived key keeps its derivation members, and round-trips.
	args := wallet.GetPublicKeyArgs{
		EncryptionArgs: wallet.EncryptionArgs{
			ProtocolID:   wallet.Protocol{SecurityLevel: wallet.SecurityLevelEveryApp, Protocol: "tests"},
			KeyID:        "1",
			Counterparty: wallet.Counterparty{Type: wallet.CounterpartyTypeSelf},
		},
	}
	b, err = json.Marshal(args)
	require.NoError(t, err)
	require.JSONEq(t, `{"protocolID":[1,"tests"],"keyID":"1","counterparty":"self"}`, string(b))
	var got wallet.GetPublicKeyArgs
	require.NoError(t, json.Unmarshal(b, &got))
	require.Equal(t, args, got)
}

func TestResultsWithoutTheirMemberAreErrors(t *testing.T) {
	var sig wallet.CreateSignatureResult
	require.Error(t, json.Unmarshal([]byte(`{}`), &sig))
	require.Nil(t, sig.Signature)

	var key wallet.GetPublicKeyResult
	require.Error(t, json.Unmarshal([]byte(`{}`), &key))
	require.Error(t, json.Unmarshal([]byte(`{"publicKey":null}`), &key))
}
