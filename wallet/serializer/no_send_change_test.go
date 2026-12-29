package serializer

import (
	"bytes"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/bsv-blockchain/go-sdk/transaction"
	"github.com/bsv-blockchain/go-sdk/wallet"
)

// BRC-100 frames noSendChange as the number of outpoints followed by the
// outpoints, without a byte length in front. The expected bytes are the ones
// the TypeScript SDK writes.
func TestCreateActionNoSendChangeFraming(t *testing.T) {
	t.Parallel()

	outpoint := transaction.Outpoint{Index: 2}
	copy(outpoint.Txid[:], bytes.Repeat([]byte{0x31}, 32))
	absent := bytes.Repeat([]byte{0xFF}, 9)

	tests := []struct {
		name         string
		noSendChange []transaction.Outpoint
		field        []byte
	}{
		{"absent", nil, absent},
		{"empty", []transaction.Outpoint{}, []byte{0x00}},
		{"one outpoint", []transaction.Outpoint{outpoint}, append(append([]byte{0x01}, outpoint.Txid[:]...), 0x02)},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			args := &wallet.CreateActionArgs{
				Description: "fixture action",
				Options:     &wallet.CreateActionOptions{NoSendChange: tt.noSendChange},
			}
			data, err := SerializeCreateActionArgs(args)
			require.NoError(t, err)
			// followed by an absent sendWith and randomizeOutputs
			require.True(t, bytes.HasSuffix(data, concat([]byte{0xFF, 0xFF}, tt.field, absent, []byte{0xFF})), "%x", data)
			gotArgs, err := DeserializeCreateActionArgs(data)
			require.NoError(t, err)
			require.Equal(t, tt.noSendChange, gotArgs.Options.NoSendChange)

			result := &wallet.CreateActionResult{NoSendChange: tt.noSendChange, SendWithResults: []wallet.SendWithResult{}}
			data, err = SerializeCreateActionResult(result)
			require.NoError(t, err)
			// followed by an empty sendWithResults and no signableTransaction
			require.True(t, bytes.HasSuffix(data, concat(tt.field, []byte{0x00, 0x00})), "%x", data)
			gotResult, err := DeserializeCreateActionResult(data)
			require.NoError(t, err)
			require.Equal(t, tt.noSendChange, gotResult.NoSendChange)
		})
	}
}

func concat(parts ...[]byte) []byte {
	return bytes.Join(parts, nil)
}
