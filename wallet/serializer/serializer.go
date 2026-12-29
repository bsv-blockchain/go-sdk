// Package serializer implements the wallet wire protocol for communication between wallet
// implementations and client applications. It provides serialization and deserialization
// for all wallet operations including certificate management, action creation and signing,
// encryption/decryption, HMAC operations, and blockchain interaction. The serializer
// supports both JSON and binary wire formats for efficient data transmission.
package serializer

import (
	"errors"
	"fmt"

	"github.com/bsv-blockchain/go-sdk/chainhash"
	ec "github.com/bsv-blockchain/go-sdk/primitives/ec"
	"github.com/bsv-blockchain/go-sdk/transaction"
	"github.com/bsv-blockchain/go-sdk/util"
	"github.com/bsv-blockchain/go-sdk/wallet"
)

// encodeOutpoint converts outpoint string "txid.index" to binary format
func encodeOutpoint(outpoint *transaction.Outpoint) []byte {
	writer := util.NewWriter()
	writer.WriteBytesReverse(outpoint.Txid[:])
	writer.WriteVarInt(uint64(outpoint.Index))
	return writer.Buf
}

// Outpoint represents a transaction output reference (txid + output index)
type Outpoint string

// writeOutpoints writes the number of outpoints as a varint, followed by the
// outpoints. A nil slice is written as a count of -1.
func writeOutpoints(w *util.Writer, outpoints []transaction.Outpoint) {
	if outpoints == nil {
		w.WriteNegativeOne()
		return
	}

	w.WriteVarInt(uint64(len(outpoints)))
	for _, outpoint := range outpoints {
		w.WriteBytes(encodeOutpoint(&outpoint))
	}
}

// readOutpoints reads a slice of outpoints written by writeOutpoints
func readOutpoints(r *util.Reader) ([]transaction.Outpoint, error) {
	count, err := r.ReadVarIntCount()
	if err != nil {
		return nil, err
	}
	if util.IsNegativeOne(count) {
		return nil, nil
	}

	outpoints := make([]transaction.Outpoint, 0)
	for i := uint64(0); i < count; i++ {
		outpoint, err := decodeOutpoint(r)
		if err != nil {
			return nil, err
		}
		outpoints = append(outpoints, *outpoint)
	}
	return outpoints, nil
}

// decodeOutpoint converts binary outpoint data to Outpoint object
func decodeOutpoint(reader *util.Reader) (*transaction.Outpoint, error) {
	txidBytes, err := reader.ReadBytesReverse(32)
	if err != nil {
		return nil, fmt.Errorf("failed to read txid: %w", err)
	}
	outputIndex, err := reader.ReadVarInt32()
	if err != nil {
		return nil, fmt.Errorf("failed to read output index: %w", err)
	}

	// Create revocation outpoint
	return &transaction.Outpoint{
		Txid:  chainhash.Hash(txidBytes),
		Index: outputIndex,
	}, nil
}

const (
	counterPartyTypeUninitializedCode uint8 = 0
	counterPartyTypeSelfCode          uint8 = 11
	counterPartyTypeAnyoneCode        uint8 = 12
)

// encodeCounterparty writes counterparty in the same format as TypeScript version
func encodeCounterparty(w *util.Writer, counterparty wallet.Counterparty) error {
	switch counterparty.Type {
	case wallet.CounterpartyUninitialized:
		w.WriteByteValue(counterPartyTypeUninitializedCode)
	case wallet.CounterpartyTypeSelf:
		w.WriteByteValue(counterPartyTypeSelfCode)
	case wallet.CounterpartyTypeAnyone:
		w.WriteByteValue(counterPartyTypeAnyoneCode)
	case wallet.CounterpartyTypeOther:
		if counterparty.Counterparty == nil {
			return errors.New("counterparty is nil for type other")
		}
		w.WriteBytes(counterparty.Counterparty.ToDER())
	default:
		return fmt.Errorf("unknown counterparty type: %v", counterparty.Type)
	}
	return nil
}

// decodeCounterparty reads counterparty in the same format as TypeScript version
func decodeCounterparty(r *util.ReaderHoldError) (wallet.Counterparty, error) {
	counterparty := wallet.Counterparty{}
	counterpartyFlag := r.ReadByteValue()
	switch counterpartyFlag {
	case counterPartyTypeUninitializedCode:
		counterparty.Type = wallet.CounterpartyUninitialized
	case counterPartyTypeSelfCode:
		counterparty.Type = wallet.CounterpartyTypeSelf
	case counterPartyTypeAnyoneCode:
		counterparty.Type = wallet.CounterpartyTypeAnyone
	default:
		pubKey, err := ec.PublicKeyFromBytes(append([]byte{counterpartyFlag}, r.ReadBytes(32)...))
		if err != nil {
			return counterparty, fmt.Errorf("invalid counterparty bytes: %w", err)
		}
		counterparty.Type = wallet.CounterpartyTypeOther
		counterparty.Counterparty = pubKey
	}
	return counterparty, nil
}

// KeyRelatedParams contains protocol, key and privilege parameters
type KeyRelatedParams struct {
	ProtocolID       wallet.Protocol
	KeyID            string
	Counterparty     wallet.Counterparty
	Privileged       *bool
	PrivilegedReason string
}

// encodeProtocol serializes a Protocol to bytes matching the TypeScript format
func encodeProtocol(protocol wallet.Protocol) []byte {
	w := util.NewWriter()
	w.WriteByteValue(byte(protocol.SecurityLevel)) //nolint:gosec // G115 -- value is bounded by domain constraints
	w.WriteString(protocol.Protocol)
	return w.Buf
}

// decodeProtocol deserializes Protocol from bytes matching the TypeScript format
func decodeProtocol(r *util.ReaderHoldError) (wallet.Protocol, error) {
	protocol := wallet.Protocol{
		SecurityLevel: wallet.SecurityLevel(r.ReadByteValue()),
		Protocol:      r.ReadString(),
	}
	if r.Err != nil {
		return protocol, fmt.Errorf("error decoding protocol: %w", r.Err)
	}
	return protocol, nil
}

// encodePrivilegedParams serializes privileged flag and reason matching TypeScript format
func encodePrivilegedParams(privileged *bool, privilegedReason string) []byte {
	w := util.NewWriter()

	w.WriteOptionalBool(privileged)

	// Write privileged reason
	if privilegedReason != "" {
		w.WriteString(privilegedReason)
	} else {
		w.WriteNegativeOneByte()
	}

	return w.Buf
}

// decodePrivilegedParams deserializes privileged flag and reason matching TypeScript format
func decodePrivilegedParams(r *util.ReaderHoldError) (*bool, string) {
	// Read privileged flag
	privileged := r.ReadOptionalBool()

	// Read privileged reason
	b := r.ReadByteValue()
	// Technically if string length > MaxInt32 it will prefix with 0xFF which will get interpreted as NegativeOneByte
	// Since that would be an extremely long string (4 billion characters), this should be safe
	if b == util.NegativeOneByte {
		return privileged, ""
	}

	r.Reader.Pos-- // Move back one byte to read the string correctly
	privilegedReason := r.ReadString()

	return privileged, privilegedReason
}

// encodeKeyRelatedParams serializes protocol, key and privilege parameters
func encodeKeyRelatedParams(params KeyRelatedParams) ([]byte, error) {
	w := util.NewWriter()

	// Write protocol ID (matches TypeScript format)
	w.WriteBytes(encodeProtocol(params.ProtocolID))

	// Write key ID
	w.WriteString(params.KeyID)

	// Write counterparty
	if err := encodeCounterparty(w, params.Counterparty); err != nil {
		return nil, err
	}

	// Write privileged params
	w.WriteBytes(encodePrivilegedParams(params.Privileged, params.PrivilegedReason))

	return w.Buf, nil
}

// decodeKeyRelatedParams deserializes protocol, key and privilege parameters
func decodeKeyRelatedParams(r *util.ReaderHoldError) (*KeyRelatedParams, error) {
	params := &KeyRelatedParams{}

	// Read protocol ID (matches TypeScript format)
	protocol, err := decodeProtocol(r)
	if err != nil {
		return nil, fmt.Errorf("error decoding protocol: %w", err)
	}
	params.ProtocolID = protocol

	// Read key ID
	params.KeyID = r.ReadString()

	// Read counterparty
	params.Counterparty, err = decodeCounterparty(r)
	if err != nil {
		return nil, fmt.Errorf("error decoding counterparty: %w", err)
	}

	// Read privileged params
	params.Privileged, params.PrivilegedReason = decodePrivilegedParams(r)

	if r.Err != nil {
		return nil, fmt.Errorf("error decoding key params: %w", r.Err)
	}

	return params, nil
}
