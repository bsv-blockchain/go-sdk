package transaction

import (
	"context"
	"encoding/binary"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/bsv-blockchain/go-sdk/chainhash"
	"github.com/bsv-blockchain/go-sdk/script"
)

func le32(v uint32) []byte {
	b := make([]byte, 4)
	binary.LittleEndian.PutUint32(b, v)
	return b
}

// simpleFundedChild builds a child transaction that spends a parent output, so
// NewBeefFromTransaction has an ancestry to walk.
func simpleFundedChild(t *testing.T) *Transaction {
	t.Helper()
	src := NewTransaction()
	src.AddOutput(&TransactionOutput{Satoshis: 1000, LockingScript: &script.Script{}})
	child := NewTransaction()
	child.AddInputFromTx(src, 0, nil)
	child.AddOutput(&TransactionOutput{Satoshis: 900, LockingScript: &script.Script{}})
	return child
}

func TestBeefBumpRootError(t *testing.T) {
	t.Parallel()
	b := NewBeef()
	_, err := b.bumpRoot(brokenTwoLevelPath(1, mpHashA(t)))
	require.Error(t, err)
}

func TestBeefBumpProvesGuards(t *testing.T) {
	t.Parallel()
	b := NewBeef()
	assert.False(t, b.bumpProves(singleLeafPath(1, mpHashA(t)), nil))
	assert.False(t, b.bumpProves(&MerklePath{BlockHeight: 1}, mpHashA(t)))
}

func TestNewBeefFromBytesErrors(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name string
		data []byte
	}{
		{name: "atomic-too-short", data: append(le32(ATOMIC_BEEF), make([]byte, 10)...)},
		{name: "bad-version-read", data: []byte{0x00, 0x00}},
		{name: "v1-bumps-eof", data: le32(BEEF_V1)},
		{name: "v1-transactions-eof", data: append(le32(BEEF_V1), 0x00)},
		{name: "v2-bumps-eof", data: le32(BEEF_V2)},
		{name: "bumps-count-overflow", data: append(le32(BEEF_V2), 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF)},
		{name: "bump-parse-error", data: append(le32(BEEF_V2), 0x01, 0x00, 0x01)},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			_, err := NewBeefFromBytes(tc.data)
			require.Error(t, err)
		})
	}
}

func TestNewBeefFromBytesAtomicRoundTrip(t *testing.T) {
	t.Parallel()
	child := simpleFundedChild(t)
	b, err := NewBeefFromTransaction(child)
	require.NoError(t, err)

	atomic, err := b.AtomicBytes(child.TxID())
	require.NoError(t, err)

	parsed, err := NewBeefFromBytes(atomic)
	require.NoError(t, err)
	require.NotNil(t, parsed.FindTransaction(child.TxID().String()))
}

func TestNewBeefFromAtomicBytesBodyInvalid(t *testing.T) {
	t.Parallel()
	data := append(le32(ATOMIC_BEEF), make([]byte, 32)...)
	data = append(data, 0x00, 0x00) // body too short for readVersion
	_, _, err := NewBeefFromAtomicBytes(data)
	require.Error(t, err)
}

func TestParseBeefErrors(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name string
		data []byte
	}{
		{name: "atomic-too-short", data: append(le32(ATOMIC_BEEF), make([]byte, 10)...)},
		{name: "atomic-body-invalid", data: append(append(le32(ATOMIC_BEEF), make([]byte, 32)...), 0x00, 0x00)},
		{name: "v1-transaction-invalid", data: le32(BEEF_V1)},
		{name: "v2-invalid", data: le32(BEEF_V2)},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			_, _, _, err := ParseBeef(tc.data)
			require.Error(t, err)
		})
	}
}

func TestNewBeefFromTransactionErrors(t *testing.T) {
	t.Parallel()

	t.Run("nil", func(t *testing.T) {
		t.Parallel()
		_, err := NewBeefFromTransaction(nil)
		require.Error(t, err)
	})

	t.Run("missing-ancestor", func(t *testing.T) {
		t.Parallel()
		tx := NewTransaction()
		tx.AddInput(&TransactionInput{SourceTXID: &chainhash.Hash{}, SequenceNumber: DefaultSequenceNumber})
		tx.AddOutput(&TransactionOutput{Satoshis: 1, LockingScript: &script.Script{}})
		_, err := NewBeefFromTransaction(tx)
		require.Error(t, err)
	})
}

func TestCollectAncestorsGrandparentMissing(t *testing.T) {
	t.Parallel()
	// b spends a missing grandparent; a spends b. Collecting a's ancestry must
	// surface the recursive failure.
	b := NewTransaction()
	b.AddInput(&TransactionInput{SourceTXID: &chainhash.Hash{}, SequenceNumber: DefaultSequenceNumber})
	b.AddOutput(&TransactionOutput{Satoshis: 500, LockingScript: &script.Script{}})

	a := NewTransaction()
	a.AddInputFromTx(b, 0, nil)
	a.AddOutput(&TransactionOutput{Satoshis: 400, LockingScript: &script.Script{}})

	_, err := NewBeefFromTransaction(a)
	require.Error(t, err)
}

func TestReadBUMPsAndTransactionsErrors(t *testing.T) {
	t.Parallel()
	// Valid empty-BUMP prefix, then malformed transaction section.
	tests := []struct {
		name string
		data []byte
	}{
		{name: "tx-read-error", data: buildV1(0x00, []byte{0x01, 0x01, 0x00, 0x00, 0x00, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF})},
		{name: "hasbump-eof", data: buildV1(0x00, append([]byte{0x01}, minimalTxBytes()...))},
		{name: "pathindex-eof", data: buildV1(0x00, append(append([]byte{0x01}, minimalTxBytes()...), 0x01))},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			_, err := NewBeefFromBytes(tc.data)
			require.Error(t, err)
		})
	}
}

// buildV1 assembles a BEEF v1 byte stream: version, a bump count byte, and a raw
// transaction section.
func buildV1(bumpCount byte, txSection []byte) []byte {
	out := le32(BEEF_V1)
	out = append(out, bumpCount)
	return append(out, txSection...)
}

func minimalTxBytes() []byte {
	tx := NewTransaction()
	return tx.Bytes()
}

func TestBeefFindHelpersInvalidInput(t *testing.T) {
	t.Parallel()
	b := NewBeef()
	assert.Nil(t, b.FindBumpByHash(nil))
	assert.Nil(t, b.FindBump("zz"))
	assert.Nil(t, b.FindTransaction("zz"))
	assert.Nil(t, b.FindTransactionForSigning("zz"))
	assert.Nil(t, b.FindTransactionForSigningByHash(mpHashA(t)))
	assert.Nil(t, b.FindAtomicTransaction("zz"))
	assert.Nil(t, b.FindAtomicTransactionByHash(mpHashA(t)))
}

func TestFindTransactionForSigningLinksSource(t *testing.T) {
	t.Parallel()
	src := NewTransaction()
	src.AddOutput(&TransactionOutput{Satoshis: 1000, LockingScript: &script.Script{}})
	child := NewTransaction()
	child.AddInput(&TransactionInput{SourceTXID: src.TxID(), SourceTxOutIndex: 0, SequenceNumber: DefaultSequenceNumber})
	child.AddOutput(&TransactionOutput{Satoshis: 900, LockingScript: &script.Script{}})

	b := NewBeef()
	b.Transactions[*src.TxID()] = &BeefTx{DataFormat: RawTx, Transaction: src}
	b.Transactions[*child.TxID()] = &BeefTx{DataFormat: RawTx, Transaction: child}

	got := b.FindTransactionForSigningByHash(child.TxID())
	require.NotNil(t, got)
	require.NotNil(t, child.Inputs[0].SourceTransaction)
}

func TestFindAtomicTransactionLinksSources(t *testing.T) {
	t.Parallel()
	src := NewTransaction()
	src.AddOutput(&TransactionOutput{Satoshis: 1000, LockingScript: &script.Script{}})

	missing := mpHashB(t)
	child := NewTransaction()
	child.AddInput(&TransactionInput{SourceTXID: src.TxID(), SourceTxOutIndex: 0, SequenceNumber: DefaultSequenceNumber})
	child.AddInput(&TransactionInput{SourceTXID: missing, SourceTxOutIndex: 0, SequenceNumber: DefaultSequenceNumber})
	child.AddOutput(&TransactionOutput{Satoshis: 900, LockingScript: &script.Script{}})

	b := NewBeef()
	b.Transactions[*src.TxID()] = &BeefTx{DataFormat: RawTx, Transaction: src}
	b.Transactions[*child.TxID()] = &BeefTx{DataFormat: RawTx, Transaction: child}

	got := b.FindAtomicTransactionByHash(child.TxID())
	require.NotNil(t, got)
	require.NotNil(t, child.Inputs[0].SourceTransaction)
}

func TestMergeBumpBranches(t *testing.T) {
	t.Parallel()
	a := mpHashA(t)
	b := mpHashB(t)

	t.Run("same-pointer", func(t *testing.T) {
		t.Parallel()
		bf := NewBeef()
		bump := singleLeafPath(5, a)
		first, err := bf.MergeBump(bump)
		require.NoError(t, err)
		second, err := bf.MergeBump(bump)
		require.NoError(t, err)
		assert.Equal(t, first, second)
	})

	t.Run("incoming-root-error", func(t *testing.T) {
		t.Parallel()
		bf := NewBeef()
		_, err := bf.MergeBump(singleLeafPath(5, a))
		require.NoError(t, err)
		idx, err := bf.MergeBump(brokenTwoLevelPath(5, a))
		require.Error(t, err)
		assert.Equal(t, -1, idx)
	})

	t.Run("existing-root-error", func(t *testing.T) {
		t.Parallel()
		bf := NewBeef()
		_, err := bf.MergeBump(brokenTwoLevelPath(5, a))
		require.NoError(t, err)
		idx, err := bf.MergeBump(singleLeafPath(5, b))
		require.Error(t, err)
		assert.Equal(t, -1, idx)
	})
}

func TestMakeTxidOnlyBranches(t *testing.T) {
	t.Parallel()
	assert.Nil(t, NewBeef().MakeTxidOnly(nil))
	assert.Nil(t, NewBeef().MakeTxidOnly(mpHashA(t)))

	child := simpleFundedChild(t)
	b, err := NewBeefFromTransaction(child)
	require.NoError(t, err)
	txid := child.TxID()

	first := b.MakeTxidOnly(txid)
	require.NotNil(t, first)
	assert.Equal(t, TxIDOnly, first.DataFormat)
	// Calling again returns the already-converted entry.
	second := b.MakeTxidOnly(txid)
	assert.Equal(t, first, second)
}

func TestMergeRawTxErrors(t *testing.T) {
	t.Parallel()
	b := NewBeef()

	_, err := b.MergeRawTx([]byte{0x01, 0x02}, nil)
	require.Error(t, err)

	badIndex := 99
	_, err = b.MergeRawTx(minimalTxBytes(), &badIndex)
	require.Error(t, err)
}

func TestMergeNilInputs(t *testing.T) {
	t.Parallel()
	b := NewBeef()
	assert.Nil(t, b.MergeTxidOnly(nil))

	_, err := b.MergeBeefTx(nil)
	require.Error(t, err)
	_, err = b.MergeBeefTx(&BeefTx{DataFormat: RawTx})
	require.Error(t, err)
	_, err = b.MergeBeefTxWithTxid(mpHashA(t), nil)
	require.Error(t, err)
}

// TestMergeBeefBytesRejectsLoneLeafOverwrite refuses a one-leaf BUMP whose
// hash is the block root. That proof parses and its root matches the victim's,
// but merging it would overwrite the real txid at offset 0.
func TestMergeBeefBytesRejectsLoneLeafOverwrite(t *testing.T) {
	t.Parallel()
	tx := NewTransaction()
	tx.AddOutput(&TransactionOutput{Satoshis: 1, LockingScript: &script.Script{}})
	txid := tx.TxID()
	sibling := mpHashB(t)
	root := MerkleTreeParent(txid, sibling)
	flag := true
	victimPath := &MerklePath{
		BlockHeight: 900,
		Path: [][]*PathElement{{
			{Offset: 0, Hash: txid, Txid: &flag},
			{Offset: 1, Hash: sibling},
		}},
	}
	tx.MerklePath = victimPath
	victim := NewBeef()
	victim.BUMPs = []*MerklePath{victimPath}
	victim.Transactions[*txid] = &BeefTx{
		DataFormat:  RawTxAndBumpIndex,
		Transaction: tx,
		BumpIndex:   0,
	}
	require.True(t, victim.IsValid(false))
	cached, err := victim.bumpRoot(victimPath)
	require.NoError(t, err)
	require.True(t, cached.Equal(*root))

	attacker := NewBeef()
	attacker.BUMPs = []*MerklePath{{
		BlockHeight: 900,
		Path:        [][]*PathElement{{{Offset: 0, Hash: root, Txid: &flag}}},
	}}
	require.True(t, attacker.IsValid(false))
	raw, err := attacker.Bytes()
	require.NoError(t, err)

	err = victim.MergeBeefBytes(raw)
	require.Error(t, err)
	require.True(t, victim.IsValid(false))
	require.True(t, victim.BUMPs[0].Path[0][0].Hash.Equal(*txid))
	require.Len(t, victim.BUMPs, 1)
	again, err := victim.bumpRoot(victimPath)
	require.NoError(t, err)
	require.True(t, again.Equal(*root))
}

// txReplacingLeaf4 builds an 8-leaf tree whose leaf 4 is tx's txid.
func txReplacingLeaf4(t *testing.T, satoshis uint64) (*Transaction, []*chainhash.Hash, eightLeafParents) {
	t.Helper()
	tx := NewTransaction()
	tx.AddOutput(&TransactionOutput{Satoshis: satoshis, LockingScript: &script.Script{}})
	leaves := make([]*chainhash.Hash, 8)
	for i := range leaves {
		leaves[i] = nthLeaf(t, byte(i+1))
	}
	leaves[4] = tx.TxID()
	return tx, leaves, eightLeafParentsOf(leaves)
}

func TestMergeBeefRejectsRepeatedLevel0Offset(t *testing.T) {
	t.Parallel()
	tx, leaves, p := txReplacingLeaf4(t, 9)
	txid := tx.TxID()
	flag := true
	// Offset 4 appears twice. ComputeRoot finds a txid by first match, so T proves.
	// The merge indexes level 0 last-wins, so it keeps the junk entry and drops T.
	repeated := &MerklePath{BlockHeight: 900, Path: [][]*PathElement{
		{{Offset: 4, Hash: txid, Txid: &flag}, {Offset: 4, Hash: nthLeaf(t, 66)}, {Offset: 5, Hash: leaves[5]}},
		{{Offset: 3, Hash: p.n67}},
		{{Offset: 0, Hash: p.n03}},
	}}
	tx.MerklePath = repeated
	first := NewBeef()
	first.BUMPs = []*MerklePath{repeated}
	first.Transactions[*txid] = &BeefTx{DataFormat: RawTxAndBumpIndex, Transaction: tx, BumpIndex: 0}
	raw, err := first.Bytes()
	require.NoError(t, err)

	// A genuine proof of leaf 0 from the same block.
	honest := NewBeef()
	honest.BUMPs = []*MerklePath{{BlockHeight: 900, Path: [][]*PathElement{
		{{Offset: 0, Hash: leaves[0], Txid: &flag}, {Offset: 1, Hash: leaves[1]}},
		{{Offset: 1, Hash: p.n23}},
		{{Offset: 1, Hash: p.n47}},
	}}}
	hraw, err := honest.Bytes()
	require.NoError(t, err)

	victim := NewBeef()
	if mergeErr := victim.MergeBeefBytes(raw); mergeErr != nil {
		return // refused at parse time, as @bsv/sdk does
	}
	require.True(t, victim.IsValid(false))
	err = victim.MergeBeefBytes(hraw)
	require.True(t, err != nil || victim.IsValid(false), "honest merge succeeded but the stored BUMP no longer contains T")
}

func TestMergeBumpWarmRefusesSingleLevelSelfPairLoss(t *testing.T) {
	t.Parallel()
	// 13-leaf block. A single-level path proves leaves 8-12 through ComputeRoot's
	// implicit self-pairing of the last unpaired node.
	leaves := make([]*chainhash.Hash, 13)
	for i := range leaves {
		leaves[i] = nthLeaf(t, byte(i+1))
	}
	tree := merkleTreeLevels(leaves)
	root := tree[len(tree)-1][0]
	flag := true
	singleLevel := func(flag0 bool) *MerklePath {
		lvl := make([]*PathElement, 0, len(leaves))
		for i, h := range leaves {
			el := &PathElement{Offset: uint64(i), Hash: h}
			if i == 0 && flag0 {
				el.Txid = &flag
			}
			lvl = append(lvl, el)
		}
		return &MerklePath{BlockHeight: 900, Path: [][]*PathElement{lvl}}
	}
	prove0 := &MerklePath{BlockHeight: 900, Path: [][]*PathElement{
		{{Offset: 0, Hash: leaves[0], Txid: &flag}, {Offset: 1, Hash: leaves[1]}},
		{{Offset: 1, Hash: tree[1][1]}},
		{{Offset: 1, Hash: tree[2][1]}},
		{{Offset: 1, Hash: tree[3][1]}},
	}}

	b := NewBeef()
	_, err := b.MergeBump(singleLevel(false))
	require.NoError(t, err)
	_, err = b.MergeBump(singleLevel(true)) // only adds a txid flag
	require.NoError(t, err)

	_, err = b.MergeBump(prove0)
	got, rerr := b.BUMPs[0].ComputeRoot(leaves[8])
	require.True(t, err != nil || (rerr == nil && got.Equal(*root)), "merge accepted but leaf 8 no longer proves")
}

func TestMergeBumpWarmProtectsLeafThatStartedProving(t *testing.T) {
	t.Parallel()
	leaves, root, _, _ := eightLeafProofs(t)
	p := eightLeafParentsOf(leaves)
	flag := true
	b := NewBeef()
	_, err := b.MergeBump(&MerklePath{BlockHeight: 900, Path: [][]*PathElement{
		{{Offset: 0, Hash: leaves[0], Txid: &flag}, {Offset: 1, Hash: leaves[1]}, {Offset: 4, Hash: leaves[4]}, {Offset: 6, Hash: leaves[6]}, {Offset: 7, Hash: leaves[7]}},
		{{Offset: 1, Hash: p.n23}},
		{{Offset: 1, Hash: p.n47}},
	}})
	require.NoError(t, err)
	// A genuine proof of leaf 4 supplies leaf 5, so leaves 6 and 7 start proving.
	_, err = b.MergeBump(&MerklePath{BlockHeight: 900, Path: [][]*PathElement{
		{{Offset: 4, Hash: leaves[4]}, {Offset: 5, Hash: leaves[5]}},
		{{Offset: 3, Hash: p.n67}},
		{{Offset: 0, Hash: p.n03}},
	}})
	require.NoError(t, err)
	got, err := b.BUMPs[0].ComputeRoot(leaves[6])
	require.NoError(t, err)
	require.True(t, got.Equal(*root))

	// A genuine proof of leaf 0 plus an unflagged copy of leaf 6 at offset 2.
	_, err = b.MergeBump(&MerklePath{BlockHeight: 900, Path: [][]*PathElement{
		{{Offset: 0, Hash: leaves[0], Txid: &flag}, {Offset: 1, Hash: leaves[1]}, {Offset: 2, Hash: leaves[6]}},
		{{Offset: 1, Hash: p.n23}},
		{{Offset: 1, Hash: p.n47}},
	}})
	got, rerr := b.BUMPs[0].ComputeRoot(leaves[6])
	require.True(t, err != nil || (rerr == nil && got.Equal(*root)), "merge accepted but leaf 6 no longer proves")
}

func TestMergeBumpAfterDirectCombineOnStoredProof(t *testing.T) {
	t.Parallel()
	leaves, root, _, _ := eightLeafProofs(t)
	p := eightLeafParentsOf(leaves)
	flag := true
	prove4 := func(flagged bool) *MerklePath {
		el := &PathElement{Offset: 4, Hash: leaves[4]}
		if flagged {
			el.Txid = &flag
		}
		return &MerklePath{BlockHeight: 900, Path: [][]*PathElement{
			{el, {Offset: 5, Hash: leaves[5]}}, {{Offset: 3, Hash: p.n67}}, {{Offset: 0, Hash: p.n03}},
		}}
	}
	b := NewBeef()
	_, err := b.MergeBump(prove4(false))
	require.NoError(t, err)
	_, err = b.MergeBump(prove4(true))
	require.NoError(t, err)
	// The stored proof is changed outside MergeBump, as tx.MerklePath.Combine would.
	require.NoError(t, b.BUMPs[0].Combine(&MerklePath{BlockHeight: 900, Path: [][]*PathElement{
		{{Offset: 6, Hash: leaves[6]}, {Offset: 7, Hash: leaves[7]}}, {{Offset: 2, Hash: p.n45}}, {{Offset: 0, Hash: p.n03}},
	}}))

	_, err = b.MergeBump(&MerklePath{BlockHeight: 900, Path: [][]*PathElement{
		{{Offset: 0, Hash: leaves[0], Txid: &flag}, {Offset: 1, Hash: leaves[1]}, {Offset: 2, Hash: leaves[6]}},
		{{Offset: 1, Hash: p.n23}},
		{{Offset: 1, Hash: p.n47}},
	}})
	got, rerr := b.BUMPs[0].ComputeRoot(leaves[6])
	require.True(t, err != nil || (rerr == nil && got.Equal(*root)), "merge accepted but leaf 6 no longer proves")
}

func TestMergeBeefBytesRejectsTxidCopiedToLowerOffset(t *testing.T) {
	t.Parallel()
	tx, leaves, p := txReplacingLeaf4(t, 7)
	txid := tx.TxID()
	flag := true
	victimPath := &MerklePath{BlockHeight: 900, Path: [][]*PathElement{
		{{Offset: 4, Hash: txid, Txid: &flag}, {Offset: 5, Hash: leaves[5]}},
		{{Offset: 3, Hash: p.n67}},
		{{Offset: 0, Hash: p.n03}},
	}}
	tx.MerklePath = victimPath
	victim := NewBeef()
	victim.BUMPs = []*MerklePath{victimPath}
	victim.Transactions[*txid] = &BeefTx{DataFormat: RawTxAndBumpIndex, Transaction: tx, BumpIndex: 0}
	require.True(t, victim.IsValid(false))

	// A genuine proof of leaf 0, plus an unflagged copy of the victim's txid at offset 2.
	attacker := NewBeef()
	attacker.BUMPs = []*MerklePath{{BlockHeight: 900, Path: [][]*PathElement{
		{{Offset: 0, Hash: leaves[0], Txid: &flag}, {Offset: 1, Hash: leaves[1]}, {Offset: 2, Hash: txid}},
		{{Offset: 1, Hash: p.n23}},
		{{Offset: 1, Hash: p.n47}},
	}}}
	require.True(t, attacker.IsValid(false))
	raw, err := attacker.Bytes()
	require.NoError(t, err)

	require.Error(t, victim.MergeBeefBytes(raw))
	require.True(t, victim.IsValid(false))
}

func TestMergeBeefWithBumps(t *testing.T) {
	t.Parallel()
	other := NewBeef()
	_, err := other.MergeBump(singleLeafPath(7, mpHashA(t)))
	require.NoError(t, err)

	b := NewBeef()
	require.NoError(t, b.MergeBeef(other))
	require.Len(t, b.BUMPs, 1)
}

func TestBeefVerifyInvalidGraph(t *testing.T) {
	t.Parallel()
	child := NewTransaction()
	child.AddInput(&TransactionInput{SourceTXID: mpHashA(t), SourceTxOutIndex: 0, SequenceNumber: DefaultSequenceNumber})
	child.AddOutput(&TransactionOutput{Satoshis: 1, LockingScript: &script.Script{}})

	b := NewBeef()
	b.Transactions[*child.TxID()] = &BeefTx{DataFormat: RawTx, Transaction: child}

	ok, err := b.Verify(context.Background(), &mockChainTracker{validResult: true}, false)
	require.NoError(t, err)
	assert.False(t, ok)
}

// provedBeef builds a valid single-transaction BEEF whose transaction is proven
// by a one-leaf merkle path, so verifyValid computes a real root.
func provedBeef(t *testing.T) *Beef {
	t.Helper()
	tx := NewTransaction()
	tx.AddOutput(&TransactionOutput{Satoshis: 1, LockingScript: &script.Script{}})
	txid := tx.TxID()
	truthy := true
	mp := &MerklePath{
		BlockHeight: 800000,
		Path:        [][]*PathElement{{{Offset: 0, Hash: txid, Txid: &truthy}}},
	}
	tx.MerklePath = mp
	b := NewBeef()
	b.BUMPs = []*MerklePath{mp}
	b.Transactions[*txid] = &BeefTx{DataFormat: RawTxAndBumpIndex, Transaction: tx, BumpIndex: 0}
	return b
}

func TestBeefVerifyProvenRootRejected(t *testing.T) {
	t.Parallel()
	b := provedBeef(t)
	ok, err := b.Verify(context.Background(), &mockChainTracker{validResult: false}, false)
	require.NoError(t, err)
	assert.False(t, ok)
}

func TestBeefVerifyProvenRootAccepted(t *testing.T) {
	t.Parallel()
	b := provedBeef(t)
	ok, err := b.Verify(context.Background(), &mockChainTracker{validResult: true}, false)
	require.NoError(t, err)
	assert.True(t, ok)
}

func TestBeefToLogStringWithProof(t *testing.T) {
	t.Parallel()
	b := provedBeef(t)
	log := b.ToLogString()
	assert.Contains(t, log, "BUMP")
	assert.Contains(t, log, "bumpIndex")
}

func TestValidateTransactionsNotValid(t *testing.T) {
	t.Parallel()
	tx := NewTransaction()
	tx.AddInput(&TransactionInput{SourceTXID: mpHashA(t), SourceTxOutIndex: 0, SequenceNumber: DefaultSequenceNumber})
	tx.AddOutput(&TransactionOutput{Satoshis: 1, LockingScript: &script.Script{}})

	b := NewBeef()
	// Invalid bump index and an input to an unproven txid-only source.
	b.Transactions[*tx.TxID()] = &BeefTx{DataFormat: RawTxAndBumpIndex, Transaction: tx, BumpIndex: 99}
	b.Transactions[*mpHashA(t)] = &BeefTx{DataFormat: TxIDOnly, KnownTxID: mpHashA(t)}

	result := b.ValidateTransactions()
	require.NotNil(t, result)
	assert.NotEmpty(t, result.NotValid)
}

func TestBeefBytesSerializationErrors(t *testing.T) {
	t.Parallel()

	t.Run("txidonly-nil-known", func(t *testing.T) {
		t.Parallel()
		b := NewBeef()
		b.Transactions[chainhash.Hash{}] = &BeefTx{DataFormat: TxIDOnly, KnownTxID: nil}
		_, err := b.Bytes()
		require.Error(t, err)
	})

	t.Run("rawtx-nil-transaction", func(t *testing.T) {
		t.Parallel()
		b := NewBeef()
		b.Transactions[chainhash.Hash{}] = &BeefTx{DataFormat: RawTx, Transaction: nil}
		_, err := b.Bytes()
		require.Error(t, err)
	})
}

func TestBeefTxidOnlyConversion(t *testing.T) {
	t.Parallel()
	child := simpleFundedChild(t)
	b, err := NewBeefFromTransaction(child)
	require.NoError(t, err)
	// Add an explicit TxIDOnly entry too.
	b.Transactions[*mpHashA(t)] = &BeefTx{DataFormat: TxIDOnly, KnownTxID: mpHashA(t)}

	c, err := b.TxidOnly()
	require.NoError(t, err)
	for _, tx := range c.Transactions {
		assert.Equal(t, TxIDOnly, tx.DataFormat)
		require.NotNil(t, tx.KnownTxID)
	}
}

func TestMergeWouldNotChange(t *testing.T) {
	t.Parallel()
	b := NewBeef()
	existing := &BeefTx{DataFormat: RawTx, Transaction: NewTransaction()}

	// Input carrying a source transaction but no SourceTXID to reason about.
	nilSourceID := NewTransaction()
	nilSourceID.AddInput(&TransactionInput{SourceTransaction: NewTransaction(), SequenceNumber: DefaultSequenceNumber})
	assert.False(t, b.mergeWouldNotChange(existing.Transaction.TxID(), existing, nilSourceID))

	// Input whose source is not present in the beef as a raw transaction.
	unknownSource := NewTransaction()
	unknownSource.AddInput(&TransactionInput{
		SourceTXID:        mpHashA(t),
		SourceTransaction: NewTransaction(),
		SequenceNumber:    DefaultSequenceNumber,
	})
	assert.False(t, b.mergeWouldNotChange(existing.Transaction.TxID(), existing, unknownSource))
}

func TestTrimUnreferencedBumpsEmpty(t *testing.T) {
	t.Parallel()
	b := NewBeef()
	// No bumps -> trimming is a no-op early return.
	b.TrimknownTxIDs(nil)
	assert.Empty(t, b.BUMPs)
}

func TestTrimUnreferencedBumpsMixedFormats(t *testing.T) {
	t.Parallel()
	rawTx := NewTransaction()
	rawTx.AddOutput(&TransactionOutput{Satoshis: 1, LockingScript: &script.Script{}})
	rawTxID := rawTx.TxID()
	known := mpHashA(t)
	truthy := true

	bump0 := &MerklePath{BlockHeight: 1, Path: [][]*PathElement{{{Offset: 0, Hash: rawTxID, Txid: &truthy}}}}
	bump1 := &MerklePath{BlockHeight: 2, Path: [][]*PathElement{{{Offset: 0, Hash: known, Txid: &truthy}}}}
	bump2 := &MerklePath{BlockHeight: 3, Path: [][]*PathElement{{{Offset: 0, Hash: mpHashB(t), Txid: &truthy}}}}

	b := NewBeef()
	b.BUMPs = []*MerklePath{bump0, bump1, bump2}
	b.Transactions[*rawTxID] = &BeefTx{DataFormat: RawTx, Transaction: rawTx}
	b.Transactions[*known] = &BeefTx{DataFormat: TxIDOnly, KnownTxID: known}

	// Nothing is deleted (empty known-list), but bump2 is referenced by no
	// remaining transaction and is trimmed.
	b.TrimknownTxIDs(nil)
	assert.Len(t, b.BUMPs, 2)
}

func TestTrimUnreferencedBumps(t *testing.T) {
	t.Parallel()
	tx := NewTransaction()
	tx.AddOutput(&TransactionOutput{Satoshis: 1, LockingScript: &script.Script{}})
	txid := tx.TxID()
	truthy := true

	mp0 := &MerklePath{BlockHeight: 1, Path: [][]*PathElement{{{Offset: 0, Hash: txid, Txid: &truthy}}}}
	known := mpHashB(t)
	mp1 := &MerklePath{BlockHeight: 2, Path: [][]*PathElement{{{Offset: 0, Hash: known, Txid: &truthy}}}}

	b := NewBeef()
	b.BUMPs = []*MerklePath{mp0, mp1}
	b.Transactions[*txid] = &BeefTx{DataFormat: RawTxAndBumpIndex, Transaction: tx, BumpIndex: 0}
	b.Transactions[*known] = &BeefTx{DataFormat: TxIDOnly, KnownTxID: known}

	b.TrimknownTxIDs([]string{known.String()})

	// The txid-only entry and its now-unreferenced bump are trimmed.
	assert.Len(t, b.BUMPs, 1)
	_, stillThere := b.Transactions[*known]
	assert.False(t, stillThere)
}

// TestMergeBeefUnreadNodeDoesNotBlockHonestProof stores a proof carrying a
// junk interior node that none of its own proving leaves reads. A later honest
// proof that supplies the real node at that position must still merge.
func TestMergeBeefUnreadNodeDoesNotBlockHonestProof(t *testing.T) {
	t.Parallel()
	tx, leaves, p := txReplacingLeaf4(t, 7)
	txid := tx.TxID()
	flag := true
	root := MerkleTreeParent(p.n03, p.n47)
	prove0 := func(level1Extra ...*PathElement) *MerklePath {
		return &MerklePath{BlockHeight: 900, Path: [][]*PathElement{
			{{Offset: 0, Hash: leaves[0], Txid: &flag}, {Offset: 1, Hash: leaves[1]}},
			append([]*PathElement{{Offset: 1, Hash: p.n23}}, level1Extra...),
			{{Offset: 1, Hash: p.n47}},
		}}
	}

	victim := NewBeef()
	_, err := victim.MergeBump(prove0())
	require.NoError(t, err)

	// A genuine proof of leaf 0 plus junk at level 1 offset 3, which only leaves 4 and 5 read.
	attacker := NewBeef()
	attacker.BUMPs = []*MerklePath{prove0(&PathElement{Offset: 3, Hash: nthLeaf(t, 200)})}
	require.True(t, attacker.IsValid(false))
	raw, err := attacker.Bytes()
	require.NoError(t, err)
	_ = victim.MergeBeefBytes(raw) // accepting or refusing is fine; the honest merge below must work

	honestPath := &MerklePath{BlockHeight: 900, Path: [][]*PathElement{
		{{Offset: 4, Hash: txid, Txid: &flag}, {Offset: 5, Hash: leaves[5]}},
		{{Offset: 3, Hash: p.n67}},
		{{Offset: 0, Hash: p.n03}},
	}}
	tx.MerklePath = honestPath
	honest := NewBeef()
	honest.BUMPs = []*MerklePath{honestPath}
	honest.Transactions[*txid] = &BeefTx{DataFormat: RawTxAndBumpIndex, Transaction: tx, BumpIndex: 0}
	hraw, err := honest.Bytes()
	require.NoError(t, err)

	require.NoError(t, victim.MergeBeefBytes(hraw))
	require.True(t, victim.IsValid(false))
	got, err := victim.BUMPs[0].ComputeRoot(txid)
	require.NoError(t, err)
	require.True(t, got.Equal(*root))
}

// TestMergeBumpUnreadLeafDoesNotBlockHonestProof stores a proof carrying an
// unflagged junk leaf that no proving climb reads. A later honest proof of the
// junk leaf's sibling must still merge, and every proven leaf must still prove.
func TestMergeBumpUnreadLeafDoesNotBlockHonestProof(t *testing.T) {
	t.Parallel()
	leaves, root, prove4, prove0 := eightLeafProofs(t)
	p := eightLeafParentsOf(leaves)
	flag := true
	b := NewBeef()
	// Stored first: a genuine proof of leaf 0 plus an unflagged junk leaf at offset 7.
	prove0.Path[0] = append(prove0.Path[0], &PathElement{Offset: 7, Hash: nthLeaf(t, 201)})
	_, err := b.MergeBump(prove0)
	require.NoError(t, err)
	_, err = b.MergeBump(prove4)
	require.NoError(t, err)

	prove6 := &MerklePath{BlockHeight: 900, Path: [][]*PathElement{
		{{Offset: 6, Hash: leaves[6], Txid: &flag}, {Offset: 7, Hash: leaves[7]}},
		{{Offset: 2, Hash: p.n45}},
		{{Offset: 0, Hash: p.n03}},
	}}
	_, err = b.MergeBump(prove6)
	require.NoError(t, err)
	for _, i := range []int{0, 1, 4, 5, 6, 7} {
		got, err := b.BUMPs[0].ComputeRoot(leaves[i])
		require.NoError(t, err, "leaf %d", i)
		require.True(t, got.Equal(*root), "leaf %d", i)
	}
}

// TestMergeBumpUnreadParentDoesNotBlockHonestChildren stores a proof carrying a
// junk interior node that no proving climb reads. A later honest proof that
// supplies both of that node's children must still merge, and the junk node
// must give way to them.
func TestMergeBumpUnreadParentDoesNotBlockHonestChildren(t *testing.T) {
	t.Parallel()
	leaves, root, _, prove0 := eightLeafProofs(t)
	p := eightLeafParentsOf(leaves)
	flag := true
	b := NewBeef()
	// Stored first: a genuine proof of leaf 0 plus junk at level 1 offset 3,
	// the parent of leaves 6 and 7, which only leaves 4 to 7 read.
	prove0.Path[1] = append(prove0.Path[1], &PathElement{Offset: 3, Hash: nthLeaf(t, 202)})
	_, err := b.MergeBump(prove0)
	require.NoError(t, err)

	prove6 := &MerklePath{BlockHeight: 900, Path: [][]*PathElement{
		{{Offset: 6, Hash: leaves[6], Txid: &flag}, {Offset: 7, Hash: leaves[7]}},
		{{Offset: 2, Hash: p.n45}},
		{{Offset: 0, Hash: p.n03}},
	}}
	_, err = b.MergeBump(prove6)
	require.NoError(t, err)
	for _, i := range []int{0, 1, 6, 7} {
		got, err := b.BUMPs[0].ComputeRoot(leaves[i])
		require.NoError(t, err, "leaf %d", i)
		require.True(t, got.Equal(*root), "leaf %d", i)
	}
	require.Nil(t, b.BUMPs[0].FindLeafByOffset(1, 3), "the junk parent of leaves 6 and 7 must be dropped")
}
