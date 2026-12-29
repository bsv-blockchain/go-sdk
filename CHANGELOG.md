# CHANGELOG

All notable changes to this project will be documented in this file. The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.0.0/), and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## Table of Contents

- [Unreleased](#unreleased)
- [1.2.22 - 2026-04-21](#1222---2026-04-21)
- [1.2.21 - 2026-04-03](#1221---2026-04-03)
- [1.2.20 - 2026-03-26](#1220---2026-03-26)
- [1.2.19 - 2026-03-11](#1219---2026-03-11)
- [1.2.18 - 2026-02-12](#1218---2026-02-12)
- [1.2.17 - 2026-02-06](#1217---2026-02-06)
- [1.2.16 - 2026-01-29](#1216---2026-01-29)
- [1.2.15 - 2026-01-27](#1215---2026-01-27)
- [1.2.14 - 2025-12-19](#1214---2025-12-19)
- [1.2.13 - 2025-12-05](#1213---2025-12-05)
- [1.2.12 - 2025-11-12](#1212---2025-11-12)
- [1.2.11 - 2025-10-27](#1211---2025-10-27)
- [1.2.10 - 2025-09-16](#1210---2025-09-16)
- [1.2.9 - 2025-09-07](#129---2025-09-07)
- [1.2.8 - 2025-08-07](#128---2025-08-07)
- [1.2.7 - 2025-08-05](#127---2025-08-05)
- [1.2.6 - 2025-07-21](#126---2025-07-21)
- [1.2.5 - 2025-07-16](#125---2025-07-16)
- [1.2.4 - 2025-06-30](#124---2025-06-30)
- [1.2.3 - 2025-06-30](#123---2025-06-30)
- [1.2.2 - 2025-06-27](#122---2025-06-27)
- [1.2.1 - 2025-06-12](#121---2025-06-12)
- [1.2.0 - 2025-06-10](#120---2025-06-10)
- [1.1.27 - 2025-05-15](#1127---2025-05-15)
- [1.1.26 - 2025-05-14](#1126---2025-05-14)
- [1.1.25 - 2025-05-09](#1125---2025-05-09)
- [1.1.24 - 2025-04-24](#1124---2025-04-24)
- [1.1.23 - 2025-04-23](#1123---2025-04-23)
- [1.1.22 - 2025-03-14](#1122---2025-03-14)
- [1.1.21 - 2025-03-12](#1121---2025-03-12)
- [1.1.20 - 2025-03-05](#1120---2025-03-05)
- [1.1.19 - 2025-03-04](#1119---2025-03-04)
- [1.1.18 - 2025-01-28](#1118---2025-01-28)
- [1.1.17 - 2024-12-24](#1117---2024-12-24)
- [1.1.16 - 2024-12-01](#1116---2024-12-01)
- [1.1.15 - 2024-11-26](#1115---2024-11-26)
- [1.1.14 - 2024-11-01](#1114---2024-11-01)
- [1.1.13 - 2024-11-01](#1113---2024-11-01)
- [1.1.12 - 2024-10-31](#1112---2024-10-31)
- [1.1.11 - 2024-10-23](#1111---2024-10-23)
- [1.1.10 - 2024-10-20](#1110---2024-10-20)
- [1.1.9 - 2024-10-01](#119---2024-10-01)
- [1.1.8 - 2024-09-17](#118---2024-09-17)
- [1.1.7 - 2024-09-10](#117---2024-09-10)
- [1.1.6 - 2024-09-09](#116---2024-09-09)
- [1.1.5 - 2024-09-06](#115---2024-09-06)
- [1.1.4 - 2024-09-05](#114---2024-09-05)
- [1.1.3 - 2024-09-04](#113---2024-09-04)
- [1.1.2 - 2024-09-02](#112---2024-09-02)
- [1.1.1 - 2024-08-28](#111---2024-08-28)
- [1.1.0 - 2024-08-19](#110---2024-08-19)
- [1.0.0 - 2024-06-06](#100---2024-06-06)

## [Unreleased]

### Fixed
- `auth.Peer` rejects a general message, certificate request, certificate response or initial response whose signer is not the peer of the session its `YourNonce` names, with an error wrapping the new `ErrSessionPeerMismatch` (which `IsAuthError` recognizes). Handlers looked the session up by `YourNonce` but verified the signature against the sender's own `IdentityKey`, so anyone who learned a session nonce (it travels in clear as `x-bsv-auth-your-nonce`) could sign with their own key and have a message accepted on another identity's session, or send an initial response that rebound an established session to themselves and locked its peer out. A general message also needs the session to have a peer identity. The certificate messages and the initial response still pass for a session that has no peer identity yet: a handshake started without the peer's key is bound by its initial response, and the responder sends requested certificates before that. An initial response from an identity other than the one passed to `ToPeer` or `RequestCertificates` now fails the handshake instead of binding the session to the responder.
- `AuthFetch.Fetch` re-handshakes once when a server that already completed a BRC-31 handshake answers that session with HTTP 401, or with a session-not-found body, and no `x-bsv-auth-version` header. That is the reply a restarted auth server sends after dropping its in-memory sessions; the client was reusing the old `yourNonce` until the process restarted. Concurrent requests for the same base URL share one re-handshake: the leader drops that peer and the session that request sent on, and the others wait and then send on the session the leader built, so a late recovery cannot delete it. The request (including a POST) is retried a single time with a fresh `initialRequest`. A 502, 503, 504, 429, or other header-less reply is returned to the caller and is not resent. A host that never speaks BRC-31 still falls back to plain HTTP on `ErrHTTPServerFailedToAuthenticate`. A failure that persists after the new handshake is not retried again.
- `Protocol.MarshalJSON` and `Counterparty.MarshalJSON` use value receivers, so a non-addressable value encodes as BRC-100 JSON (`[securityLevel, name]`, and `"self"`, `"anyone"`, or a DER hex key) instead of the Go struct. `HTTPWalletJSON.GetPublicKey` was posting the struct shape and could not decode its own request. `registry.buildPushDropFields` marshals `ProtocolID` by value into a PushDrop field, so a protocol registry entry created from Go now stores `[level,"name"]`, which `deserializeWalletProtocol` and the TypeScript client can read. Entries already written in the struct shape still do not parse. (#447)
- `HTTPWalletJSON` (and any `json.Marshal` of these args) encodes wallet arguments as validating BRC-100 wallets accept them. `CreateActionArgs.inputBEEF` is written as an array of byte values instead of a base64 string. `InternalizeActionArgs.labels` and `ListOutputsArgs.tags`, `tagQueryMode` and `include` are left out when unset instead of sent as `null` or `""`. A `GetPublicKeyArgs` with `identityKey: true` leaves out `protocolID`, `keyID` and `counterparty`, whose zero values (`[0,""]` and `null`) such wallets refuse. Go readers still accept `inputBEEF` as either an array or a base64 string. (#459)
- An absent `sendWithResults` in the binary createAction and signAction results is written as VarInt `-1`, as in BRC-100 and the TypeScript SDK, and that marker is read back as nil. Earlier releases wrote it as `00`, which a TypeScript client reads as an empty list, and could not read the marker. A count of `00` is now read as an empty list, not nil, so check `len(SendWithResults) == 0` rather than nil when the wallet may run an earlier release. This changes the wire format: a client on an earlier go-sdk release cannot read a createAction or signAction result without `sendWithResults` from a wallet on this one (before v1.7.5 it panics, from v1.7.5 it returns an error), so upgrade clients first. (#409)
- `ec.ParsePubKey` (and so `PublicKeyFromBytes` and `PublicKeyFromString`) refuses a compressed public key whose X coordinate is not below the field prime, as it already did for an uncompressed key and as libsecp256k1 does. Before, X was read modulo p, so `02` followed by p+1, p+2 or p+3 parsed as the keys with X = 1, 2 and 3 and kept X >= p. No key anyone can hold is affected: an X in [p, 2^256) is within about 2^32 of p, so no honestly generated key has one.
- `serializer.SerializeCreateActionArgs` refuses a createAction input that omits `unlockingScript` and sets `unlockingScriptLength` outside the BRC-100 PositiveInteger range of 1 through 4294967295. The error is an invalid parameter that names `unlockingScriptLength`. A supplied unlocking script, and lengths of 1 through 4294967295, are unchanged. (#403)
- `noSendChange` in the binary createAction options and result is a VarInt count followed by the outpoints, as in BRC-100 and the TypeScript SDK. Earlier releases put a byte length in front of the count, so a Go peer and a TypeScript peer could not read each other's list. An absent list is still written as VarInt `-1`. An empty list is written as `00` and read back as an empty list, not nil. This changes the wire format: a peer on an earlier go-sdk release cannot exchange a present `noSendChange` with this one, so upgrade both sides together. (#408)
- `compat/bip32` `ExtendedKey.Child` no longer drops the leading zero byte of a derived private key. About one in 256 derived keys have one, and a hardened child of such a key was computed from a 31-byte key instead of `ser256(k)`, so it and all its descendants differed from BIP32 (test vector 4, `m/0H/1H`). Keys derived by earlier releases through such a parent are not the BIP32 keys, and no BIP32-compliant implementation reproduces them. To find and sweep funds sent to them, derive the original path step by step with the new deprecated `ExtendedKey.ChildNonStandard`, which reproduces the earlier derivation; `ExtendedKey.DeriveChildFromPathNonStandard(path)` does the same for a string path such as `"0'/1'"`, and `ExtendedKey.IsPathAffectedByLeadingZero(path...)` reports whether a path derives differently. Recovery has to start from an ancestor and use `ChildNonStandard` at every step, because calling it on a key obtained from `Child` does not reproduce the earlier keys. `ExtendedKey.HasLeadingZeroKey()` is true only for a key held in fewer than 32 bytes, which only `ChildNonStandard` produces; it is false for every key from `Child`, `NewMaster` or `NewKeyFromString`. The hardened branch of `Child` also right-aligns a private key shorter than 32 bytes (as `NewExtendedKey` allows) in the ser256 slot instead of left-aligning it.
- `script.DecodeScript` (and so `Script.Chunks`) now folds an `OP_RETURN` into a data chunk only at IF depth 0, as ts-stack's `Script.#parseChunks` does. After an `OP_ENDIF` with no `OP_IF` open the depth is below zero, and an `OP_RETURN` there was folded with the rest of the script as its data (`686a51` gave two chunks); it is now read as an opcode (three chunks). The node refuses such a script as unbalanced, so no verdict changes; code that reads the chunk list (data-carrier and template checks, field decoding) sees the reference's chunks.
- `storage.GetHashFromURL` returns the package's sentinel errors on every failure, so `errors.Is` tells them apart. A URL that does not decode to exactly 38 bytes returns an error wrapping `ErrInvalidURLLength` that gives the decoded size; before, it returned an ad-hoc "too short after decoding" error, even for a payload that was too long. A URL that is not valid Base58 returns an error wrapping the new `ErrInvalidBase58` and the decoder's error; before, the decoder's error was dropped. (#439)
- `storage.NormalizeURL` (and so `GetHashFromURL` and `IsValidURL`) removes a `uhrp:` scheme with or without `//`, and then a leading `//`, as the TypeScript SDK's `normalizeURL` does. `uhrp:<base58>` and `//<base58>` were refused before and are now accepted. `web+uhrp:` is handled the same way as `uhrp:`, so `web+uhrp:<base58>` is accepted as well as `web+uhrp://<base58>`. (#439)
- `Beef.MergeTransaction`, `Beef.MergeTransactionWithTxid` and `Beef.MergeRawTx` prove a transaction merged without a `MerklePath` by a BUMP the `Beef` already holds for its txid, as the TypeScript reference does: the entry is stored with that BUMP's index, the matching level-0 leaf gets the txid flag, and the transaction's `SourceTransaction`s are not merged. Before, it was stored as an unproven raw transaction and its linked sources were merged after it. This also applies when the transaction was first stored unproven and its BUMP merged later with `MergeBump`: merging it again attaches that BUMP. The BEEF written for such a merge changes to match the reference's. (#418)
- A certificate's valid high-S signature keeps its DER bytes instead of being rewritten to low S, as in the TypeScript reference. This covers `certificates.FromWalletCertificate`, `Certificate.ToBinary` and `CertificateFromBinary`, the JSON and binary wire encodings of `wallet.Certificate`, `ProveCertificateArgs` and `AcquireCertificateArgs`, and the certificate `identity.Client.PubliclyRevealAttributes` publishes. `Signature.Serialize` still returns low S, and low-S certificates encode as before. (#401)

### Changed
- `ProtoWallet.CreateHMAC` and `ProtoWallet.VerifyHMAC` key HMAC-SHA256 with the shared point's X coordinate as a minimal-length unsigned big-endian byte array (leading zero bytes omitted), the established TypeScript SDK convention specified by BRC-56 and BRC-100. Earlier go-sdk releases used the 32-byte zero-padded encoding, so for about one key in 256 tags now differ, and tags issued by those releases for such keys no longer verify.
- `Beef.MergeBump` now returns `(int, error)`. `MerklePath.Combine`, `Beef.MergeBeef`, `Beef.MergeBeefBytes`, `Beef.MergeTransaction`, `NewBeefFromTransaction`, `Transaction.BEEF`, and `Transaction.AtomicBEEF` refuse a merge they used to accept when the two proofs share a block but the result would no longer prove a level-0 leaf either proof already proved, or the leaf `ComputeRoot` would start from. A repeated offset in a level is also refused, at parse time and when merging a path built in memory. On failure the stored proof is left unchanged. Callers that use `MergeBump`'s index must handle the error; callers that ignore the result still compile.
- On the default (legacy) `listOutputs` binary encoding, `WalletWireProcessor` and `serializer.SerializeListOutputsResult` now return an error for a result that contains a non-spendable output, instead of silently encoding it as spendable (the legacy layout cannot carry spendability, and ts-stack refuses the same case). `Output.Spendable` defaults to `false` in Go, so a `wallet.Interface` implementation that returns outputs over the binary wire without setting it will now fail `listOutputs`; set `Spendable: true` on the outputs you return. On a connection that negotiated the spendable encoding, the call succeeds, but those outputs are reported as non-spendable.
- `bip39.NewSeed` and `bip39.NewSeedWithErrorChecking` (and `bip32.GenerateHDKeyFromMnemonic`, which calls `NewSeed`) now hash the mnemonic and the passphrase in UTF-8 NFKD, as BIP-39 requires. ASCII input is unchanged. A mnemonic or passphrase that NFKD changes, such as an accented passphrase typed in NFC or a full-width or Japanese passphrase, now derives a different seed than earlier releases, so a wallet created with an earlier release and such a passphrase opens as a different, empty wallet after upgrading. To rebuild that earlier seed and sweep the funds, hash the raw strings with `pbkdf2.Key([]byte(mnemonic), []byte("mnemonic"+passphrase), 2048, 64, sha512.New)` (`golang.org/x/crypto/pbkdf2` and `crypto/sha512`). `GetWordIndex`, `IsMnemonicValid` and `EntropyFromMnemonic` now accept words in any Unicode normalization and ideographic spaces (U+3000). (#422)
- `CreateSignatureResult.UnmarshalJSON` and the new `GetPublicKeyResult.UnmarshalJSON` return an error for an answer with no `signature` or no `publicKey`. Before, such an answer (`{}`, say) decoded without error into a signature with nil R and S or a nil public key, so `HTTPWalletJSON.CreateSignature` and `GetPublicKey` now fail where they used to return an empty result. (#459)
- `certificates.Certificate.ToBinary(true)` returns an error for a signature that does not parse. Before, it dropped the signature and returned the bytes of an unsigned certificate. (#401)

### Added
- `auth.Peer.ToPeerOnSession(ctx, message, sessionNonce)` sends a general message on exactly the authenticated session whose `SessionNonce` is given; it never handshakes and never falls back to an identity-key lookup. A server replying to a request should pass the request's `YourNonce`: `ToPeer` picks the identity's most recently updated session, so when one identity holds several sessions at once (the same wallet on two hosts) a reply could be signed on another of them and dropped by its caller with `session-not-found`. `ToPeer` is unchanged.
- The opt-in "spendable" `listOutputs` binary encoding (#381). `WalletWireTransceiver.ListOutputsSpendable` negotiates it on a connection, and the new `serializer.SerializeListOutputsArgsWithEncoding`, `DeserializeListOutputsArgsWithEncoding`, `SerializeListOutputsResultWithEncoding` and `DeserializeListOutputsResultWithEncoding` carry the per-output spendable flag. It mirrors ts-stack's negotiated encoding (a trailing `0x01` on the request, a leading `-1` acknowledgement and a per-output byte on the result); the default stays the legacy layout every deployed peer speaks, and the existing no-flag `SerializeListOutputsArgs` / `DeserializeListOutputsArgs` / `SerializeListOutputsResult` / `DeserializeListOutputsResult` are unchanged and source-compatible.

Fixes GHSA-rh54-8fpg-8wwf: `script/interpreter` and `spv.Verify` now agree with the bitcoin-sv node (commit `879fc8b42`) on script evaluation and on validating unmined transactions. Full detail is in the security advisory and pull request; this entry lists what callers need to know.

### Added
- `scriptflag.Genesis` / `scriptflag.Chronicle` spend-era flags and `scriptflag.ActivationHeights` (mainnet/testnet tables), with `BlockValidationFlags(coinHeight, spendHeight)` deriving the node's per-input flag word.
- `spv.ActivationHeightsProvider`, `spv.WithActivationHeights`, and `headers_client.WithActivationHeights`, so a chain tracker can report which network's script rules and coin eras `spv.Verify` should apply. A tracker that does not implement `ActivationHeightsProvider` is now taken to follow mainnet (previously every rule was active from the first block).
- `spv.MedianTimePastProvider`, an optional interface a chain tracker can implement so `spv.Verify` can resolve a non-final input under a time-based `nLockTime` against the chain tip's median time past instead of always rejecting it (see Changed).
- `interpreter.WithContext`, which stops `Engine.Execute` once a `context.Context` is done. As in the node it is checked before every opcode and inside the loops of `OP_CHECKMULTISIG`, `OP_LSHIFT` and `OP_RSHIFT`. `spv.Verify` passes its `ctx` to every script it runs; give it a deadline when verifying transactions from untrusted parties.
- `interpreter.WithGenesis`, `interpreter.WithChronicle` (spend-era options) and `interpreter.WithMaxStackMemory`.
- `interpreter.WithBeforeGenesis()` execution option.
- `Transaction.CalcInputSignatureHashWithForkIDEnabled`, which picks the BIP143 or legacy digest as the node does, from the engine's `SIGHASH_FORKID` flag as well as the signature's bits.
- New `spv` sentinel errors: `ErrNoInputs`, `ErrNoOutputs`, `ErrP2SHOutput`, `ErrUnminedCoinbase`, `ErrNullOutpoint`, `ErrDuplicateInput`, `ErrValueOutOfRange`, `ErrOutputsExceedInputs`, `ErrNonFinalTransaction`, `ErrPrematureCoinbaseSpend`, `ErrConfiscationTransaction`, `ErrPrematureConfiscationSpend`, `ErrSourceTransactionMismatch`.
- New `errs.ErrMustUseForkID`, `errs.ErrIllegalChronicle`, `errs.ErrBigInt`, `errs.ErrExecutionCancelled` (with `errs.NewCancelError`).
- `State.ScriptCodeStart` (distinguishes a codeseparator at parsed index 0 from none) and `State.StackMemory` (carries counted stack memory through `WithState`/`SetState`).

### Changed (Breaking)
- `Engine.Execute` now defaults to after-Chronicle rules when no UTXO epoch is specified. Previously the default was pre-Genesis. Chronicle has been active on BSV mainnet since April 2026. To verify spends of older UTXOs, pass `WithAfterGenesis()` (after-Genesis, pre-Chronicle) or the new `WithBeforeGenesis()` (pre-Genesis). `WithFlags(...)` still treats its flags as a complete node-style set, so a flag set without `UTXOAfterGenesis`/`UTXOAfterChronicle` still means pre-Genesis; `WithGenesis()`/`WithChronicle()` also name the epoch, so on their own they mean a pre-Genesis output.
- `spv.Verify` now checks every unmined transaction the way bitcoin-sv checks it when mining it: it also rejects one with no inputs or outputs, one that creates a pay-to-script-hash output, one spending an outpoint twice or the null outpoint, one whose amounts or their totals exceed 21,000,000 BSV or that pays more than it spends, one that is itself coinbase-shaped, one that **is not final**, one spending a coinbase output that **is not yet 100 blocks deep**, one that is a confiscation transaction (output 0 starting with `OP_FALSE OP_RETURN 'cftx'`; a node accepts one only from its whitelist, which SPV cannot see), and one spending a confiscation transaction's output that is not yet 1000 blocks deep. About finality and the two maturity rules:
  - They need the chain tracker's current height, so they are skipped for `spv.GullibleHeadersClient`, whose height is a placeholder: in `VerifyScripts` and in `Verify` given that client, directly or through `WithActivationHeights` (the pattern `docs/examples/verify_transaction` uses).
  - **A non-final input under a time-based `nLockTime` (>= 500,000,000) is rejected unless the chain tracker implements the new `spv.MedianTimePastProvider`**, even once the lock has long passed, since `spv.Verify` has no other way to learn that it has. Neither `chaintracker.WhatsOnChain` nor `headers_client.Client` implements it.
  - A pay-to-script-hash-shaped output whose source is not a proven-mined coinbase is now always treated as pre-Genesis, closing the advisory's bypass on the Extended-Format/Arcade path.
- `WithAfterGenesis`/`WithAfterChronicle`/`WithGenesis`/`WithChronicle` now imply `SIGHASH_FORKID`, and `Execute` with no flag option at all also enables it. As in the node, `SIGHASH_FORKID` implies strict encoding, so **a signature without `SIGHASH_FORKID` verified with no flag option now fails with `errs.ErrMustUseForkID`**; to verify a pre-UAHF spend, pass flags without `scriptflag.EnableSighashForkID`.
- A flag word passed through `WithFlags` is used exactly as given, as the node uses its own. **Without `scriptflag.EnableSighashForkID` every signature is checked against the legacy digest**, so an ordinary `SIGHASH_FORKID` spend verified with, say, `WithFlags(scriptflag.UTXOAfterGenesis)` now fails (with `errs.ErrIllegalForkID` if the word sets `VerifyStrictEncoding`). v1.6.0 chose the digest from the signature's bits alone.
- `Engine.Execute` reports a panic during execution as an `errs.ErrInternal` error instead of crashing the caller.
- `MaxScriptNumberLengthAfterChronicle` changed from 33,554,432 to 32,000,000 (exported constant value change).
- The exported zero-value `DefaultOpcodeParser` gained an unexported field: an unkeyed literal of it (`DefaultOpcodeParser{}` and keyed literals are unaffected) no longer compiles.
- `errs.Error` gained an exported `Cause` field (holding the `context.Context` error behind `errs.ErrExecutionCancelled`, via `errs.NewCancelError`): an unkeyed two-field literal such as `errs.Error{code, "description"}` no longer compiles; use a keyed literal or `errs.NewError`.
- A `State` resumed with `WithState`/`SetState` must carry at least an unlocking and a locking script; a hand-built `State` with fewer no longer resumes (`errs.ErrInvalidParams`). Resuming re-derives P2SH evaluation, the push-only rule and the flag checks from the `State`'s flags and scripts, and fails as a one-shot run would on an invalid combination.
- Stack memory is now accounted exactly as in the node's `LimitedStack` and limited to 100,000,000 bytes by default after Genesis (`interpreter.DefaultMaxStackMemory`, `WithMaxStackMemory` to change it; `WithMaxStackMemory(math.MaxInt64)` for consensus/block-validation parity).
- `OP_SUBSTR`, `OP_LEFT` and `OP_RIGHT` decode their numeric operands as bitcoin-sv 1.2.3 does (`6504a3aff`, via gobdk v1.3.1): **an operand of 10 or more bytes, or a 9-byte one that is out of int64 range, now fails with `errs.ErrNumberTooBig`**, and a 9-byte operand's final sign byte now applies. bitcoin-sv 1.2.2 dropped the final byte and folded the rest into an int64.
- `NewBeefFromAtomicBytes` now refuses an Atomic BEEF that carries a transaction outside the subject's dependency graph (BRC-95), with the error `atomic BEEF contains transaction <txid> outside the dependency graph of subject <txid>`. This refuses bytes that `@bsv/sdk` 2.1.7 and earlier wrote. It applies through `NewBeefFromAtomicBytes` to `NewBeefFromBytes`, `ParseBeef` and `NewTransactionFromBEEF` on Atomic input. To read such bytes, pass those after the 36-byte Atomic prefix to `NewBeefFromBytes`, then re-serialize with `AtomicBytes(subject)`, which keeps only the subject's graph. A raw ancestor behind a proof is still accepted.
- `certificates.DecryptField` and `VerifiableCertificate.DecryptFields` now refuse a decrypted field value that is not valid UTF-8, returning the new `certificates.ErrInvalidFieldEncoding` (wrapped in `ErrFieldDecryption` by `DecryptFields`). Earlier releases returned the bytes unchanged as a string. This matches the TypeScript SDK, which decodes revealed field values with a strict UTF-8 decoder. Callers that stored non-text bytes in a certificate field must encode them (for example base64) before encrypting.

## [1.2.22] - 2026-04-21

### Fixed
- `overlay/lookup`: `HTTPSOverlayLookupFacilitator.Lookup` now correctly handles `application/octet-stream` binary BEEF responses returned by overlay nodes. Previously, binary responses caused a JSON decode error, which prevented SLAP host discovery and caused all overlay broadcasts to fail silently with `ERR_NO_HOSTS_INTERESTED`.

### Changed
- `overlay/lookup`: `HTTPSOverlayLookupFacilitator.Lookup` now sends `X-Aggregation: yes` on every lookup request, aligning with the TypeScript SDK behaviour.

## [1.2.21] - 2026-04-03

### Fixed
- UHRP URL generation now uses Base58Check encoding with `[0xce, 0x00]` prefix, matching the TypeScript SDK (#310)

## [1.2.20] - 2026-03-26

### Fixed
- Resolved panic when calling `TxID()` on BEEF_V2 parsed transaction (#307)
- Resolved security-related vulnerabilities flagged by SonarCloud (#303)

### Changed
- Implemented BSV Chronicle Op Code Fidelity Pass and Compound Merkle Path Assurances (#304)
- Increased test coverage from 62.3% to 80.3% (#305)

## [1.2.19] - 2026-03-11

### Fixed
- `ComputeMissingHashes` now handles odd node counts at intermediate Merkle tree levels by adding duplicate markers, matching Bitcoin's Merkle tree behavior where unpaired nodes are hashed with themselves (#298)
- Overlay broadcaster: fixed distinction between `RequireAckAll` and `RequireNone` based on empty topic array (#302)
- Overlay broadcaster: error responses no longer trigger admittance checks — only 200 OK responses are evaluated (#302)
- Increased default SHIP query timeout from 1s to 5s to allow successful responses (#302)
- Added three BSVA cluster SLAP trackers as defaults, removing single point of failure (#302)

### Changed
- Bump `golang.org/x/crypto` from v0.47.0 to v0.48.0 (#292)
- Bump `golang.org/x/net` from v0.49.0 to v0.51.0 (#296)
- Bump `golang.org/x/sync` from v0.19.0 to v0.20.0 (#299)
- Bump `actions/upload-artifact` from v6 to v7 (#297)

## [1.2.18] - 2026-02-12

### Fixed
- BIP276 decoding: corrected field order to match spec, fixed prefix validation and network byte parsing (#286)
- AuthFetch data race: replaced plain map with `sync.Map` for thread-safe nonce tracking (#262)
- CodeQL integer conversion security alerts in BIP276 (#286)

### Added
- Test for large stack data NUM2BIN operations (#261)

## [1.2.17] - 2026-02-06

### Added
- Optional `Reference` field on `CreateActionArgs` and `ListActionsArgs` for associating custom reference identifiers with wallet actions (#289)
- `ReadOptionalString` method on `ReaderHoldError` for deserializing optional string fields

## [1.2.16] - 2026-01-29

### Added
- Typed sentinel errors for SPV package: `ErrFeeTooLow`, `ErrInvalidMerklePath`, `ErrMissingSourceTransaction`, `ErrScriptVerificationFailed`
- Typed sentinel error for certificates package: `ErrFieldDecryption`

### Changed
- SPV errors now wrap sentinel errors with context, enabling `errors.Is()` checking instead of string matching
- Certificate field decryption errors now wrap `ErrFieldDecryption` sentinel
- Updated tests to use `errors.Is()` instead of `strings.Contains()`

## [1.2.15] - 2026-01-27

### Fixed
- SPV fee validation now only validates fees on the root transaction, not ancestor transactions in the BEEF chain. Previously, historical ancestors with different fee rates could incorrectly fail validation.

### Added
- `VarInt.PutBytes()` method for direct buffer writing without allocation
- `Beef.MergeTransactionWithTxid()` and `Beef.MergeBeefTxWithTxid()` methods to merge transactions without recomputing TxID
- Test coverage for `VarInt.PutBytes()` method

### Changed
- Optimized `Transaction.Bytes()`, `Input.Bytes()`, and `Output.Bytes()` methods with pre-calculated size and pre-allocated buffers
- Optimized BEEF serialization with pre-allocated buffers
- `LookupFormula.History` now uses `*Beef` type instead of `[]byte`

## [1.2.14] - 2025-12-19

### Added
- `MerklePath.FindLeafByOffset()` method to find a PathElement at a given offset and level
- `MerklePath.AddLeaf()` method to add a PathElement to a specified level
- `MerklePath.ComputeMissingHashes()` method to compute parent hashes from sparse merkle path data

### Changed
- `Outpoint.Bytes()` now returns 36 bytes in little-endian format (consistent with transaction format)
- `Outpoint.TxBytes()` is now an alias for `Bytes()` for backward compatibility
- `NewOutpointFromBytes()` now accepts a `[]byte` slice instead of `[36]byte` array

## [1.2.13] - 2025-12-05

### Added
- `Header` type in block package for 80-byte Bitcoin block header parsing
- `MerklePath.Clone()` method for deep copying merkle paths

### Fixed
- `Beef.Clone()` now performs deep copy of all nested structures (BUMPs, transactions, input references)

## [1.2.12] - 2025-11-12

### Added
- `ArcBroadcast` method in Arc broadcaster for direct access to ARC response
- Missing ARC status constants: `MINED`, `CONFIRMED`, `DOUBLE_SPEND_ATTEMPTED`, `SEEN_IN_ORPHAN_MEMPOOL`
- Test coverage for fee calculation with `TestCalculateFee`

### Changed
- Arc broadcaster refactored with `ArcBroadcast` abstraction for better error handling

### Fixed
- Fee calculation formula to multiply in float space before casting to uint64, ensuring accurate fees for all satoshi rates

## [1.2.11] - 2025-10-27

### Added
- Webhook management methods in headers client (`RegisterWebhook`, `UnregisterWebhook`, `GetWebhook`)
- `GetMerkleRoots` method in headers client for bulk merkle root fetching with pagination
- Protocol ID support in overlay services with `ProtocolID` type and `ID()` method
- `OffChainValues` field to `TaggedBEEF` structure
- Anyone wallet support (nil private key handling in `NewWallet`)
- Comprehensive test coverage for headers client (450+ lines)

### Changed
- Session lookup now uses `YourNonce` instead of identity key for multi-device support
- Switched from `log` to `slog` for structured logging in overlay lookup resolver
- BEEF parsing changed from `NewTransactionFromBEEF` to `ParseBeef` with improved error handling
- Wallet serialization now deterministic with sorted keys in `DiscoverByAttributes` and `ListCertificates`
- Keyring serialization changed to proper base64 handling (`WriteIntFromBase64`/`ReadBase64Int`)

### Fixed
- Data race in auth peer callback management with proper mutex protection
- Authentication flow to properly validate session state before processing general messages
- Certificate validation logic in `handleInitialResponse` and `handleCertificateResponse`
- Channel closing in overlay lookup resolver goroutines
- Wallet serialization test vectors for `ListCertificates`

## [1.2.10] - 2025-09-16

### Added
- New error type `ErrHTTPServerFailedToAuthenticate` for authentication failures

### Changed
- Updated error return to include the new error type using `errors.Join()`
- Replaced string-based error checking with proper `errors.Is()` type checking

## [1.2.9] - 2025-09-07

### Added
- Codecov integration for automated code coverage reporting and analysis
- New `auth/authpayload` package with HTTP request/response serialization
- AuthFetch config options and methods
- BRC104 HTTP headers support (`auth/brc104/auth_http_headers.go`)

### Changed
- Added `auth/authpayload` package
- Updated dependencies
- Minor documentation corrections

### Fixed
- AuthFetch communication flow issues and hanging processes during handshake
- HTTP request payload preparation in auth client
- SPV verification now properly handles invalid merkle paths by returning error instead of fallback to input verification
- Headers client BlockByHeight now includes bounds check for empty headers array

## [1.2.8] - 2025-08-07

### Added
- Documented using SetSourceTxOutput to address (#218)
  - Added example `docs/examples/set_source_tx_output/` with `set_source_tx_output.go` and README
  - Added cross-implementation test vectors

### Changed
- Replaced `log.Logger` with `slog.Logger` in AuthFetch and Peer (#215)
  - Auth HTTP client now accepts an optional `*slog.Logger` in its constructor (`authhttp.New(..., logger...)`)
  - Prefer constructor injection over setters; `SetLogger` is deprecated
  - Structured logging for improved observability

### Fixed
- Shamir key split: enforce non-zero, unique x-coordinates in `ToKeyShares` and add tests to prevent regressions. Refactor Shamir logic into `primitives/ec/shamir.go` for clarity.

## [1.2.7] - 2025-08-05

### Added
- Implemented `RevealCounterpartyKeyLinkage` and `RevealSpecificKeyLinkage` methods in ProtoWallet (#219)
- Added Schnorr zero-knowledge proof primitive in `primitives/schnorr` package
- Added BRC-2 and BRC-3 compliance test vectors
- Added `TestWallet` implementation for testing with comprehensive certificate management
- Added `WalletKeys` interface and implementation for standardized key operations
- Added test certificate manager in `wallet/testcertificates` package
- Added `NewPrivateKeyFromInt` method to create private keys from integer values
- Added `Pad` method to SymmetricKey for zero-padding keys to 32 bytes

### Changed
- Updated `RevealSpecificSecret` in KeyDeriver to use compressed shared secret for HMAC computation
- Standardized proof serialization format to use compressed points (98 bytes total)
- Improved auth fetch process to prevent hanging and fix certificate exchange between peers (#217, #220)
- Refactored certificate validation logic with enhanced error handling
- Updated SonarQube scan action from v5.2.0 to v5.3.0 (#216)
- Enhanced `SimplifiedHTTPTransport` with better context handling and error management
- Improved peer authentication handshake process with better certificate handling

### Fixed
- Fixed auth fetch hanging process during initial handshake
- Fixed certificate exchange issues between peers
- Fixed certificate validation edge cases and improved test coverage
- Fixed session manager context cancellation handling

### Removed
- Removed `MockWallet` implementation in favor of `TestWallet`

## [1.2.6] - 2025-07-21

### Fixed
- Fixed BEEF validation stability issue where `IsValid` returned inconsistent results (#211)
- Fixed BEEF parsing panic when encountering transactions without merkle paths (#96)
- Fixed validation logic to properly check if transactions appear in BUMPs
- Fixed README installation instructions to use `go get` instead of `go install` (#202)

### Changed
- Renamed `SortTxs()` method to `ValidateTransactions()` for clarity
- Improved BEEF validation to handle transactions without source transactions gracefully
- Refactored BEEF implementation to use `chainhash.Hash` directly as map keys instead of string conversions for improved performance
- Added `*ByHash` versions of BEEF methods (`findTxidByHash`, `FindBumpByHash`, etc.) to avoid unnecessary hash/string conversions
- Updated `collectAncestors` to return `[]chainhash.Hash` instead of `[]string`

## [1.2.5] - 2025-07-16

### Changed
- Consolidated PushDrop implementation into single struct
- Merged CompletedProtoWallet implementations
- Renamed OverlayAdminTokenTemplate to use new API
- Optimized collectAncestors performance (3.17x faster, 78% less memory)
- Improved script parsing performance with two-pass approach
  - 28-49% performance improvement

### Added
- Optional sourceSatoshis and lockingScript parameters to Unlock method
- Pre-allocation for parsed opcodes in script parser

### Fixed
- Wire format fixes for 32 byte key padding
- Distinguish invalid signature errors from internal errors
- Script parsing performance regression


## [1.2.4] - 2025-06-30

### Changed
- Add context parameter to ChainTracker.IsValidRootForHeight for cancellation/timeout support
- Update all ChainTracker implementations to take context (WhatsOnChain, HeadersClient, GullibleHeadersClient)
- Update MerklePath.Verify and VerifyHex to take context
- Update BEEF.Verify to take context
- Update spv.Verify and VerifyScripts to take context

## [1.2.3] - 2025-06-30

### Added
- Enhanced peer authentication with proper message handling at receiver side
- Centralized certificate exchange logic with new `sendCertificates` method
- Added `SignCertificateWithWalletForTest` for wallet-based certificate signing in tests
- Implemented proper nonce creation/verification using `utils.CreateNonce` and `utils.VerifyNonce`

### Changed
- Updated `AUTH_PROTOCOL_ID` from "authrite message signature" to "auth message signature"
- Changed `AuthMessage` JSON marshaling to use `wallet.BytesList` for Payload and Signature fields
- Enhanced signature creation/verification to use wallet methods with explicit protocol details
- Improved mock wallet with `VerifyHMAC` implementation

### Fixed
- Fixed base64 concatenation bug in peer authentication nonce handling
- Fixed certificate signing bug in `certificate_debug.go`
- Fixed `TestPeerCertificateExchange` test to properly encrypt certificate fields
- Improved error handling consistency using `NewAuthError`
- Fixed variable naming consistency
- Enhanced session state management and error messages throughout auth flow

## [1.2.2] - 2025-06-27
### Added
- New `CurrentHeight` function on chaintracker interface

### Fixed
- Update type `wallet.Action.Satoshis` from `uint64` to `int64`

## [1.2.1] - 2025-06-12

### Added
- New `NewBeefFromHex` convenience function to create BEEF transactions directly from hex strings

### Fixed
- Fixed BEEF `IsValid` verification to properly handle transactions without MerklePath data
- Corrected validation logic in `verifyValid` to check for MerklePath existence before validating transaction inputs

## [1.2.0] - 2025-06-10

This is a major release introducing comprehensive new modules for authentication, key-value storage, overlay services, registry management, decentralized storage, and advanced wallet functionality. This release represents a significant architectural evolution of the SDK, aligning with the TypeScript SDK's capabilities.

### Updated
- golang.org/x/crypto from v0.29.0 to v0.31.0 (security fixes)
- golang.org/x/sync from v0.9.0 to v0.10.0
- golangci-lint from v2.1.1 to v2.1.6
- GitHub Actions: golangci-lint-action from v6 to v8
- GitHub Actions: sonarcloud-github-action to sonarqube-scan-action v5.0.0

### Added

#### Auth Module (`auth/`)
- Complete authentication protocol implementation with peer-to-peer communication
- Certificate-based authentication system supporting verifiable and master certificates
- Session management with authenticated message exchange
- Transport interfaces supporting HTTP and WebSocket communications
- Comprehensive certificate validation with field encryption/decryption support
- Utilities for nonce generation, verification, and certificate operations

#### KVStore Module (`kvstore/`)
- Key-value storage backed by transaction outputs
- Local KVStore implementation with wallet integration
- Support for encrypted storage with automatic encryption/decryption
- Thread-safe operations with mutex protection
- Configurable retention periods and basket management
- Transaction-based persistence using PushDrop templates

#### Overlay Module (`overlay/`)
- Support for SHIP and SLAP protocols
- Topic-based message broadcasting and lookup
- Admin token management for service operations
- Network-aware configurations (Mainnet/Testnet/Local)
- Tagged BEEF and STEAK transaction handling
- Facilitator and resolver implementations for topic management

#### Registry Module (`registry/`)
- On-chain definition management for baskets, protocols, and certificates
- Registration and revocation of registry entries
- Query interfaces for resolving definitions by various criteria
- Support for certificate field descriptors with metadata
- Mock client for testing registry operations
- Integration with overlay lookup services

#### Storage Module (`storage/`)
- Decentralized file storage with UHRP URL support
- File upload with configurable retention periods
- File download with multi-host resolution
- File metadata retrieval and renewal operations
- Authenticated operations for file management
- Support for various MIME types and file formats

#### Wallet Module Enhancements (`wallet/`)
- ProtoWallet implementation for foundational cryptographic operations
- Comprehensive serializer framework for wallet wire protocol
- Support for 30+ wallet operations including:
  - Certificate management (acquire, prove, relinquish)
  - Action creation and management
  - Encryption/decryption operations
  - Signature creation and verification
  - HMAC operations
  - Key derivation and management
- HTTP and wire protocol substrates for wallet communication
- Cached key derivation for performance optimization

#### Identity Module (`identity/`)
- Client implementation for identity resolution services
- Support for identity key lookups and certificate discovery
- Integration with authentication protocols

#### Message Module Enhancements (`message/`)
- Enhanced verification with tampered message detection
- Support for specific recipient verification

### Changed

#### Breaking Changes
- ProtoWallet constructor now requires explicit type specification in ProtoWalletArgs
- Certificate validation now requires proper field validation
- Storage operations now require authenticated wallet for certain operations

#### Improvements
- Enhanced error handling across all new modules
- Consistent interface patterns following Go best practices
- Thread-safe implementations where applicable
- Comprehensive test coverage for new modules

### Fixed
- Certificate field validation to ensure field names are under 50 bytes (auth/certificates/master.go:149)
- ProtoWallet constructor now correctly uses passed KeyDeriver instead of creating new one (wallet/proto_wallet.go:42)
- Thread safety issues in KVStore Set method with proper mutex usage to prevent concurrent access/double spending
- Message verification to properly detect tampering
- Removed unused errors: `ErrNoKeyRing` in auth/certificates/verifiable.go
- Removed unused errors: `ErrNotConnected` and `ErrAlreadyConnected` in auth/transports/errors.go

### Security
- All certificate operations now validate field integrity
- Message signing includes SHA-256 hashing for improved security
- Encrypted storage in KVStore uses wallet-based encryption
- Authentication protocol prevents replay attacks with nonce verification

## [1.1.27] - 2025-05-15
  ### Fix
  - Fix BRC77 message signing to match ts-sdk

## [1.1.26] - 2025-05-14
  ### Updated
  - Support AtomicBeef in NewBeefFromBytes

## [1.1.25] - 2025-05-09
  ### Fix
  - nil pointer

## [1.1.24] - 2025-04-24
  ### Added
  - `transaction.NewBeef`

## [1.1.23] - 2025-04-23
  ### Added
  - `NewBeefFromAtomicBytes`
  - `ParseBeef`
  - `NewBeefFromTransaction`
  - `Beef.FindTransaction`
  ### Fixed
  - Missing nil checks in `beef.go`
  - Fix issues with handling of `TxidOnly` in `beef.go`

## [1.1.22] - 2025-03-14
  ### Updated
  - update package to use `github.com/bsv-blockchain/go-sdk` path

## [1.1.21] - 2025-03-12
  ### Changed
  - Add support for AtomicBEEF to `NewTransactionFromBEEF`

## [1.1.20] - 2025-03-05
  ### Fixed
  - Beef transaction ordering

## [1.1.19] - 2025-03-04
  ### Added
  - Dependabot
  - Mergify
  ### Changed
  - Parse Beef V1 into a Beef struct
  - Fix memory allocation in script interpreter
  - Fix Message encryption
  - Update golangci-lint configuration and bump version
  - Bump go and golangci-lint versions for github actions

## [1.1.18] - 2025-01-28
  ### Changed
  - Added support for BEEF v2 and AtomicBEEF
  - Update golang.org/x/crypto from v0.21.0 to v0.31.0
  - Update README to highlight examples and improve documentation
  - Update golangci-lint configuration to handle mixed receiver types
  - Update issue templates
  - Improved test coverage

## [1.1.17] - 2024-12-24
  ### Added
  - `ScriptNumber` type

## [1.1.16] - 2024-12-01
  ### Added
  - ArcBroadcaster Status

## [1.1.15] - 2024-11-26
  ### Changed
  - ensure BUMP ordering in BEEF
  - Fix arc broadcaster to handle script failures
  - support new headers in arc broadcaster

## [1.1.14] - 2024-11-01
  ### Changed
  - Update examples and documentation to reflect `tx.Sign` using script templates

## [1.1.13] - 2024-11-01
  ### Changed
  - Broadcaster examples

  ### Added
  - WOC Broadcaster
  - TAAL Broadcaster
  - Tests for woc, taal, and arc broadcasters

## [1.1.12] - 2024-10-31
  ### Fixed
  - fix `spv.Verify()` to work with source output (separate fix from 1.1.11)

## [1.1.11] - 2024-10-23
  ### Fixed
  - fix `spv.Verify()` to work with source output

## [1.1.10] - 2024-10-20
  Big thanks for contributions from @wregulski

  ### Changed
  - `pubKey.ToDER()` now returns bytes
  - `pubKey.ToHash()` is now `pubKey.Hash()`
  - `pubKey.SerializeCompressed()` is now `pubKey.Compressed()`
  - `pubKey.SerializeUncompressed()` is now `pubKey.Uncompressed()`
  - `pubKey.SerializeHybrid()` is now `pubKey.Hybrid()`
  - updated `merklepath.go` to use new helper functions from `transaction.merkletreeparent.go`

  ### Added
  - files `spv/verify.go`, `spv/verify_test.go` - chain tracker for whatsonchain.com
    - `spv.Verify()` ensures transaction scripts, merkle paths and fees are valid
    - `spv.VerifyScripts()` ensures transaction scripts are valid
  - file `docs/examples/verify_transaction/verify_transaction.go`
  - `publickey.ToDERHex()` returns a hex encoded public key
  - `script.Chunks()` helper method for `DecodeScript(scriptBytes)`
  - `script.PubKey()` returns a `*ec.PublicKey`
  - `script.PubKeyHex()` returns a hex string
  - `script.Address()` and `script.Addresses()` helpers
  - file `transaction.merkletreeparent.go` which contains helper functions
    - `transaction.MerkleTreeParentStr()`
    - `transaction.MerkleTreeParentBytes()`
    - `transaction.MerkleTreeParents()`
  - file `transaction/chaintracker/whatsonchain.go`, `whatsonchain_test.go` - chain tracker for whatsonchain.com
    - `chaintracker.NewWhatsOnChain` chaintracker

## [1.1.9] - 2024-10-01
  ### Changed
  - Updated readme
  - Improved test coverage
  - Update golangci-lint version in sonar workflow

## [1.1.8] - 2024-09-17
  ### Changed
  - Restore Transaction `Clone` to its previous state, and add `ShallowClone` as a more efficient alternative
  - Fix the version number bytes in `message`
  - Rename `merkleproof.ToHex()` to `Hex()`
  - Update golangci-lint version and rules

  ### Added
  - `transaction.ShallowClone`
  - `transaction.Hex`

## [1.1.7] - 2024-09-10
  - Rework `tx.Clone()` to be more efficient
  - Introduce SignUnsigned to sign only inputs that have not already been signed
  - Added tests
  - Other minor performance improvements.

  ### Added
  - New method `Transaction.SignUnsigned()`

  ### Changed
  - `Transaction.Clone()` does not reconstitute the source transaction from bytes. Creates a new transaction.

## [1.1.6] - 2024-09-09
  - Optimize handling of source transaction inputs. Avoid mocking up entire transaction when adding source inputs.
  - Minor alignment in ECIES helper function

### Added
  - New method `TransactionInput.SourceTxOutput()`

### Changed
  - `SetSourceTxFromOutput` changed to be `SetSourceTxOutput`
  - Default behavior of `EncryptSingle` uses ephemeral key. Updated test.

## [1.1.5] - 2024-09-06
  - Add test for ephemeral private key in electrum encrypt ecies
  - Add support for compression for backward compatibility and alignment with ts

  ### Added
  - `NewAddressFromPublicKeyWithCompression`, to `script/address.go` and `SignMessageWithCompression` to `bsm/sign.go`
  - Additional tests

## [1.1.4] - 2024-09-05

  - Update ECIES implementation to align with the typescript library

  ### Added
  - `primitives/aescbc` directory
    -  `AESCBCEncrypt`, `AESCBCDecrypt`, `PKCS7Padd`, `PKCS7Unpad`
  - `compat/ecies`
    - `EncryptSingle`, `DecryptSingle`, `EncryptShared` and `DecryptShared` convenience functions that deal with strings, uses Electrum ECIES and typical defaults
    - `ElectrumEncrypt`, `ElectrumDecrypt`, `BitcoreEncrypt`, `BitcoreDecrypt`
  - `docs/examples`
    - `ecies_shared`, `ecies_single`, `ecies_electrum_binary`
  - Tests for different ECIES encryption implementations

  ### Removed
  - Previous ecies implementation
  - Outdated ecies example
  - encryption.go for vanilla AES encryption (to align with typescript library)

  ### Changed
  - Renamed `message` example to `encrypt_message` for clarity
  - Change vanilla `aes` example to use existing encrypt/decrypt functions from `aesgcm` directory

## [1.1.3] - 2024-09-04

  - Add shamir key splitting
  - Added PublicKey.ToHash() - sha256 hash, then ripemd160 of the public key (matching ts implementation)`
  - Added new KeyShares and polynomial primitives, and polynomial operations to support key splitting
  - Tests for all new keyshare, private key, and polynomial operations
  - added recommended vscode plugin and extension settings for this repo in .vscode directory
  - handle base58 decode errors
  - additional tests for script/address.go

  ### Added
  - `PrivateKey.ToKeyShares`
  - `PrivateKey.ToPolynomial`
  - `PrivateKey.ToBackupShares`
  - `PrivateKeyFromKeyShares`
  - `PrivateKeyFromBackupShares`
  - `PublicKey.ToHash()`
  - New tests for the new `PrivateKey` methods
  - new primitive `keyshares`
  - `NewKeyShares` returns a new `KeyShares` struct
  - `NewKeySharesFromBackupFormat`
  - `KeyShares.ToBackupFormat`
  - `polonomial.go` and tests for core functionality used by `KeyShares` and `PrivateKey`
  - `util.Umod` in `util` package `big.go`
  - `util.NewRandomBigInt` in `util` package `big.go`

  ### Changed
  - `base58.Decode` now returns an error in the case of invalid characters

## [1.1.2] - 2024-09-02
  - Fix OP_BIN2NUM to copy bytes and prevent stack corruption & add corresponding test

### Changed
  - `opcodeBin2num` now copies value before minimally encoding

## [1.1.1] - 2024-08-28
 - Fix OP_RETURN data & add corresponding test
 - update release instructions

### Added
  - add additional test transaction
  - add additional script tests, fix test code

### Changed
  - `opcodeReturn` now includes any `parsedOp.Data` present after `OP_RETURN`
  - Changed RELEASE.md instructions

## [1.1.0] - 2024-08-19
- porting in all optimizations by Teranode team to their active go-bt fork
- introducing chainhash to remove type coercion on tx hashes through the project
- remove ByteStringLE (replaced by chainhash)
- update opRshift and opLshift modeled after C code in node software and tested against failing vectors
- add tests and vectors for txs using opRshift that were previously failing to verify
- update examples
- lint - change international spellings to match codebase standards, use require instead of assert, etc
- add additional test vectors from known failing transactions

### Added
- `MerkePath.ComputeRootHex`
- `MerklePath.VerifyHex`

### Changed
- `SourceTXID` on `TransactionInput` is now a `ChainHash` instead of `[]byte`
- `IsValidRootForHeight` on `ChainTracker` now takes a `ChainHash` instead of `[]byte`
- `MerklePath.ComputeRoot` now takes a `ChainHash` instead of a hex `string`.
- `MerklePath.Verify` now takes a `ChainHash` instead of hex `string`.
- `Transaction.TxID` now returns a `ChainHash` instead of a hex `string`
- `Transaction.PreviousOutHash` was renamed to `SourceOutHash`, and returns a `ChainHash` instead of `[]byte`
- The `TxID` field of the `UTXO` struct in the `transaction` package is now a `ChainHash` instead of `[]byte`
- Renamed `TransactionInput.SetPrevTxFromOutput` to `SetSourceTxFromOutput`

### Removed
- `TransactionInput.PreviousTxIDStr`
- `Transaction.TxIDBytes`
- `UTXO.TxIDStr` in favor of `UTXO.TxID.String()`

### Fixed
- `opcodeRShift` and `opcodeLShift` was fixed to match node logic and properly execute scripts using `OP_RSHIFT` and `OP_LSHIFT`.

---

## [1.0.0] - 2024-06-06

### Added
- Initial release

---

### Template for New Releases:

Replace `X.X.X` with the new version number and `YYYY-MM-DD` with the release date:

```
## [X.X.X] - YYYY-MM-DD

### Added
-

### Changed
-

### Deprecated
-

### Removed
-

### Fixed
-

### Security
-
```

Use this template as the starting point for each new version. Always update the "Unreleased" section with changes as they're implemented, and then move them under the new version header when that version is released.
