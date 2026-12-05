// Package auth provides a comprehensive authentication framework for secure peer-to-peer
// communication. It implements certificate-based authentication with support for master
// and verifiable certificates, session management, and authenticated message exchange.
// The package supports multiple transport layers including HTTP and WebSocket, enabling
// flexible integration patterns for distributed applications.
package auth

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"sync"
	"sync/atomic"
	"time"

	"github.com/bsv-blockchain/go-sdk/auth/certificates"
	"github.com/bsv-blockchain/go-sdk/auth/utils"
	ec "github.com/bsv-blockchain/go-sdk/primitives/ec"
	"github.com/bsv-blockchain/go-sdk/wallet"
)

// AUTH_PROTOCOL_ID is the protocol ID for authentication messages as specified in BRC-31 (Authrite)
const AUTH_PROTOCOL_ID = "auth message signature"

// AUTH_VERSION is the version of the auth protocol
const AUTH_VERSION = "0.1"

// OnGeneralMessageReceivedCallback is called when a general message is received from a peer.
// The callback receives the sender's public key and the message payload.
type OnGeneralMessageReceivedCallback func(ctx context.Context, senderPublicKey *ec.PublicKey, payload []byte) error

// OnCertificateReceivedCallback is called when certificates are received from a peer.
// The callback receives the sender's public key and the list of certificates.
type OnCertificateReceivedCallback func(ctx context.Context, senderPublicKey *ec.PublicKey, certs []*certificates.VerifiableCertificate) error

// OnCertificateRequestReceivedCallback is called when a certificate request is received from a peer.
// The callback receives the sender's public key and the requested certificate set.
type OnCertificateRequestReceivedCallback func(ctx context.Context, senderPublicKey *ec.PublicKey, requestedCertificates utils.RequestedCertificateSet) error

// InitialResponseCallback holds a callback function and associated session nonce for initial response handling.
type InitialResponseCallback struct {
	Callback     func(sessionNonce string) error
	SessionNonce string
}

// Peer represents a peer capable of performing mutual authentication.
// It manages sessions, handles authentication handshakes, certificate requests and responses,
// and sending and receiving general messages over a transport layer.
// This implementation supports multiple concurrent sessions per peer identity key.
type Peer struct {
	sessionManager                        SessionManager
	transport                             Transport
	wallet                                wallet.Interface
	CertificatesToRequest                 *utils.RequestedCertificateSet
	onGeneralMessageReceivedCallbacks     map[int32]OnGeneralMessageReceivedCallback
	onCertificateReceivedCallbacks        map[int32]OnCertificateReceivedCallback
	onCertificateRequestReceivedCallbacks map[int32]OnCertificateRequestReceivedCallback
	onInitialResponseReceivedCallbacks    map[int32]InitialResponseCallback
	callbacksMu                           sync.RWMutex
	callbackIdCounter                     atomic.Int32
	autoPersistLastSession                bool
	// lastInteractedWithPeer is read/written from concurrent ToPeer calls and
	// message handlers; atomic so concurrent requests on one peer do not race.
	lastInteractedWithPeer atomic.Pointer[ec.PublicKey]
	logger                 *slog.Logger // Logger for debug messages
	// nonceClaimer backs BRC-103 replay protection: the SessionManager when it
	// implements NonceClaimer, otherwise a Peer-owned bounded in-memory cache.
	nonceClaimer NonceClaimer
}

// PeerOptions contains configuration options for creating a new Peer instance.
type PeerOptions struct {
	Wallet                 wallet.Interface
	Transport              Transport
	CertificatesToRequest  *utils.RequestedCertificateSet
	SessionManager         SessionManager
	AutoPersistLastSession *bool
	Logger                 *slog.Logger // Optional logger for debug messages
}

// NewPeer creates a new peer instance
func NewPeer(cfg *PeerOptions) *Peer {
	peer := &Peer{
		wallet:                                cfg.Wallet,
		transport:                             cfg.Transport,
		sessionManager:                        cfg.SessionManager,
		onGeneralMessageReceivedCallbacks:     make(map[int32]OnGeneralMessageReceivedCallback),
		onCertificateReceivedCallbacks:        make(map[int32]OnCertificateReceivedCallback),
		onCertificateRequestReceivedCallbacks: make(map[int32]OnCertificateRequestReceivedCallback),
		onInitialResponseReceivedCallbacks:    make(map[int32]InitialResponseCallback),
		logger:                                cfg.Logger,
	}

	// Use default logger if none provided
	if peer.logger == nil {
		peer.logger = slog.Default()
	}
	peer.logger = peer.logger.With("component", "Peer")

	if peer.sessionManager == nil {
		peer.sessionManager = NewSessionManager()
	}

	if nc, ok := peer.sessionManager.(NonceClaimer); ok {
		peer.nonceClaimer = nc
	} else {
		// A custom SessionManager written before NonceClaimer existed still gets
		// replay protection, scoped to this Peer and bounded by session count.
		peer.nonceClaimer = newBoundedNonceClaims(defaultMaxFallbackNonceSessions)
	}

	if cfg.AutoPersistLastSession == nil || *cfg.AutoPersistLastSession {
		peer.autoPersistLastSession = true
	}

	if cfg.CertificatesToRequest != nil {
		peer.CertificatesToRequest = cfg.CertificatesToRequest
	} else {
		peer.CertificatesToRequest = &utils.RequestedCertificateSet{
			Certifiers:       []*ec.PublicKey{},
			CertificateTypes: make(utils.RequestedCertificateTypeIDAndFieldList),
		}
	}

	// Start the peer
	err := peer.Start()
	if err != nil {
		peer.logger.Warn("Failed to start peer", "error", err)
	}

	return peer
}

// SetLogger sets a custom logger for the Peer instance.
func (p *Peer) SetLogger(logger *slog.Logger) {
	p.logger = logger
}

// Start initializes the peer by setting up the transport's message handler
func (p *Peer) Start() error {
	// Register the message handler with the transport
	err := p.transport.OnData(func(ctx context.Context, message *AuthMessage) error {
		err := p.handleIncomingMessage(ctx, message)
		if err != nil {
			p.logger.Error("Error handling incoming message", "error", err)
			return err
		}
		return nil
	})
	if err != nil {
		return fmt.Errorf("failed to register message handler with transport: %w", err)
	}

	return nil
}

// Stop cleans up any resources used by the peer
func (p *Peer) Stop() error {
	// Clean up any resources if needed
	return nil
}

// FIXME - pass context to all the callback functions

// ListenForGeneralMessages registers a callback for general messages
func (p *Peer) ListenForGeneralMessages(callback OnGeneralMessageReceivedCallback) int32 {
	callbackID := p.callbackIdCounter.Add(1)
	p.callbacksMu.Lock()
	p.onGeneralMessageReceivedCallbacks[callbackID] = callback
	p.callbacksMu.Unlock()
	return callbackID
}

// StopListeningForGeneralMessages removes a general message listener
func (p *Peer) StopListeningForGeneralMessages(callbackID int32) {
	p.callbacksMu.Lock()
	delete(p.onGeneralMessageReceivedCallbacks, callbackID)
	p.callbacksMu.Unlock()
}

// ListenForCertificatesReceived registers a callback for certificate reception
func (p *Peer) ListenForCertificatesReceived(callback OnCertificateReceivedCallback) int32 {
	callbackID := p.callbackIdCounter.Add(1)
	p.callbacksMu.Lock()
	p.onCertificateReceivedCallbacks[callbackID] = callback
	p.callbacksMu.Unlock()
	return callbackID
}

// StopListeningForCertificatesReceived removes a certificate reception listener
func (p *Peer) StopListeningForCertificatesReceived(callbackID int32) {
	p.callbacksMu.Lock()
	delete(p.onCertificateReceivedCallbacks, callbackID)
	p.callbacksMu.Unlock()
}

// ListenForCertificatesRequested registers a callback for certificate requests
func (p *Peer) ListenForCertificatesRequested(callback OnCertificateRequestReceivedCallback) int32 {
	callbackID := p.callbackIdCounter.Add(1)
	p.callbacksMu.Lock()
	p.onCertificateRequestReceivedCallbacks[callbackID] = callback
	p.callbacksMu.Unlock()
	return callbackID
}

// StopListeningForCertificatesRequested removes a certificate request listener
func (p *Peer) StopListeningForCertificatesRequested(callbackID int32) {
	p.callbacksMu.Lock()
	delete(p.onCertificateRequestReceivedCallbacks, callbackID)
	p.callbacksMu.Unlock()
}

// StopListeningForInitialResponse removes a certificate initial response listener
func (p *Peer) StopListeningForInitialResponse(callbackID int32) {
	p.callbacksMu.Lock()
	defer p.callbacksMu.Unlock()
	delete(p.onInitialResponseReceivedCallbacks, callbackID)
}

// getInitialResponseCallbacks retrieves the initial response callbacks
func (p *Peer) getInitialResponseCallbacks() map[int32]InitialResponseCallback {
	p.callbacksMu.RLock()
	defer p.callbacksMu.RUnlock()
	callbacks := make(map[int32]InitialResponseCallback)
	for k, v := range p.onInitialResponseReceivedCallbacks {
		callbacks[k] = v
	}
	return callbacks
}

// ToPeer sends a message to a peer, initiating authentication if needed
func (p *Peer) ToPeer(ctx context.Context, message []byte, identityKey *ec.PublicKey, maxWaitTime int) error {
	if p.autoPersistLastSession && identityKey == nil {
		identityKey = p.lastInteractedWithPeer.Load()
	}

	peerSession, err := p.GetAuthenticatedSession(ctx, identityKey, maxWaitTime)
	if err != nil {
		return fmt.Errorf("failed to get authenticated session: %w", err)
	}

	return p.sendGeneralMessage(ctx, message, peerSession)
}

// ToPeerOnSession sends a general message on one specific, already
// authenticated session: the one whose SessionNonce (our own nonce for it) is
// sessionNonce. It never starts a handshake and never picks another session.
//
// Use it to reply to a message the peer sent: pass that message's YourNonce,
// which names the session it arrived on. ToPeer instead picks a session by
// identity key, the most recently updated one for that key, so when one
// identity holds several sessions at once (the same wallet running in two
// processes or on two hosts) a reply can be signed on another of them. The
// peer that sent the request then finds a YourNonce it never issued and drops
// the reply with session-not-found, although the request was handled.
func (p *Peer) ToPeerOnSession(ctx context.Context, message []byte, sessionNonce string) error {
	session, err := p.sessionManager.GetSession(sessionNonce)
	// GetSession falls back to reading its argument as an identity key; only
	// an exact nonce match names the session asked for.
	if err != nil || session == nil || session.SessionNonce != sessionNonce {
		return ErrSessionNotFound
	}
	if !session.IsAuthenticated {
		return ErrNotAuthenticated
	}
	return p.sendGeneralMessage(ctx, message, session)
}

// sendGeneralMessage signs message for peerSession and sends it on that session.
func (p *Peer) sendGeneralMessage(ctx context.Context, message []byte, peerSession *PeerSession) error {
	// Create a nonce for this request
	requestNonce := string(utils.RandomBase64(32))

	// Get identity key
	identityKeyResult, err := p.wallet.GetPublicKey(ctx, wallet.GetPublicKeyArgs{
		IdentityKey:    true,
		EncryptionArgs: wallet.EncryptionArgs{},
	}, "auth-peer")
	if err != nil {
		return fmt.Errorf("failed to get identity key: %w", err)
	}

	// Create general message
	generalMessage := &AuthMessage{
		Version:     AUTH_VERSION,
		MessageType: MessageTypeGeneral,
		IdentityKey: identityKeyResult.PublicKey,
		Nonce:       requestNonce,
		YourNonce:   peerSession.PeerNonce,
		Payload:     message,
	}

	// Sign the message
	sigResult, err := p.wallet.CreateSignature(ctx, wallet.CreateSignatureArgs{
		EncryptionArgs: wallet.EncryptionArgs{
			ProtocolID: wallet.Protocol{
				// SecurityLevel set to 2 (SecurityLevelEveryAppAndCounterparty) as specified in BRC-31 (Authrite)
				SecurityLevel: wallet.SecurityLevelEveryAppAndCounterparty,
				Protocol:      AUTH_PROTOCOL_ID,
			},
			KeyID: p.keyID(requestNonce, peerSession.PeerNonce),
			Counterparty: wallet.Counterparty{
				Type:         wallet.CounterpartyTypeOther,
				Counterparty: peerSession.PeerIdentityKey,
			},
		},
		Data: message,
	}, "auth-peer")
	if err != nil {
		return fmt.Errorf("failed to sign message: %w", err)
	}

	generalMessage.Signature = sigResult.Signature.Serialize()

	// Update session timestamp
	peerSession.TouchLastUpdate()
	p.sessionManager.UpdateSession(peerSession)

	// Update last interacted peer if auto-persist is enabled
	if p.autoPersistLastSession {
		p.lastInteractedWithPeer.Store(peerSession.PeerIdentityKey)
	}

	// Send the message
	err = p.transport.Send(ctx, generalMessage)
	if err != nil {
		return fmt.Errorf("failed to send message to peer %s: %w", peerSession.PeerIdentityKey.ToDERHex(), err)
	}

	return nil
}

// GetAuthenticatedSession retrieves or creates an authenticated session with a peer
func (p *Peer) GetAuthenticatedSession(ctx context.Context, identityKey *ec.PublicKey, maxWaitTimeMs int) (*PeerSession, error) {
	// If we have an existing authenticated session, return it
	if identityKey != nil {
		session, _ := p.sessionManager.GetSession(identityKey.ToDERHex())
		if session != nil && session.IsAuthenticated {
			if p.autoPersistLastSession {
				p.lastInteractedWithPeer.Store(identityKey)
			}
			return session, nil
		}
	}

	// No valid session, initiate handshake
	session, err := p.initiateHandshake(ctx, identityKey, maxWaitTimeMs)
	if err != nil {
		return nil, err
	}

	if p.autoPersistLastSession {
		p.lastInteractedWithPeer.Store(identityKey)
	}

	return session, nil
}

// initiateHandshake starts the mutual authentication handshake with a peer
func (p *Peer) initiateHandshake(ctx context.Context, peerIdentityKey *ec.PublicKey, maxWaitTimeMs int) (*PeerSession, error) {
	sessionNonce, err := utils.CreateNonce(ctx, p.wallet, wallet.Counterparty{Type: wallet.CounterpartyTypeSelf})
	if err != nil {
		return nil, NewAuthError("failed to create session nonce", err)
	}

	// Add a preliminary session entry (not yet authenticated)
	session := &PeerSession{
		IsAuthenticated: false,
		SessionNonce:    sessionNonce,
		PeerIdentityKey: peerIdentityKey,
		LastUpdate:      time.Now().UnixMilli(),
	}

	err = p.sessionManager.AddSession(session)
	if err != nil {
		return nil, NewAuthError("failed to add session", err)
	}

	// Get our identity key to include in the initial request
	pubKey, err := p.wallet.GetPublicKey(ctx, wallet.GetPublicKeyArgs{
		IdentityKey:    true,
		EncryptionArgs: wallet.EncryptionArgs{
			// No specific protocol or key ID needed for identity key
		},
	}, "auth-peer")
	if err != nil {
		return nil, NewAuthError("failed to get identity key", err)
	}

	// Create and send the initial request message
	initialRequest := &AuthMessage{
		Version:               AUTH_VERSION,
		MessageType:           MessageTypeInitialRequest,
		IdentityKey:           pubKey.PublicKey,
		Nonce:                 "", // No nonce for initial request
		InitialNonce:          sessionNonce,
		RequestedCertificates: *p.CertificatesToRequest,
	}

	// Set up channels for async response handling
	responseChan := make(chan struct{}, 1)

	// Register a callback for the response
	callbackID := p.callbackIdCounter.Add(1)

	p.callbacksMu.Lock()
	p.onInitialResponseReceivedCallbacks[callbackID] = InitialResponseCallback{
		Callback: func(peerNonce string) error {
			responseChan <- struct{}{}
			return nil
		},
		SessionNonce: sessionNonce,
	}
	p.callbacksMu.Unlock()

	// TODO: replace maxWait with simply context with timeout
	ctxWithTimeout, cancel := context.WithTimeout(ctx, time.Duration(maxWaitTimeMs)*time.Millisecond)
	defer cancel()

	// Send the initial request
	err = p.transport.Send(ctx, initialRequest)
	if err != nil {
		close(responseChan)
		p.StopListeningForInitialResponse(callbackID)
		return nil, NewAuthError("failed to send initial request", err)
	}

	// Wait for response or timeout
	select {
	case <-responseChan:
		close(responseChan)
		p.StopListeningForInitialResponse(callbackID)
		return session, nil
	case <-ctxWithTimeout.Done():
		p.StopListeningForInitialResponse(callbackID)
		return nil, ErrTimeout
	}
}

// classifyVerifySignatureFailure turns a failed wallet.VerifySignature call
// into ErrInvalidSignature when the wallet reports the signature itself was
// invalid, and otherwise returns the failure unchanged so callers can still
// tell a genuinely bad signature apart from an internal/wallet error (a
// missing key, a transport failure, etc). A wallet may report an invalid
// signature either by returning a non-nil error wrapping
// wallet.ErrInvalidSignature (as wallet.ProtoWallet does, matching the TS
// reference's ProtoWallet.verifySignature, which throws) or, for
// wallet.Interface implementations that still follow the older convention,
// by returning {Valid: false} with a nil error. It returns nil when the
// signature verified successfully.
func classifyVerifySignatureFailure(context string, result *wallet.VerifySignatureResult, err error) error {
	if err != nil {
		if errors.Is(err, wallet.ErrInvalidSignature) {
			return fmt.Errorf("%s - %w", context, ErrInvalidSignature)
		}
		return fmt.Errorf("unable to verify signature in %s: %w", context, err)
	}
	if !result.Valid {
		return fmt.Errorf("%s - %w", context, ErrInvalidSignature)
	}
	return nil
}

// checkSessionPeer rejects a message whose sender is not the peer of the
// session its YourNonce names. Handlers look the session up by YourNonce but
// verify the signature against the sender's own key, so without this check
// anyone who learns a session nonce could sign with their own key and have the
// message accepted on another identity's session.
//
// allowUnboundPeer lets a session that has no peer identity yet through. That
// happens only on the initiator side of a handshake started without an
// identity key: the responder may send its certificate response before its
// initial response, which is what records the peer's identity on the session.
// The initial response passes it too, since binding that session is its job.
func checkSessionPeer(session *PeerSession, senderPublicKey *ec.PublicKey, allowUnboundPeer bool, context string) error {
	if senderPublicKey == nil {
		return fmt.Errorf("%s - identity key is required - %w", context, ErrInvalidMessage)
	}
	if session.PeerIdentityKey == nil {
		if allowUnboundPeer {
			return nil
		}
		return fmt.Errorf("%s - %w: session has no peer identity", context, ErrSessionPeerMismatch)
	}
	if !session.PeerIdentityKey.IsEqual(senderPublicKey) {
		return fmt.Errorf("%s - %w", context, ErrSessionPeerMismatch)
	}
	return nil
}

// claimMessageNonce atomically marks messageNonce as consumed for the
// session identified by sessionNonce, mirroring the TS reference's
// Peer#claimIncomingMessageNonce (backed by SessionManager.claimMessageNonce)
// for BRC-103 replay protection.
func (p *Peer) claimMessageNonce(sessionNonce, messageNonce, context string) error {
	if messageNonce == "" {
		return fmt.Errorf("%s - %w: message nonce is required", context, ErrInvalidNonce)
	}
	if !p.nonceClaimer.ClaimMessageNonce(sessionNonce, messageNonce) {
		return fmt.Errorf("%s - %w", context, ErrReplayedNonce)
	}
	return nil
}

// claimInitialRequestNonce atomically marks initialNonce as consumed for the
// (unsigned, not-yet-authenticated) claimed identityKey, mirroring the TS
// reference's Peer#claimInitialRequestNonce.
func (p *Peer) claimInitialRequestNonce(identityKey, initialNonce string) error {
	if !p.nonceClaimer.ClaimInitialRequestNonce(identityKey, initialNonce) {
		return fmt.Errorf("initial request - %w", ErrReplayedNonce)
	}
	return nil
}

// handleIncomingMessage processes incoming authentication messages
func (p *Peer) handleIncomingMessage(ctx context.Context, message *AuthMessage) error {
	if message == nil {
		return ErrInvalidMessage
	}

	if message.Version != AUTH_VERSION {
		return fmt.Errorf("invalid or unsupported message auth version! Received: %s, expected: %s", message.Version, AUTH_VERSION)
	}

	// Extract the sender's identity key
	// Handle different message types
	switch message.MessageType {
	case MessageTypeInitialRequest:
		if err := p.handleInitialRequest(ctx, message, message.IdentityKey); err != nil {
			p.logger.Error("Error handling initial request", "error", err)
			return err
		}
		return nil
	case MessageTypeInitialResponse:
		if err := p.handleInitialResponse(ctx, message, message.IdentityKey); err != nil {
			p.logger.Error("Error handling initial response", "error", err)
			return err
		}
		return nil
	case MessageTypeCertificateRequest:
		if err := p.handleCertificateRequest(ctx, message, message.IdentityKey); err != nil {
			p.logger.Error("Error handling certificate request", "error", err)
			return err
		}
		return nil
	case MessageTypeCertificateResponse:
		if err := p.handleCertificateResponse(ctx, message, message.IdentityKey); err != nil {
			p.logger.Error("Error handling certificate response", "error", err)
			return err
		}
		return nil
	case MessageTypeGeneral:
		if err := p.handleGeneralMessage(ctx, message, message.IdentityKey); err != nil {
			p.logger.Error("Error handling general message", "error", err)
			return err
		}
		return nil
	default:
		p.logger.Error("Unknown message type", "messageType", message.MessageType)
		return fmt.Errorf("unknown message type: %s", message.MessageType)
	}
}

// handleInitialRequest processes an initial authentication request
func (p *Peer) handleInitialRequest(ctx context.Context, message *AuthMessage, senderPublicKey *ec.PublicKey) error {
	// Validate the request has an initial nonce
	if message.InitialNonce == "" {
		return ErrInvalidNonce
	}

	// Reject a replayed (unsigned) initial request before doing any wallet
	// work, mirroring the TS reference's processInitialRequest.
	if senderPublicKey == nil {
		return fmt.Errorf("initial request - identity key is required - %w", ErrInvalidMessage)
	}
	if err := p.claimInitialRequestNonce(senderPublicKey.ToDERHex(), message.InitialNonce); err != nil {
		return err
	}

	// Create our session nonce
	ourNonce, err := utils.CreateNonce(ctx, p.wallet, wallet.Counterparty{
		Type: wallet.CounterpartyTypeSelf,
	})
	if err != nil {
		return NewAuthError("failed to create session nonce", err)
	}

	// Add a new authenticated session
	session := &PeerSession{
		IsAuthenticated: true,
		SessionNonce:    ourNonce,
		PeerNonce:       message.InitialNonce,
		PeerIdentityKey: senderPublicKey,
		LastUpdate:      time.Now().UnixMilli(),
	}

	// in case we need ceritificates set current isAuthenticated status to false
	if p.CertificatesToRequest != nil && len(p.CertificatesToRequest.CertificateTypes) > 0 {
		session.IsAuthenticated = false
	}

	err = p.sessionManager.AddSession(session)
	if err != nil {
		return NewAuthError("failed to add session", err)
	}

	// Get our identity key for the response
	identityKeyResult, err := p.wallet.GetPublicKey(ctx, wallet.GetPublicKeyArgs{
		IdentityKey:    true,
		EncryptionArgs: wallet.EncryptionArgs{},
	}, "auth-peer")
	if err != nil {
		return NewAuthError("failed to get identity key", err)
	}

	// Create certificates if requested
	var certs []*certificates.VerifiableCertificate
	if len(message.RequestedCertificates.Certifiers) > 0 || len(message.RequestedCertificates.CertificateTypes) > 0 {
		err = p.sendCertificates(ctx, message)
		if err != nil {
			return fmt.Errorf("failed to prepare verifiable certificates for handshake initiator: %w", err)
		}
	}

	// Create and send initial response
	response := &AuthMessage{
		Version:               AUTH_VERSION,
		MessageType:           MessageTypeInitialResponse,
		IdentityKey:           identityKeyResult.PublicKey,
		Nonce:                 ourNonce,
		YourNonce:             message.InitialNonce,
		InitialNonce:          session.SessionNonce,
		Certificates:          certs,
		RequestedCertificates: *p.CertificatesToRequest,
	}

	// Decode the nonces first before concatenating
	initialNonceBytes, err := base64.StdEncoding.DecodeString(message.InitialNonce)
	if err != nil {
		return NewAuthError("failed to decode initial nonce", err)
	}
	sessionNonceBytes, err := base64.StdEncoding.DecodeString(session.SessionNonce)
	if err != nil {
		return NewAuthError("failed to decode session nonce", err)
	}
	// Concatenate the decoded bytes
	sigData := append(initialNonceBytes, sessionNonceBytes...)

	args := wallet.CreateSignatureArgs{
		EncryptionArgs: wallet.EncryptionArgs{
			ProtocolID: wallet.Protocol{
				// SecurityLevel set to 2 (SecurityLevelEveryAppAndCounterparty) as specified in BRC-31 (Authrite)
				SecurityLevel: wallet.SecurityLevelEveryAppAndCounterparty,
				Protocol:      AUTH_PROTOCOL_ID,
			},
			KeyID: p.keyID(message.InitialNonce, session.SessionNonce),
			Counterparty: wallet.Counterparty{
				Type:         wallet.CounterpartyTypeOther,
				Counterparty: message.IdentityKey,
			},
		},
		Data: sigData,
	}

	sigResult, err := p.wallet.CreateSignature(ctx, args, "")
	if err != nil {
		return NewAuthError("failed to sign initial response", err)
	}

	response.Signature = sigResult.Signature.Serialize()

	// Send the response
	return p.transport.Send(ctx, response)
}

// handleInitialResponse processes the response to our initial authentication request
func (p *Peer) handleInitialResponse(ctx context.Context, message *AuthMessage, senderPublicKey *ec.PublicKey) error {
	valid, err := utils.VerifyNonce(ctx, message.YourNonce, p.wallet, wallet.Counterparty{Type: wallet.CounterpartyTypeSelf})
	if err != nil {
		return fmt.Errorf("failed to validate nonce: %w", err)
	}
	if !valid {
		return ErrInvalidNonce
	}

	session, err := p.sessionManager.GetSession(message.YourNonce)
	if err != nil || session == nil {
		return ErrSessionNotFound
	}
	// A session that already has a peer (the identity the caller asked for,
	// or the one an earlier handshake bound) must not be rebound to another.
	if peerErr := checkSessionPeer(session, senderPublicKey, true, "initial response"); peerErr != nil {
		return peerErr
	}

	// Decode the nonces first before concatenating
	initialNonceBytes, err := base64.StdEncoding.DecodeString(message.InitialNonce)
	if err != nil {
		return NewAuthError("failed to decode initial nonce", err)
	}
	sessionNonceBytes, err := base64.StdEncoding.DecodeString(session.SessionNonce)
	if err != nil {
		return NewAuthError("failed to decode session nonce", err)
	}
	// Concatenate the decoded bytes
	sigData := append(sessionNonceBytes, initialNonceBytes...)

	signature, err := ec.ParseSignature(message.Signature)
	if err != nil {
		return NewAuthError("failed to parse signature", err)
	}

	verifyResult, err := p.wallet.VerifySignature(ctx, wallet.VerifySignatureArgs{
		Data:      sigData,
		Signature: signature,
		EncryptionArgs: wallet.EncryptionArgs{
			ProtocolID: wallet.Protocol{
				// SecurityLevel set to 2 (SecurityLevelEveryAppAndCounterparty) as specified in BRC-31 (Authrite)
				SecurityLevel: wallet.SecurityLevelEveryAppAndCounterparty,
				Protocol:      AUTH_PROTOCOL_ID,
			},
			KeyID: p.keyID(session.SessionNonce, message.InitialNonce),
			Counterparty: wallet.Counterparty{
				Type:         wallet.CounterpartyTypeOther,
				Counterparty: message.IdentityKey,
			},
		},
	}, "")
	if verifyErr := classifyVerifySignatureFailure("initial response", verifyResult, err); verifyErr != nil {
		return verifyErr
	}

	if claimErr := p.claimMessageNonce(session.SessionNonce, message.InitialNonce, "initial response"); claimErr != nil {
		return claimErr
	}

	session.PeerNonce = message.InitialNonce
	session.PeerIdentityKey = message.IdentityKey
	session.TouchLastUpdate()

	// Check if we require certificates from the peer
	needsCerts := p.CertificatesToRequest != nil && len(p.CertificatesToRequest.CertificateTypes) > 0

	if !needsCerts {
		// No certificates required, authenticate immediately
		session.IsAuthenticated = true
	} else if len(message.Certificates) > 0 {
		// Create utils.AuthMessage from our message
		utilsMessage := &AuthMessage{
			IdentityKey:  message.IdentityKey,
			Certificates: message.Certificates,
		}

		// Convert our RequestedCertificateSet to utils.RequestedCertificateSet
		utilsRequestedCerts := &utils.RequestedCertificateSet{
			Certifiers: p.CertificatesToRequest.Certifiers,
		}

		// Convert map type
		certTypes := make(utils.RequestedCertificateTypeIDAndFieldList)
		for k, v := range p.CertificatesToRequest.CertificateTypes {
			certTypes[k] = v
		}
		utilsRequestedCerts.CertificateTypes = certTypes

		// Call ValidateCertificates with proper types
		err = ValidateCertificates(
			ctx,
			p.wallet,
			utilsMessage,
			utilsRequestedCerts,
		)
		if err != nil {
			return NewAuthError("invalid certificates", err)
		}

		// Certificates validated successfully, authenticate the session
		session.IsAuthenticated = true

		p.callbacksMu.RLock()
		callbacks := make([]OnCertificateReceivedCallback, 0, len(p.onCertificateReceivedCallbacks))
		for _, callback := range p.onCertificateReceivedCallbacks {
			callbacks = append(callbacks, callback)
		}
		p.callbacksMu.RUnlock()

		for _, callback := range callbacks {
			callbackErr := callback(ctx, senderPublicKey, message.Certificates)
			if callbackErr != nil {
				return NewAuthError("certificate received callback error", callbackErr)
			}
		}
	} else {
		// Certificates required but not provided, leave IsAuthenticated = false
		session.IsAuthenticated = false
	}

	p.sessionManager.UpdateSession(session)

	p.lastInteractedWithPeer.Store(message.IdentityKey)

	for id, callback := range p.getInitialResponseCallbacks() {
		if callback.SessionNonce == session.SessionNonce {
			// Call the initial response callback with the peer's nonce
			callbackErr := callback.Callback(session.SessionNonce)
			p.StopListeningForInitialResponse(id)
			if callbackErr != nil {
				return NewAuthError("initial response received callback error", callbackErr)
			}
		}
	}

	// The peer might also request certificates from us
	if len(message.RequestedCertificates.Certifiers) > 0 || len(message.RequestedCertificates.CertificateTypes) > 0 {
		err = p.sendCertificates(ctx, message)
		if err != nil {
			return NewAuthError("failed to send requested certificates", err)
		}
	}

	return nil
}

func (p *Peer) sendCertificates(ctx context.Context, message *AuthMessage) error {
	p.callbacksMu.RLock()
	hasCallbacks := len(p.onCertificateRequestReceivedCallbacks) > 0
	if hasCallbacks {
		callbacks := make([]OnCertificateRequestReceivedCallback, 0, len(p.onCertificateRequestReceivedCallbacks))
		for _, callback := range p.onCertificateRequestReceivedCallbacks {
			callbacks = append(callbacks, callback)
		}
		p.callbacksMu.RUnlock()

		for _, callback := range callbacks {
			err := callback(ctx, message.IdentityKey, message.RequestedCertificates)
			if err != nil {
				return fmt.Errorf("on certificate request callback failed: %w", err)
			}
		}
		return nil
	}
	p.callbacksMu.RUnlock()

	certs, err := utils.GetVerifiableCertificates(
		ctx,
		&utils.GetVerifiableCertificatesOptions{
			Wallet:                p.wallet,
			RequestedCertificates: &message.RequestedCertificates,
			VerifierIdentityKey:   message.IdentityKey,
		},
	)
	if err != nil {
		return fmt.Errorf("failed to get verifiable certificates: %w", err)
	}

	err = p.SendCertificateResponse(ctx, message.IdentityKey, certs)
	if err != nil {
		return fmt.Errorf("failed to send certificate response: %w", err)
	}

	return nil
}

// handleCertificateRequest processes a certificate request message
func (p *Peer) handleCertificateRequest(ctx context.Context, message *AuthMessage, senderPublicKey *ec.PublicKey) error {
	valid, err := utils.VerifyNonce(ctx, message.YourNonce, p.wallet, wallet.Counterparty{Type: wallet.CounterpartyTypeSelf})
	if err != nil {
		return fmt.Errorf("failed to validate nonce: %w", err)
	}
	if !valid {
		return ErrInvalidNonce
	}

	// Validate the session exists and is authenticated
	// Use YourNonce to look up the session, which uniquely identifies the correct session
	// even when multiple devices share the same identity key
	session, err := p.sessionManager.GetSession(message.YourNonce)
	if err != nil || session == nil {
		return ErrSessionNotFound
	}
	if peerErr := checkSessionPeer(session, senderPublicKey, true, "certificate request"); peerErr != nil {
		return peerErr
	}

	// Update session timestamp
	session.TouchLastUpdate()
	p.sessionManager.UpdateSession(session)

	// Convert json of requested certificates to bytes for verification
	certRequestData, err := json.Marshal(message.RequestedCertificates)
	if err != nil {
		return fmt.Errorf("failed to serialize certificate request data: %w", err)
	}

	// Try to parse the signature
	signature, err := ec.ParseSignature(message.Signature)
	if err != nil {
		return NewAuthError("failed to parse signature", err)
	}

	// Verify signature
	verifyResult, err := p.wallet.VerifySignature(ctx, wallet.VerifySignatureArgs{
		EncryptionArgs: wallet.EncryptionArgs{
			ProtocolID: wallet.Protocol{
				// SecurityLevel set to 2 (SecurityLevelEveryAppAndCounterparty) as specified in BRC-31 (Authrite)
				SecurityLevel: wallet.SecurityLevelEveryAppAndCounterparty,
				Protocol:      AUTH_PROTOCOL_ID,
			},
			KeyID: p.keyID(message.Nonce, session.SessionNonce),
			Counterparty: wallet.Counterparty{
				Type:         wallet.CounterpartyTypeOther,
				Counterparty: senderPublicKey,
			},
		},
		Data:      certRequestData,
		Signature: signature,
	}, "")
	if verifyErr := classifyVerifySignatureFailure("certificate request", verifyResult, err); verifyErr != nil {
		return verifyErr
	}

	if claimErr := p.claimMessageNonce(session.SessionNonce, message.Nonce, "certificate request"); claimErr != nil {
		return claimErr
	}

	if len(message.RequestedCertificates.Certifiers) > 0 || len(message.RequestedCertificates.CertificateTypes) > 0 {
		err = p.sendCertificates(ctx, message)
		if err != nil {
			return NewAuthError("failed to send requested certificates", err)
		}
	}

	return nil
}

// handleCertificateResponse processes a certificate response message
func (p *Peer) handleCertificateResponse(ctx context.Context, message *AuthMessage, senderPublicKey *ec.PublicKey) error {
	valid, err := utils.VerifyNonce(ctx, message.YourNonce, p.wallet, wallet.Counterparty{Type: wallet.CounterpartyTypeSelf})
	if err != nil {
		return fmt.Errorf("failed to validate nonce: %w", err)
	}
	if !valid {
		return ErrInvalidNonce
	}

	// Validate the session exists and is authenticated
	// Use YourNonce to look up the session, which uniquely identifies the correct session
	// even when multiple devices share the same identity key
	session, err := p.sessionManager.GetSession(message.YourNonce)
	if err != nil || session == nil {
		return ErrSessionNotFound
	}
	if peerErr := checkSessionPeer(session, senderPublicKey, true, "certificate response"); peerErr != nil {
		return peerErr
	}

	// Update session timestamp
	session.TouchLastUpdate()
	p.sessionManager.UpdateSession(session)

	// Convert json of certificates to bytes for verification
	certData, err := json.Marshal(message.Certificates)
	if err != nil {
		return fmt.Errorf("failed to serialize certificate data: %w", err)
	}

	// Try to parse the signature
	signature, err := ec.ParseSignature(message.Signature)
	if err != nil {
		return NewAuthError("failed to parse signature", err)
	}

	// Verify signature
	verifyResult, err := p.wallet.VerifySignature(ctx, wallet.VerifySignatureArgs{
		EncryptionArgs: wallet.EncryptionArgs{
			ProtocolID: wallet.Protocol{
				// SecurityLevel set to 2 (SecurityLevelEveryAppAndCounterparty) as specified in BRC-31 (Authrite)
				SecurityLevel: wallet.SecurityLevelEveryAppAndCounterparty,
				Protocol:      AUTH_PROTOCOL_ID,
			},
			KeyID: p.keyID(message.Nonce, session.SessionNonce),
			Counterparty: wallet.Counterparty{
				Type:         wallet.CounterpartyTypeOther,
				Counterparty: senderPublicKey,
			},
		},
		Data:      certData,
		Signature: signature,
	}, "")
	if verifyErr := classifyVerifySignatureFailure("certificate response", verifyResult, err); verifyErr != nil {
		return verifyErr
	}

	if claimErr := p.claimMessageNonce(session.SessionNonce, message.Nonce, "certificate response"); claimErr != nil {
		return claimErr
	}

	// Process certificates if included
	if len(message.Certificates) > 0 {
		// Create utils.AuthMessage from our message
		utilsMessage := &AuthMessage{
			IdentityKey:  message.IdentityKey,
			Certificates: message.Certificates,
		}

		// Convert our RequestedCertificateSet to utils.RequestedCertificateSet
		utilsRequestedCerts := &utils.RequestedCertificateSet{
			Certifiers: p.CertificatesToRequest.Certifiers,
		}

		// Convert map type
		certTypes := make(utils.RequestedCertificateTypeIDAndFieldList)
		for k, v := range p.CertificatesToRequest.CertificateTypes {
			certTypes[k] = v
		}
		utilsRequestedCerts.CertificateTypes = certTypes

		// Call ValidateCertificates with proper types
		err := ValidateCertificates(
			ctx,
			p.wallet, // Type assertion to wallet.Interface
			utilsMessage,
			utilsRequestedCerts,
		)
		if err != nil {
			return errors.Join(ErrCertificateValidation, err)
		}

		// Certificates validated successfully, authenticate the session
		session.IsAuthenticated = true
		session.TouchLastUpdate()
		p.sessionManager.UpdateSession(session)

		// TODO: maybe it should by default (if no callback) check if there are all required certificates
		// Notify certificate listeners
		p.callbacksMu.RLock()
		callbacks := make([]OnCertificateReceivedCallback, 0, len(p.onCertificateReceivedCallbacks))
		for _, callback := range p.onCertificateReceivedCallbacks {
			callbacks = append(callbacks, callback)
		}
		p.callbacksMu.RUnlock()

		for _, callback := range callbacks {
			err := callback(ctx, senderPublicKey, message.Certificates)
			if err != nil {
				return fmt.Errorf("certificate received callback error: %w", err)
			}
		}
	}

	return nil
}

// handleGeneralMessage processes a general message
func (p *Peer) handleGeneralMessage(ctx context.Context, message *AuthMessage, senderPublicKey *ec.PublicKey) error {
	valid, err := utils.VerifyNonce(ctx, message.YourNonce, p.wallet, wallet.Counterparty{Type: wallet.CounterpartyTypeSelf})
	if err != nil {
		return fmt.Errorf("failed to validate nonce: %w", err)
	}
	if !valid {
		return ErrInvalidNonce
	}

	// Validate the session exists and is authenticated
	// Use YourNonce to look up the session, which uniquely identifies the correct session
	// even when multiple devices share the same identity key
	session, err := p.sessionManager.GetSession(message.YourNonce)
	if err != nil || session == nil {
		return ErrSessionNotFound
	}

	// Block general messages until session is authenticated
	if !session.IsAuthenticated {
		return ErrNotAuthenticated
	}

	if peerErr := checkSessionPeer(session, senderPublicKey, false, "general message"); peerErr != nil {
		return peerErr
	}

	// Try to parse the signature
	signature, err := ec.ParseSignature(message.Signature)
	if err != nil {
		return NewAuthError("failed to parse signature", err)
	}

	// Verify signature
	verifySigArgs := wallet.VerifySignatureArgs{
		EncryptionArgs: wallet.EncryptionArgs{
			ProtocolID: wallet.Protocol{
				// SecurityLevel set to 2 (SecurityLevelEveryAppAndCounterparty) as specified in BRC-31 (Authrite)
				SecurityLevel: wallet.SecurityLevelEveryAppAndCounterparty,
				Protocol:      AUTH_PROTOCOL_ID,
			},
			KeyID: p.keyID(message.Nonce, session.SessionNonce),
			Counterparty: wallet.Counterparty{
				Type:         wallet.CounterpartyTypeOther,
				Counterparty: senderPublicKey,
			},
		},
		Data:      message.Payload,
		Signature: signature,
	}
	verifyResult, err := p.wallet.VerifySignature(ctx, verifySigArgs, "")
	if verifyErr := classifyVerifySignatureFailure("general message", verifyResult, err); verifyErr != nil {
		return verifyErr
	}

	if claimErr := p.claimMessageNonce(session.SessionNonce, message.Nonce, "general message"); claimErr != nil {
		return claimErr
	}

	// Update session timestamp
	session.TouchLastUpdate()
	p.sessionManager.UpdateSession(session)

	// Update last interacted peer
	if p.autoPersistLastSession {
		p.lastInteractedWithPeer.Store(senderPublicKey)
	}

	// Notify general message listeners
	p.callbacksMu.RLock()
	callbacks := make([]OnGeneralMessageReceivedCallback, 0, len(p.onGeneralMessageReceivedCallbacks))
	for _, callback := range p.onGeneralMessageReceivedCallbacks {
		callbacks = append(callbacks, callback)
	}
	p.callbacksMu.RUnlock()

	for _, callback := range callbacks {
		err := callback(ctx, senderPublicKey, message.Payload)
		if err != nil {
			// Log callback error but continue
			p.logger.Warn("General message callback error", "error", err)
		}
	}

	return nil
}

// RequestCertificates sends a certificate request to a peer
func (p *Peer) RequestCertificates(ctx context.Context, identityKey *ec.PublicKey, certificateRequirements utils.RequestedCertificateSet, maxWaitTime int) error {
	peerSession, err := p.GetAuthenticatedSession(ctx, identityKey, maxWaitTime)
	if err != nil {
		return fmt.Errorf("failed to get authenticated session: %w", err)
	}

	// Create a nonce for this request. Like a general message's nonce (and
	// unlike the session-establishing initialNonce/yourNonce), this is a
	// fresh 32-byte random value per request, matching the TS reference's
	// requestCertificates (toBase64(Random(32))) and the wire's
	// certificateRequest.nonce size (BRC-103 AuthMessageValidation).
	requestNonce := string(utils.RandomBase64(32))

	// Get identity key
	identityKeyResult, err := p.wallet.GetPublicKey(ctx, wallet.GetPublicKeyArgs{
		IdentityKey: true,
	}, "")
	if err != nil {
		return fmt.Errorf("failed to get identity key: %w", err)
	}

	// Create certificate request message. initialNonce carries our session
	// nonce, as the TS reference does, so the recipient can look the session
	// up the same way it does for a general message.
	certRequest := &AuthMessage{
		Version:               AUTH_VERSION,
		MessageType:           MessageTypeCertificateRequest,
		IdentityKey:           identityKeyResult.PublicKey,
		Nonce:                 requestNonce,
		InitialNonce:          peerSession.SessionNonce,
		YourNonce:             peerSession.PeerNonce,
		RequestedCertificates: certificateRequirements,
	}

	// Marshal the certificate requirements to match TypeScript
	certRequestData, err := json.Marshal(certificateRequirements)
	if err != nil {
		return fmt.Errorf("failed to serialize certificate request data: %w", err)
	}

	// Sign the request
	sigResult, err := p.wallet.CreateSignature(ctx, wallet.CreateSignatureArgs{
		EncryptionArgs: wallet.EncryptionArgs{
			ProtocolID: wallet.Protocol{
				// SecurityLevel set to 2 (SecurityLevelEveryAppAndCounterparty) as specified in BRC-31 (Authrite)
				SecurityLevel: wallet.SecurityLevelEveryAppAndCounterparty,
				Protocol:      AUTH_PROTOCOL_ID,
			},
			KeyID: p.keyID(requestNonce, peerSession.PeerNonce),
			Counterparty: wallet.Counterparty{
				Type:         wallet.CounterpartyTypeOther,
				Counterparty: identityKey,
			},
		},
		// Sign the certificate request data, as in TypeScript
		Data: certRequestData,
	}, "")
	if err != nil {
		return fmt.Errorf("failed to sign certificate request: %w", err)
	}

	certRequest.Signature = sigResult.Signature.Serialize()

	// Send the request
	err = p.transport.Send(ctx, certRequest)
	if err != nil {
		return fmt.Errorf("failed to send certificate request: %w", err)
	}

	// Update session timestamp
	peerSession.TouchLastUpdate()
	p.sessionManager.UpdateSession(peerSession)

	// Update last interacted peer
	if p.autoPersistLastSession {
		p.lastInteractedWithPeer.Store(identityKey)
	}

	return nil
}

// SendCertificateResponse sends certificates back to a peer in response to a request
func (p *Peer) SendCertificateResponse(ctx context.Context, identityKey *ec.PublicKey, certificates []*certificates.VerifiableCertificate) error {
	peerSession, err := p.GetAuthenticatedSession(ctx, identityKey, 0)
	if err != nil {
		return fmt.Errorf("failed to get authenticated session: %w", err)
	}

	// Create a nonce for this response. Like a general message's nonce, this
	// is a fresh 32-byte random value per response, matching the TS
	// reference's sendCertificateResponse (toBase64(Random(32))) and the
	// wire's certificateResponse.nonce size (BRC-103 AuthMessageValidation).
	responseNonce := string(utils.RandomBase64(32))

	// Get identity key
	identityKeyResult, err := p.wallet.GetPublicKey(ctx, wallet.GetPublicKeyArgs{
		IdentityKey: true,
	}, "")
	if err != nil {
		return fmt.Errorf("failed to get identity key: %w", err)
	}

	// Create certificate response message. initialNonce carries our session
	// nonce, as the TS reference does.
	certResponse := &AuthMessage{
		Version:      AUTH_VERSION,
		MessageType:  MessageTypeCertificateResponse,
		IdentityKey:  identityKeyResult.PublicKey,
		Nonce:        responseNonce,
		InitialNonce: peerSession.SessionNonce,
		YourNonce:    peerSession.PeerNonce,
		Certificates: certificates,
	}

	// Marshal the certificates data to match TypeScript
	certData, err := json.Marshal(certificates)
	if err != nil {
		return fmt.Errorf("failed to serialize certificate data: %w", err)
	}

	// Sign the response
	sigResult, err := p.wallet.CreateSignature(ctx, wallet.CreateSignatureArgs{
		EncryptionArgs: wallet.EncryptionArgs{
			ProtocolID: wallet.Protocol{
				// SecurityLevel set to 2 (SecurityLevelEveryAppAndCounterparty) as specified in BRC-31 (Authrite)
				SecurityLevel: wallet.SecurityLevelEveryAppAndCounterparty,
				Protocol:      AUTH_PROTOCOL_ID,
			},
			KeyID: p.keyID(responseNonce, peerSession.PeerNonce),
			Counterparty: wallet.Counterparty{
				Type:         wallet.CounterpartyTypeOther,
				Counterparty: identityKey,
			},
		},
		Data: certData,
	}, "")
	if err != nil {
		return fmt.Errorf("failed to sign certificate response: %w", err)
	}

	certResponse.Signature = sigResult.Signature.Serialize()

	// Send the response
	err = p.transport.Send(ctx, certResponse)
	if err != nil {
		return fmt.Errorf("failed to send certificate response: %w", err)
	}

	// Update session timestamp
	peerSession.TouchLastUpdate()
	p.sessionManager.UpdateSession(peerSession)

	// Update last interacted peer
	if p.autoPersistLastSession {
		p.lastInteractedWithPeer.Store(identityKey)
	}

	return nil
}

func (p *Peer) keyID(prefix, suffix string) string {
	return fmt.Sprintf("%s %s", prefix, suffix)
}
