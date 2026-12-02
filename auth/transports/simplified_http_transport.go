package transports

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strings"
	"sync"

	"github.com/bsv-blockchain/go-sdk/auth"
	"github.com/bsv-blockchain/go-sdk/auth/authpayload"
	"github.com/bsv-blockchain/go-sdk/auth/brc104"
	"github.com/bsv-blockchain/go-sdk/auth/utils"
	primitives "github.com/bsv-blockchain/go-sdk/primitives/ec"
)

// SimplifiedHTTPTransport implements the Transport interface for HTTP communication
type SimplifiedHTTPTransport struct {
	baseUrl     string
	client      *http.Client
	onDataFuncs []func(context.Context, *auth.AuthMessage) error
	mu          sync.Mutex
}

// SimplifiedHTTPTransportOptions represents configuration options for the transport
type SimplifiedHTTPTransportOptions struct {
	BaseURL string
	Client  *http.Client // Optional, if nil use default
}

// NewSimplifiedHTTPTransport creates a new HTTP transport instance
func NewSimplifiedHTTPTransport(options *SimplifiedHTTPTransportOptions) (*SimplifiedHTTPTransport, error) {
	if options.BaseURL == "" {
		return nil, errors.New("BaseURL is required for HTTP transport")
	}
	client := options.Client
	if client == nil {
		client = &http.Client{}
	}
	return &SimplifiedHTTPTransport{
		baseUrl: options.BaseURL,
		client:  client,
	}, nil
}

// OnData registers a callback for incoming messages
// This method will return an error only if the provided callback is nil.
// It must be called at least once before sending any messages.
func (t *SimplifiedHTTPTransport) OnData(callback func(context.Context, *auth.AuthMessage) error) error {
	if callback == nil {
		return errors.New("callback cannot be nil")
	}

	t.mu.Lock()
	defer t.mu.Unlock()
	t.onDataFuncs = append(t.onDataFuncs, callback)
	return nil
}

// GetRegisteredOnData returns the first registered callback function for handling incoming AuthMessages.
// Returns an error if no handlers are registered.
func (t *SimplifiedHTTPTransport) GetRegisteredOnData() (func(context.Context, *auth.AuthMessage) error, error) {
	t.mu.Lock()
	defer t.mu.Unlock()
	if len(t.onDataFuncs) == 0 {
		return nil, errors.New("no handlers registered")
	}

	// Return the first handler for simplicity
	return t.onDataFuncs[0], nil
}

// Send sends an AuthMessage via HTTP
func (t *SimplifiedHTTPTransport) Send(ctx context.Context, message *auth.AuthMessage) error {
	// Check if any handlers are registered
	t.mu.Lock()
	if len(t.onDataFuncs) == 0 {
		t.mu.Unlock()
		return ErrNoHandlerRegistered
	}
	t.mu.Unlock()

	if message.MessageType == auth.MessageTypeGeneral {
		return t.sendGeneralMessage(ctx, message)
	}
	return t.sendNonGeneralMessage(ctx, message)
}

func (t *SimplifiedHTTPTransport) sendNonGeneralMessage(ctx context.Context, message *auth.AuthMessage) error {
	jsonData, err := json.Marshal(message)
	if err != nil {
		return fmt.Errorf("failed to marshal auth message: %w", err)
	}

	requestURL := t.baseUrl
	if message.MessageType != auth.MessageTypeGeneral {
		requestURL = t.baseUrl + "/.well-known/auth"
	}

	req, err := http.NewRequestWithContext(ctx, http.MethodPost, requestURL, bytes.NewBuffer(jsonData))
	if err != nil {
		return fmt.Errorf("failed to create HTTP request: %w", err)
	}
	req.Header.Set("Content-Type", "application/json")

	resp, err := t.client.Do(req)
	if err != nil {
		return fmt.Errorf("failed to send HTTP request: %w", err)
	}
	defer func() { _ = resp.Body.Close() }()

	// initialRequest is the only non-general message that must be answered.
	// BRC-104 lets the peer send no further AuthMessage for the rest, and the
	// TypeScript SimplifiedFetchTransport only reads a reply to initialRequest.
	// A server that accepts certificateResponse therefore answers 200 with an
	// empty body. That completes the send, and there is nothing to dispatch.
	// A non-empty body is still parsed: the peer MAY include another message.
	allowEmpty := message.MessageType != auth.MessageTypeInitialRequest
	responseMsg, hasReply, err := t.authMessageFromNonGeneralMessageResponse(resp, allowEmpty)
	if err != nil {
		return fmt.Errorf("%s message to (%s | %s) failed: %w", message.MessageType, message.IdentityKey.ToDERHex(), requestURL, err)
	}
	if !hasReply {
		return nil
	}

	return t.notifyHandlers(ctx, &responseMsg)
}

// authMessageFromNonGeneralMessageResponse reads an AuthMessage from a
// non-general HTTP response.
//
// allowEmpty reports whether a 2xx response with no body is a successful
// exchange that carries no AuthMessage. That is true for every non-general
// message except initialRequest. Non-2xx responses are always an error.
//
// On success, the boolean is false when the response has no AuthMessage to
// dispatch. On error, the boolean is false and the AuthMessage is the zero value.
func (t *SimplifiedHTTPTransport) authMessageFromNonGeneralMessageResponse(resp *http.Response, allowEmpty bool) (auth.AuthMessage, bool, error) {
	var responseMsg auth.AuthMessage

	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		body, _ := io.ReadAll(resp.Body)
		return responseMsg, false, errors.Join(ErrHTTPServerFailedToAuthenticate, fmt.Errorf("request failed with status %d: %s", resp.StatusCode, string(body)))
	}

	// Read the body regardless of the reported Content-Length. A response
	// delivered over HTTP/2 or with chunked transfer-encoding carries no
	// Content-Length header, so resp.ContentLength is -1 (unknown). Gating the
	// read on `ContentLength > 0` silently skipped the body in that case and
	// returned a zero-value AuthMessage (Version == ""), which the peer then
	// rejected as "invalid or unsupported message auth version". This happens
	// whenever the handshake is proxied through an HTTP/2 front end (e.g.
	// Cloudflare) even though the body is fully intact.
	body, err := io.ReadAll(resp.Body)
	if err != nil {
		return responseMsg, false, fmt.Errorf("failed to read response body: %w", err)
	}

	if len(body) == 0 {
		if allowEmpty {
			return responseMsg, false, nil
		}
		return responseMsg, false, fmt.Errorf("empty response body")
	}

	if err := json.Unmarshal(body, &responseMsg); err != nil {
		return responseMsg, false, fmt.Errorf("failed to unmarshal authmessage from body (%q): %w", string(body), err)
	}

	return responseMsg, true, nil
}

func (t *SimplifiedHTTPTransport) sendGeneralMessage(ctx context.Context, message *auth.AuthMessage) error {
	// Step 1: Deserialize the payload into an HTTP request
	requestIDBytes, req, err := authpayload.ToHTTPRequest(message.Payload, authpayload.WithBaseURL(t.baseUrl))
	if err != nil {
		return fmt.Errorf("failed to deserialize request payload: %w", err)
	}

	requestID := base64.StdEncoding.EncodeToString(requestIDBytes)

	req.Header.Set(brc104.HeaderVersion, message.Version)
	req.Header.Set(brc104.HeaderIdentityKey, message.IdentityKey.ToDERHex())
	req.Header.Set(brc104.HeaderMessageType, string(message.MessageType))
	req.Header.Set(brc104.HeaderNonce, message.Nonce)
	req.Header.Set(brc104.HeaderYourNonce, message.YourNonce)
	req.Header.Set(brc104.HeaderSignature, hex.EncodeToString(message.Signature))
	req.Header.Set(brc104.HeaderRequestID, requestID)

	// Step 2: Perform the HTTP request
	resp, err := t.client.Do(req)
	if err != nil {
		return fmt.Errorf("failed to perform proxied HTTP request: %w", err)
	}
	defer func() { _ = resp.Body.Close() }()

	responseMsg, err := t.authMessageFromGeneralMessageResponse(requestIDBytes, resp)
	if err != nil {
		return err
	}

	return t.notifyHandlers(ctx, responseMsg)
}

// lostSessionBodyLimit caps how much of a non-auth error body is kept on the
// error. The body is diagnostic (often "session not found"); it is not a
// payload to forward.
const lostSessionBodyLimit = 512

// generalResponseIndicatesLostSession reports whether a general-message reply
// with no x-bsv-auth-version header is the server saying it no longer has the
// session. Status 401 is that reply. So is a body that names a missing
// session, which is how a restarted auth server answers the old yourNonce.
// A 502, 503, 504, 429, or 413 from a proxy has no auth headers either, but
// the request may already have been processed, so those stay ordinary errors.
func generalResponseIndicatesLostSession(status int, body string) bool {
	if status == http.StatusUnauthorized {
		return true
	}
	folded := strings.ToLower(body)
	return strings.Contains(folded, "session not found") || strings.Contains(folded, "session-not-found")
}

// lostServerSessionError reads the status and a short body snippet from a
// general-message response that did not carry x-bsv-auth-version.
// ErrServerLostSession is wrapped only when the reply indicates a lost session.
func lostServerSessionError(res *http.Response) error {
	body, readErr := io.ReadAll(io.LimitReader(res.Body, lostSessionBodyLimit))
	detail := strings.TrimSpace(string(body))

	var err error
	if generalResponseIndicatesLostSession(res.StatusCode, detail) {
		err = fmt.Errorf("%w (status %d)", ErrServerLostSession, res.StatusCode)
	} else {
		err = fmt.Errorf("server failed to authenticate: missing version header in response (status %d)", res.StatusCode)
	}
	if detail != "" {
		err = fmt.Errorf("%w: %s", err, detail)
	}
	if readErr != nil {
		err = fmt.Errorf("%w: %w", err, readErr)
	}
	return err
}

func (t *SimplifiedHTTPTransport) authMessageFromGeneralMessageResponse(requestID []byte, res *http.Response) (*auth.AuthMessage, error) {
	version := res.Header.Get(brc104.HeaderVersion)
	if version == "" {
		// A general request is sent only after the handshake, on an existing
		// session. A reply with no x-bsv-auth-version is not "this host does
		// not speak BRC-31" (that is ErrHTTPServerFailedToAuthenticate, from
		// the handshake). ErrServerLostSession is reserved for a 401 or a
		// session-not-found body: the reply a restarted auth server sends for
		// a yourNonce it has forgotten. Other header-less statuses stay
		// ordinary errors so the caller does not send the request again.
		return nil, lostServerSessionError(res)
	}

	responsePayload, err := authpayload.FromHTTPResponse(requestID, res)
	if err != nil {
		return nil, fmt.Errorf("failed to serialize response to payload: %w", err)
	}

	messageType := res.Header.Get(brc104.HeaderMessageType)
	if messageType != "" && messageType != string(auth.MessageTypeGeneral) {
		return nil, fmt.Errorf("unexpectedly received non-general message type %s in response to general message", messageType)
	}

	identityKey := res.Header.Get(brc104.HeaderIdentityKey)
	if identityKey == "" {
		return nil, errors.New("missing identity key header in response")
	}
	pubKey, err := primitives.PublicKeyFromString(identityKey)
	if err != nil {
		return nil, fmt.Errorf("invalid identity key format in response: %w", err)
	}

	signature := res.Header.Get(brc104.HeaderSignature)
	sigBytes, err := hex.DecodeString(signature)
	if err != nil {
		return nil, fmt.Errorf("invalid signature format in response: %w", err)
	}

	requestedCertificatesJson := res.Header.Get(brc104.HeaderRequestedCertificates)

	var requestedCertificates utils.RequestedCertificateSet
	if requestedCertificatesJson != "" {
		err = json.Unmarshal([]byte(requestedCertificatesJson), &requestedCertificates)
		if err != nil {
			return nil, fmt.Errorf("invalid format of requested certificates in response: %w", err)
		}
	}

	responseMsg := &auth.AuthMessage{
		Version:               version,
		MessageType:           auth.MessageTypeGeneral,
		IdentityKey:           pubKey,
		Nonce:                 res.Header.Get(brc104.HeaderNonce),
		YourNonce:             res.Header.Get(brc104.HeaderYourNonce),
		Signature:             sigBytes,
		RequestedCertificates: requestedCertificates,
		Payload:               responsePayload,
	}
	return responseMsg, nil
}

// notifyHandlers calls all registered callbacks with the received message
func (t *SimplifiedHTTPTransport) notifyHandlers(ctx context.Context, message *auth.AuthMessage) error {
	t.mu.Lock()
	handlers := make([]func(context.Context, *auth.AuthMessage) error, len(t.onDataFuncs))
	copy(handlers, t.onDataFuncs)
	t.mu.Unlock()

	for _, handler := range handlers {
		// Errors from handlers are not propagated to avoid breaking other handlers
		err := handler(ctx, message)
		if err != nil {
			return fmt.Errorf("failed to process %s message from peer: %w", message.MessageType, err)
		}
	}
	return nil
}
