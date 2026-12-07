package transports

import (
	"bytes"
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/bsv-blockchain/go-sdk/auth"
	"github.com/bsv-blockchain/go-sdk/auth/authpayload"
	"github.com/bsv-blockchain/go-sdk/auth/brc104"
	ec "github.com/bsv-blockchain/go-sdk/primitives/ec"
	"github.com/bsv-blockchain/go-sdk/util"
)

func TestNewSimplifiedHTTPTransport(t *testing.T) {
	// Test with valid options
	transport, err := NewSimplifiedHTTPTransport(&SimplifiedHTTPTransportOptions{
		BaseURL: "http://example.com",
	})

	require.NoError(t, err, "Expected no error")
	require.NotNil(t, transport, "Expected transport to be created")
	assert.Equal(t, "http://example.com", transport.baseUrl, "Expected URL to be 'http://example.com'")

	// Test with missing URL
	_, err = NewSimplifiedHTTPTransport(&SimplifiedHTTPTransportOptions{})
	assert.Error(t, err, "Expected error for missing URL")
}

// Helper to encode a valid general payload for the test
func encodeGeneralPayload(requestId []byte, method, path, search string, headers map[string]string, body []byte) []byte {
	w := util.NewWriter()
	w.WriteBytes(requestId)
	w.WriteString(method)
	w.WriteString(path)
	w.WriteString(search)
	w.WriteVarInt(uint64(len(headers)))
	for k, v := range headers {
		w.WriteString(k)
		w.WriteString(v)
	}
	w.WriteVarInt(uint64(len(body)))
	w.WriteBytes(body)
	return w.Buf
}

func TestSimplifiedHTTPTransportSend(t *testing.T) {
	// Create a test server
	var receivedRequest *http.Request

	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		// For 'general' messageType, expect a proxied HTTP request
		assert.Equal(t, "POST", r.Method, "Expected POST request")
		assert.Equal(t, "/test", r.URL.Path, "Expected path '/test'")
		assert.Equal(t, "application/json", r.Header.Get("Content-Type"), "Expected Content-Type 'application/json'")

		body, err := io.ReadAll(r.Body)
		assert.NoError(t, err, "Failed to read request body")
		assert.JSONEq(t, `{"foo":"bar"}`, string(body), "Expected body '{\"foo\":\"bar\"}'")

		receivedRequest = r

		w.Header().Set(brc104.HeaderVersion, "0.1")
		w.Header().Set(brc104.HeaderIdentityKey, "02dae142239f2f2b065759cd6b3599002b5a927ba533653ccdfdafd3ae262c9410")
		w.Header().Set(brc104.HeaderRequestID, r.Header.Get(brc104.HeaderRequestID))
		w.WriteHeader(http.StatusOK)
	}))
	defer server.Close()

	// Create the transport
	transport, err := NewSimplifiedHTTPTransport(&SimplifiedHTTPTransportOptions{
		BaseURL: server.URL,
	})
	if err != nil {
		t.Fatalf("Failed to create transport: %v", err)
	}

	// Create a test message
	pubKeyHex := "02bbc996771abe50be940a9cfd91d6f28a70d139f340bedc8cdd4f236e5e9c9889"
	pubKey, _ := ec.PublicKeyFromString(pubKeyHex)
	requestID := make([]byte, 32)
	copy(requestID, "test-request-id-123456789012345") // pad to 32 bytes
	payload := encodeGeneralPayload(requestID, "POST", "/test", "", map[string]string{"Content-Type": "application/json"}, []byte(`{"foo":"bar"}`))
	testMessage := &auth.AuthMessage{
		Version:     "0.1",
		MessageType: auth.MessageTypeGeneral,
		IdentityKey: pubKey,
		Payload:     payload,
	}

	// Register an OnData handler to decode and check the response payload
	responseChecked := false
	err = transport.OnData(func(ctx context.Context, msg *auth.AuthMessage) error {
		if msg.MessageType != auth.MessageTypeGeneral {
			t.Errorf("Expected response message type 'general', got '%s'", msg.MessageType)
		}

		reqIDFromResponse, res, responseErr := authpayload.ToSimplifiedHttpResponse(msg.Payload)
		require.NoError(t, responseErr, "Payload should be deserializable to response")

		assert.Equalf(t, requestID, reqIDFromResponse, "Request ID from response should match this from request")

		assert.Equal(t, http.StatusOK, res.StatusCode, "Expected status code 200")

		assert.Empty(t, res.Body, "Expected empty response body")

		responseChecked = true
		return nil
	})
	if err != nil {
		t.Errorf("Failed to register OnData handler: %v", err)
	}

	// Send the message
	err = transport.Send(context.Background(), testMessage)
	require.NoError(t, err, "Failed to send message")

	// Verify the proxied HTTP request was received
	if receivedRequest == nil {
		t.Fatal("Expected proxied HTTP request to be received by the server")
	}

	if !responseChecked {
		t.Error("OnData handler did not run or response was not checked")
	}
}

// signedRequestBody reads the body field out of a general message payload, independently of authpayload.ToHTTPRequest.
func signedRequestBody(t *testing.T, payload []byte) []byte {
	t.Helper()
	r := util.NewReader(payload)
	_, err := r.ReadBytes(brc104.RequestIDLength)
	require.NoError(t, err)
	_, err = r.ReadString() // method
	require.NoError(t, err)
	_, err = r.ReadOptionalString() // path
	require.NoError(t, err)
	_, err = r.ReadOptionalString() // search
	require.NoError(t, err)
	numHeaders, err := r.ReadVarInt()
	require.NoError(t, err)
	for range numHeaders {
		_, err = r.ReadString()
		require.NoError(t, err)
		_, err = r.ReadString()
		require.NoError(t, err)
	}
	body, err := r.ReadOptionalBytes()
	require.NoError(t, err)
	return body
}

func TestSimplifiedHTTPTransportSendsTheSignedJSONBody(t *testing.T) {
	tests := map[string]struct {
		body io.Reader
	}{
		"POST with JSON content type and no body": {
			body: nil,
		},
		"POST with explicit {} body": {
			body: bytes.NewReader([]byte(`{}`)),
		},
	}
	for name, tc := range tests {
		t.Run(name, func(t *testing.T) {
			// given:
			var wireBody []byte
			var wireContentLength int64
			var wireTransferEncoding []string

			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				var err error
				wireBody, err = io.ReadAll(r.Body)
				assert.NoError(t, err)
				wireContentLength = r.ContentLength
				wireTransferEncoding = r.TransferEncoding

				w.Header().Set(brc104.HeaderVersion, "0.1")
				w.Header().Set(brc104.HeaderIdentityKey, "02dae142239f2f2b065759cd6b3599002b5a927ba533653ccdfdafd3ae262c9410")
				w.Header().Set(brc104.HeaderRequestID, r.Header.Get(brc104.HeaderRequestID))
				w.WriteHeader(http.StatusOK)
			}))
			defer server.Close()

			transport, err := NewSimplifiedHTTPTransport(&SimplifiedHTTPTransportOptions{BaseURL: server.URL})
			require.NoError(t, err)
			require.NoError(t, transport.OnData(func(context.Context, *auth.AuthMessage) error { return nil }))

			// and: the payload is built the way AuthFetch builds it
			req, err := http.NewRequestWithContext(t.Context(), http.MethodPost, server.URL+"/test", tc.body)
			require.NoError(t, err)
			req.Header.Set("Content-Type", "application/json")

			payload, err := authpayload.FromHTTPRequest(bytes.Repeat([]byte{1}, brc104.RequestIDLength), req)
			require.NoError(t, err)

			pubKey, err := ec.PublicKeyFromString("02bbc996771abe50be940a9cfd91d6f28a70d139f340bedc8cdd4f236e5e9c9889")
			require.NoError(t, err)

			// when:
			err = transport.Send(t.Context(), &auth.AuthMessage{
				Version:     "0.1",
				MessageType: auth.MessageTypeGeneral,
				IdentityKey: pubKey,
				Payload:     payload,
			})

			// then:
			require.NoError(t, err)
			assert.Equal(t, []byte(`{}`), signedRequestBody(t, payload), "signed body")
			assert.Equal(t, []byte(`{}`), wireBody, "body on the wire")
			assert.Equal(t, int64(2), wireContentLength, "Content-Length on the wire")
			assert.Empty(t, wireTransferEncoding, "Transfer-Encoding on the wire")
		})
	}
}

func TestSimplifiedHTTPTransportOnData(t *testing.T) {
	transport, err := NewSimplifiedHTTPTransport(&SimplifiedHTTPTransportOptions{
		BaseURL: "http://example.com",
	})
	require.NoError(t, err, "Failed to create transport")

	// Test registering callbacks
	callbackCalled := false
	err = transport.OnData(func(ctx context.Context, msg *auth.AuthMessage) error {
		callbackCalled = true
		return nil
	})

	require.NoError(t, err, "Failed to register callback")

	// Test notifying handlers
	testMessage := &auth.AuthMessage{
		Version:     "0.1",
		MessageType: auth.MessageTypeGeneral,
		Payload:     []byte("test payload"),
	}

	err = transport.notifyHandlers(t.Context(), testMessage)
	require.NoError(t, err, "notifyHandlers should not return error")

	assert.True(t, callbackCalled, "Expected callback to be called")
}

// TestSimplifiedHTTPTransportSendWithNoHandler tests that Send returns ErrNoHandlerRegistered when no handler is registered
func TestSimplifiedHTTPTransportSendWithNoHandler(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))
	defer server.Close()

	transport, err := NewSimplifiedHTTPTransport(&SimplifiedHTTPTransportOptions{BaseURL: server.URL})
	require.NoError(t, err)
	require.NotNil(t, transport)

	// Create a test message with a valid identity key
	pubKeyHex := "02bbc996771abe50be940a9cfd91d6f28a70d139f340bedc8cdd4f236e5e9c9889"
	pubKey, err := ec.PublicKeyFromString(pubKeyHex)
	require.NoError(t, err)

	testMessage := &auth.AuthMessage{
		Version:     "0.1-test",
		MessageType: "test-type",
		IdentityKey: pubKey,
		Payload:     []byte("hello http"),
	}

	// Send without registering a handler should fail
	err = transport.Send(t.Context(), testMessage)
	require.ErrorIs(t, err, ErrNoHandlerRegistered, "Send should return ErrNoHandlerRegistered when no handler is registered")

	// Now register a handler
	err = transport.OnData(func(ctx context.Context, message *auth.AuthMessage) error {
		return nil // Do nothing in this test
	})
	require.NoError(t, err, "OnData registration should succeed")

	// Now send should not return the handler error
	// Note: It may fail for other reasons (like invalid message format), but at least not for missing handler
	err = transport.Send(t.Context(), testMessage)
	assert.NotErrorIs(t, err, ErrNoHandlerRegistered, "Send should not return ErrNoHandlerRegistered after a handler is registered")
}

// TestAuthMessageFromNonGeneralResponseNoContentLength reproduces the handshake
// failure that occurs when the /.well-known/auth response is delivered without a
// Content-Length header (HTTP/2 or chunked transfer-encoding, e.g. when proxied
// through Cloudflare). Go reports such a response as ContentLength == -1; the
// body must still be read and parsed rather than being silently dropped.
func TestAuthMessageFromNonGeneralResponseNoContentLength(t *testing.T) {
	transport, err := NewSimplifiedHTTPTransport(&SimplifiedHTTPTransportOptions{BaseURL: "http://example.com"})
	require.NoError(t, err)

	priv, err := ec.NewPrivateKey()
	require.NoError(t, err)

	want := &auth.AuthMessage{
		Version:     "0.1",
		MessageType: auth.MessageTypeInitialResponse,
		IdentityKey: priv.PubKey(),
		Nonce:       "kkNkT1nGzXaej8UZ9c9y9Nq0f3iF9m1H0mFq4mFq4mE=",
		YourNonce:   "3c7cz2GRj8C2esQolXjjdq5YYtsgHwsu+w2iYiFjaBY=",
	}
	body, err := want.MarshalJSON()
	require.NoError(t, err)

	// ContentLength == -1 is what net/http reports for a response with no
	// Content-Length header (HTTP/2 / chunked). The body is fully present.
	resp := &http.Response{
		StatusCode:    http.StatusOK,
		ContentLength: -1,
		Body:          io.NopCloser(bytes.NewReader(body)),
	}

	got, hasReply, err := transport.authMessageFromNonGeneralMessageResponse(resp, false)
	require.NoError(t, err)
	require.True(t, hasReply, "a non-empty body is an AuthMessage to dispatch")
	assert.Equal(t, want.Version, got.Version, "version must be parsed from the body even without Content-Length")
	assert.Equal(t, want.MessageType, got.MessageType)
	require.NotNil(t, got.IdentityKey, "identity key must be parsed from the body")
	assert.Equal(t, want.IdentityKey.ToDERHex(), got.IdentityKey.ToDERHex())
}

// TestAuthMessageFromNonGeneralResponseEmptyBody ensures a genuinely empty body
// (no Content-Length) is still reported as an error rather than a silent
// zero-value AuthMessage.
func TestAuthMessageFromNonGeneralResponseEmptyBody(t *testing.T) {
	transport, err := NewSimplifiedHTTPTransport(&SimplifiedHTTPTransportOptions{BaseURL: "http://example.com"})
	require.NoError(t, err)

	resp := &http.Response{
		StatusCode:    http.StatusOK,
		ContentLength: -1,
		Body:          io.NopCloser(bytes.NewReader(nil)),
	}

	_, hasReply, err := transport.authMessageFromNonGeneralMessageResponse(resp, false)
	require.Error(t, err)
	assert.False(t, hasReply, "an empty body answering initialRequest is not a message")
	assert.Contains(t, err.Error(), "empty response body")
}
