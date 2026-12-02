// Package transports provides implementations of the auth.Transport interface
package transports

import (
	"errors"
)

// Common errors for all transports
var (
	// ErrNoHandlerRegistered is returned when trying to send a message without registering an OnData handler
	ErrNoHandlerRegistered = errors.New("no OnData handler registered")
	// ErrHTTPServerFailedToAuthenticate is returned when the BRC-31 handshake
	// itself is rejected (a non-2xx reply to a non-general message, typically
	// POST /.well-known/auth). The server does not speak BRC-31. Callers fall
	// back to a plain HTTP request. It is not a lost session: no handshake
	// has completed, so there is nothing to refresh.
	ErrHTTPServerFailedToAuthenticate = errors.New("HTTP server failed to authenticate")
	// ErrServerLostSession is returned when a general request — sent only
	// after a handshake has completed — is answered with no x-bsv-auth-version
	// header AND the reply is a lost session: HTTP 401, or a body that says
	// the session was not found. A restarted auth server that has dropped its
	// in-memory sessions replies this way to the previous yourNonce. Callers
	// that still hold that session should drop it and handshake again.
	//
	// Other replies with no auth headers (502, 503, 504, 429, 413, and so on)
	// keep the same error text but do not wrap this sentinel. Those are
	// transport or edge failures; the request may already have been processed,
	// so they must not be retried. The error text matches the message this
	// transport has always returned for a missing version header.
	ErrServerLostSession = errors.New("server failed to authenticate: missing version header in response")
)
