package clients

// Session recovery after an auth server drops in-memory sessions.
//
// A long-lived AuthFetch keeps the peer from the first handshake and resends
// that yourNonce. When the server restarts, its general-request reply has no
// x-bsv-auth-version header (a session-not-found body). Fetch must drop that
// peer and handshake once. A host that never speaks BRC-31 still falls back
// to plain HTTP, and a failure that survives the new handshake is not retried
// again.

import (
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"strconv"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/bsv-blockchain/go-sdk/auth"
	"github.com/bsv-blockchain/go-sdk/auth/brc104"
	"github.com/bsv-blockchain/go-sdk/auth/transports"
	ec "github.com/bsv-blockchain/go-sdk/primitives/ec"
	"github.com/bsv-blockchain/go-sdk/wallet"
)

// restartableAuthServer is a BRC-31 httptest server whose peer can be
// replaced, the way a process restart drops every in-memory session while
// the wallet key stays the same.
type restartableAuthServer struct {
	url    string
	wallet *wallet.TestWallet
	gen    atomic.Pointer[authServerGen]

	handshakes atomic.Int32
	generals   atomic.Int32
	// rejectGeneral answers every authenticated request as session-not-found
	// with no auth version header, including one that follows a fresh handshake.
	rejectGeneral atomic.Bool
	// plainStatus, when non-zero, answers general requests with that status and
	// no auth headers. Used for proxy errors (502, 504) that must not be retried.
	plainStatus atomic.Int32

	// handshakeMu pairs one initialRequest with its initialResponse. The test
	// transport delivers those on one channel; concurrent handshakes would
	// otherwise cross the replies.
	handshakeMu sync.Mutex

	mu      sync.Mutex
	nonces  []string
	methods []string
}

type authServerGen struct {
	ct *channelTransport
	sm *auth.DefaultSessionManager
}

func newRestartableAuthServer(t *testing.T) *restartableAuthServer {
	t.Helper()

	serverKey, err := ec.NewPrivateKey()
	require.NoError(t, err)

	srv := &restartableAuthServer{
		wallet: wallet.NewTestWallet(t, serverKey),
	}
	srv.gen.Store(srv.newGen())

	mux := http.NewServeMux()
	mux.HandleFunc(wellKnownAuthPath, srv.serveHandshake)
	mux.HandleFunc("/", srv.serveGeneral)

	ts := httptest.NewServer(mux)
	t.Cleanup(ts.Close)
	srv.url = ts.URL
	return srv
}

func (s *restartableAuthServer) newGen() *authServerGen {
	gen := &authServerGen{
		ct: newChannelTransport(),
		sm: auth.NewSessionManager(),
	}
	auth.NewPeer(&auth.PeerOptions{
		Wallet:         s.wallet,
		Transport:      gen.ct,
		SessionManager: gen.sm,
	})
	return gen
}

// restart forgets every session, as a server process restart does.
func (s *restartableAuthServer) restart() {
	s.gen.Store(s.newGen())
}

func (s *restartableAuthServer) serveHandshake(w http.ResponseWriter, r *http.Request) {
	s.handshakes.Add(1)
	s.handshakeMu.Lock()
	defer s.handshakeMu.Unlock()
	buildAuthInitHandler(s.gen.Load().ct)(w, r)
}

func (s *restartableAuthServer) serveGeneral(w http.ResponseWriter, r *http.Request) {
	s.generals.Add(1)
	nonce := r.Header.Get(brc104.HeaderYourNonce)
	s.mu.Lock()
	s.nonces = append(s.nonces, nonce)
	s.methods = append(s.methods, r.Method)
	s.mu.Unlock()

	if status := s.plainStatus.Load(); status != 0 {
		w.WriteHeader(int(status))
		_, _ = io.WriteString(w, "upstream error")
		return
	}
	// The production reply: the session is gone, so the response is not a
	// BRC-104 message and carries no x-bsv-auth-version header.
	if s.rejectGeneral.Load() {
		http.Error(w, "Session not found for nonce "+nonce, http.StatusUnauthorized)
		return
	}
	gen := s.gen.Load()
	if _, sessionErr := gen.sm.GetSession(nonce); sessionErr != nil {
		http.Error(w, "Session not found for nonce "+nonce, http.StatusUnauthorized)
		return
	}
	buildGeneralMessageHandler(gen.ct, gen.sm, s.wallet, http.StatusOK)(w, r)
}

func (s *restartableAuthServer) nonceSnapshot() []string {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := make([]string, len(s.nonces))
	copy(out, s.nonces)
	return out
}

func (s *restartableAuthServer) methodSnapshot() []string {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := make([]string, len(s.methods))
	copy(out, s.methods)
	return out
}

func fetchContext(t *testing.T) (context.Context, context.CancelFunc) {
	t.Helper()
	return context.WithTimeout(t.Context(), 20*time.Second)
}

func postListMessages(t *testing.T, af *AuthFetch, rawURL string) (*http.Response, error) {
	t.Helper()
	ctx, cancel := fetchContext(t)
	defer cancel()
	return af.Fetch(ctx, rawURL+"/listMessages", &SimplifiedFetchRequestOptions{
		Method: http.MethodPost,
		Headers: map[string]string{
			"content-type": "application/json",
		},
		Body: []byte(`{"op":"listMessages"}`),
	})
}

func TestFetchRehandshakesOnceWhenServerForgetsSession(t *testing.T) {
	srv := newRestartableAuthServer(t)
	af := New(wallet.NewTestWalletForRandomKey(t), WithoutLogging())

	resp, err := postListMessages(t, af, srv.url)
	require.NoError(t, err)
	require.Equal(t, http.StatusOK, resp.StatusCode)
	require.NoError(t, resp.Body.Close())
	require.Equal(t, int32(1), srv.handshakes.Load())
	require.Equal(t, int32(1), srv.generals.Load())

	established := srv.nonceSnapshot()
	require.Len(t, established, 1)
	require.NotEmpty(t, established[0])

	srv.restart()

	resp, err = postListMessages(t, af, srv.url)
	require.NoError(t, err)
	require.Equal(t, http.StatusOK, resp.StatusCode)
	require.NoError(t, resp.Body.Close())

	// The stale yourNonce is refused, then one initialRequest builds a new
	// session and the same POST succeeds. No third handshake.
	require.Equal(t, int32(2), srv.handshakes.Load())
	require.Equal(t, int32(3), srv.generals.Load())

	nonces := srv.nonceSnapshot()
	require.Len(t, nonces, 3)
	require.Equal(t, established[0], nonces[1], "the first try after restart still sent the forgotten yourNonce")
	require.NotEqual(t, nonces[1], nonces[2], "the recovery request must use the new session nonce")
	require.Equal(t, []string{http.MethodPost, http.MethodPost, http.MethodPost}, srv.methodSnapshot())

	// The new session is cached. Another POST does not handshake again.
	resp, err = postListMessages(t, af, srv.url)
	require.NoError(t, err)
	require.Equal(t, http.StatusOK, resp.StatusCode)
	require.NoError(t, resp.Body.Close())
	require.Equal(t, int32(2), srv.handshakes.Load())
	require.Equal(t, int32(4), srv.generals.Load())
}

func TestFetchRecoveryKeepsOtherSessionsForTheSameIdentity(t *testing.T) {
	srv := newRestartableAuthServer(t)
	af := New(wallet.NewTestWalletForRandomKey(t), WithoutLogging())

	resp, err := postListMessages(t, af, srv.url)
	require.NoError(t, err)
	require.Equal(t, http.StatusOK, resp.StatusCode)
	require.NoError(t, resp.Body.Close())

	loaded, ok := af.peers.Load(srv.url)
	require.True(t, ok)
	peer := loaded.(*AuthPeer)
	peer.mu.Lock()
	identityHex := peer.IdentityKey
	peer.mu.Unlock()
	identity, err := ec.PublicKeyFromString(identityHex)
	require.NoError(t, err)

	stale, err := af.sessionManager.GetSession(identityHex)
	require.NoError(t, err)
	require.NotNil(t, stale)
	staleNonce := stale.SessionNonce

	// Older than the live session, so recovery still selects and drops the
	// one the request sends on. This one must remain.
	const otherNonce = "other-session-for-the-same-server"
	require.NoError(t, af.sessionManager.AddSession(&auth.PeerSession{
		IsAuthenticated: true,
		SessionNonce:    otherNonce,
		PeerNonce:       "other-peer-nonce",
		PeerIdentityKey: identity,
		LastUpdate:      1,
	}))

	srv.restart()

	resp, err = postListMessages(t, af, srv.url)
	require.NoError(t, err)
	require.Equal(t, http.StatusOK, resp.StatusCode)
	require.NoError(t, resp.Body.Close())

	_, err = af.sessionManager.GetSession(staleNonce)
	require.Error(t, err)
	kept, err := af.sessionManager.GetSession(otherNonce)
	require.NoError(t, err)
	require.Equal(t, otherNonce, kept.SessionNonce)
	require.Equal(t, identityHex, kept.PeerIdentityKey.ToDERHex())
}

func TestFetchLostSessionRetriesOnlyOnce(t *testing.T) {
	srv := newRestartableAuthServer(t)
	af := New(wallet.NewTestWalletForRandomKey(t), WithoutLogging())

	resp, err := postListMessages(t, af, srv.url)
	require.NoError(t, err)
	require.Equal(t, http.StatusOK, resp.StatusCode)
	require.NoError(t, resp.Body.Close())

	srv.rejectGeneral.Store(true)
	handshakesBefore := srv.handshakes.Load()
	generalsBefore := srv.generals.Load()

	resp, err = postListMessages(t, af, srv.url)
	if resp != nil {
		require.NoError(t, resp.Body.Close())
	}
	require.Error(t, err)
	require.ErrorIs(t, err, transports.ErrServerLostSession)
	require.NotErrorIs(t, err, transports.ErrHTTPServerFailedToAuthenticate)

	// One re-handshake, then the second session-not-found stops. The POST is
	// not sent a third time, and the client-side "retry up to 3" path is not
	// used even though the body says "Session not found for nonce".
	require.Equal(t, handshakesBefore+1, srv.handshakes.Load())
	require.Equal(t, generalsBefore+2, srv.generals.Load())
	methods := srv.methodSnapshot()
	require.Equal(t, http.MethodPost, methods[len(methods)-1])
	require.Equal(t, http.MethodPost, methods[len(methods)-2])

	// The failed recovery must release the write lock. A leaked lock blocks
	// this request until the deadline instead of letting it through.
	srv.rejectGeneral.Store(false)
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	resp, err = af.Fetch(ctx, srv.url+"/listMessages", &SimplifiedFetchRequestOptions{
		Method: http.MethodPost,
		Headers: map[string]string{
			"content-type": "application/json",
		},
		Body: []byte(`{"op":"listMessages"}`),
	})
	require.NoError(t, err)
	require.Equal(t, http.StatusOK, resp.StatusCode)
	require.NoError(t, resp.Body.Close())
}

func TestFetchNonAuthServerStillFallsBackWithoutRehandshake(t *testing.T) {
	var authHits atomic.Int32
	var plainHits atomic.Int32
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == wellKnownAuthPath {
			authHits.Add(1)
			http.Error(w, `{"error":"not implemented"}`, http.StatusNotImplemented)
			return
		}
		plainHits.Add(1)
		w.Header().Set("Content-Type", "text/plain")
		w.WriteHeader(http.StatusOK)
		_, _ = io.WriteString(w, "plain")
	}))
	t.Cleanup(ts.Close)

	af := New(wallet.NewTestWalletForRandomKey(t), WithoutLogging())
	ctx, cancel := fetchContext(t)
	defer cancel()

	resp, err := af.Fetch(ctx, ts.URL+"/test", &SimplifiedFetchRequestOptions{Method: http.MethodGet})
	require.NoError(t, err)
	body, readErr := io.ReadAll(resp.Body)
	require.NoError(t, readErr)
	require.NoError(t, resp.Body.Close())
	require.Equal(t, "plain", string(body))
	require.Equal(t, int32(1), authHits.Load())
	require.Equal(t, int32(1), plainHits.Load())

	// The peer is recorded as not supporting mutual auth. A later call must
	// not handshake again and must not treat the host as a lost session.
	resp, err = af.Fetch(ctx, ts.URL+"/test", &SimplifiedFetchRequestOptions{Method: http.MethodGet})
	require.NoError(t, err)
	require.NoError(t, resp.Body.Close())
	require.Equal(t, int32(1), authHits.Load())
	require.Equal(t, int32(2), plainHits.Load())
}

func TestFetchConcurrentRequestsRecoverAfterServerRestart(t *testing.T) {
	srv := newRestartableAuthServer(t)
	af := New(wallet.NewTestWalletForRandomKey(t), WithoutLogging())

	resp, err := postListMessages(t, af, srv.url)
	require.NoError(t, err)
	require.Equal(t, http.StatusOK, resp.StatusCode)
	require.NoError(t, resp.Body.Close())

	const (
		rounds      = 5
		concurrency = 8
	)
	for round := range rounds {
		srv.restart()
		var wg sync.WaitGroup
		errs := make([]error, concurrency)
		statuses := make([]int, concurrency)
		start := time.Now()
		for i := range concurrency {
			wg.Add(1)
			go func(i int) {
				defer wg.Done()
				// Each call gets its own options. Fetch writes RetryCounter on
				// the struct, so a shared pointer races under -race.
				list := &SimplifiedFetchRequestOptions{
					Method: http.MethodPost,
					Headers: map[string]string{
						"content-type": "application/json",
					},
					Body: []byte(`{"op":"listMessages"}`),
				}
				ctx, cancel := context.WithTimeout(t.Context(), 8*time.Second)
				defer cancel()
				got, fetchErr := af.Fetch(ctx, srv.url+"/listMessages", list)
				if fetchErr != nil {
					errs[i] = fetchErr
					return
				}
				statuses[i] = got.StatusCode
				_ = got.Body.Close()
			}(i)
		}
		wg.Wait()
		for i := range concurrency {
			require.NoError(t, errs[i], "round %d request %d", round, i)
			require.Equal(t, http.StatusOK, statuses[i], "round %d request %d", round, i)
		}
		require.Less(t, time.Since(start), 8*time.Second, "round %d blocked on a lost session", round)
	}
}

func TestFetchGatewayErrorAfterHandshakeIsNotRetried(t *testing.T) {
	tests := []struct {
		name   string
		status int32
	}{
		{name: "bad gateway", status: http.StatusBadGateway},
		{name: "gateway timeout", status: http.StatusGatewayTimeout},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			srv := newRestartableAuthServer(t)
			af := New(wallet.NewTestWalletForRandomKey(t), WithoutLogging())

			resp, err := postListMessages(t, af, srv.url)
			require.NoError(t, err)
			require.Equal(t, http.StatusOK, resp.StatusCode)
			require.NoError(t, resp.Body.Close())

			srv.plainStatus.Store(tt.status)
			handshakes := srv.handshakes.Load()
			generals := srv.generals.Load()

			resp, err = postListMessages(t, af, srv.url)
			if resp != nil {
				require.NoError(t, resp.Body.Close())
			}
			require.Error(t, err)
			require.NotErrorIs(t, err, transports.ErrServerLostSession)
			require.ErrorContains(t, err, "missing version header")
			require.ErrorContains(t, err, "status "+strconv.Itoa(int(tt.status)))
			require.Equal(t, handshakes, srv.handshakes.Load(), "a proxy error must not handshake again")
			require.Equal(t, generals+1, srv.generals.Load(), "the POST must not be sent again")
		})
	}
}
