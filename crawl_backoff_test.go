package domainfront

import (
	"context"
	"errors"
	"net"
	"net/http"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

// Each client below has one candidate, so each refused dial identifies a crawl pass.
type recoveringDialer struct {
	refused chan time.Time
	online  atomic.Bool
}

func (d *recoveringDialer) DialContext(ctx context.Context, network, addr string) (net.Conn, error) {
	if d.online.Load() {
		return (NetDialer{}).DialContext(ctx, network, addr)
	}
	select {
	case d.refused <- time.Now():
		return nil, errors.New("dial refused")
	case <-ctx.Done():
		return nil, ctx.Err()
	}
}

func (d *recoveringDialer) nextFailure(t *testing.T, within time.Duration) time.Time {
	t.Helper()
	select {
	case at := <-d.refused:
		return at
	case <-time.After(within):
		t.Fatal("crawler did not dial within", within)
		return time.Time{}
	}
}

// reachMaxBackoff verifies the idle schedule, including the delay after startup.
func (d *recoveringDialer) reachMaxBackoff(t *testing.T, interval time.Duration) time.Time {
	t.Helper()
	last := d.nextFailure(t, time.Second)
	for shift := 1; shift < maxCrawlBackoffShift; shift++ {
		next := d.nextFailure(t, 2*time.Second)
		require.GreaterOrEqual(t, next.Sub(last), interval<<shift)
		last = next
	}
	return last
}

func TestClient_IdleCrawlDelayStopsGrowingAtTheCap(t *testing.T) {
	const interval = 20 * time.Millisecond
	d := &recoveringDialer{refused: make(chan time.Time)}
	c, err := New(t.Context(), manyFrontsConfig(1), WithDialer(d), withCrawlInterval(interval))
	require.NoError(t, err)
	defer c.Close()
	last := d.reachMaxBackoff(t, interval)
	for range 2 {
		next := d.nextFailure(t, 56*interval)
		require.GreaterOrEqual(t, next.Sub(last), 32*interval)
		last = next
	}
}

func TestClient_CrawlBackoffResets(t *testing.T) {
	const interval = 30 * time.Millisecond
	for _, event := range []string{"resume", "new config"} {
		t.Run(event, func(t *testing.T) {
			d := &recoveringDialer{refused: make(chan time.Time)}
			c, err := New(t.Context(), manyFrontsConfig(1), WithDialer(d), withCrawlInterval(interval))
			require.NoError(t, err)
			defer c.Close()
			d.reachMaxBackoff(t, interval)

			switch event {
			case "resume":
				c.Pause()
				c.Resume()
			case "new config":
				require.NoError(t, c.applyConfig(manyFrontsConfig(1)))
			}
			first := d.nextFailure(t, 16*interval)
			second := d.nextFailure(t, 16*interval)
			require.GreaterOrEqual(t, second.Sub(first), 2*interval)
		})
	}
}

func TestClient_WaitingRequestRecoversAtMaximumBackoff(t *testing.T) {
	const interval = 40 * time.Millisecond
	ca, key := newTestCA(t)
	addr, closeCDN := mockCDN(t, newTestLeafCert(t, ca, key, "cdn.example.com"))
	defer closeCDN()
	cfg := manyFrontsConfig(1)
	cfg.Providers["test"].Masquerades[0].IpAddress = addr
	cfg.TrustedCAs = []*CA{{Cert: string(pemEncodeCert(ca))}}

	d := &recoveringDialer{refused: make(chan time.Time)}
	c, err := New(t.Context(), cfg, WithDialer(d), WithClientHelloID(utlsHelloGolang()), withCrawlInterval(interval))
	require.NoError(t, err)
	defer c.Close()
	d.reachMaxBackoff(t, interval)
	d.online.Store(true)

	// The idle retry is 32 intervals away. A real request must succeed before then.
	ctx, cancel := context.WithTimeout(t.Context(), 16*interval)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, "https://origin.example.com/hello", nil)
	require.NoError(t, err)
	resp, err := c.RoundTripper().RoundTrip(req)
	require.NoError(t, err)
	defer resp.Body.Close()
	require.Equal(t, http.StatusOK, resp.StatusCode)
	require.Equal(t, "true", resp.Header.Get("X-Fronted"))
}

func TestClient_WaitingRequestsShareCrawls(t *testing.T) {
	const interval = 40 * time.Millisecond
	const waiters = 12
	d := &recoveringDialer{refused: make(chan time.Time)}
	c, err := New(t.Context(), manyFrontsConfig(1), WithDialer(d), withCrawlInterval(interval))
	require.NoError(t, err)
	defer c.Close()
	last := d.reachMaxBackoff(t, interval)

	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, "https://origin.example.com/", nil)
	require.NoError(t, err)
	rt := c.RoundTripper()
	results := make(chan error, waiters)
	for range waiters {
		go func() {
			_, err := rt.RoundTrip(req.Clone(ctx))
			results <- err
		}()
	}

	// Requests waiting through a failed pass still share at most one scan per interval.
	for range 2 {
		next := d.nextFailure(t, 12*interval)
		require.GreaterOrEqual(t, next.Sub(last), interval)
		last = next
	}
	cancel()
	for range waiters {
		require.ErrorIs(t, <-results, context.Canceled)
	}

	// Once all waiters leave, the existing 32x backoff must still be in effect.
	select {
	case <-d.refused:
		t.Fatal("demand reset the idle backoff")
	case <-time.After(8 * interval):
	}
}
