// Package httpclient provides a shared HTTP client for the crawler and
// downloader so both behave the same way against WAFs/rate limiters: a
// realistic browser User-Agent, a persistent cookie jar (so a "challenge
// passed" cookie survives across requests), an optional upstream proxy,
// a politeness delay with jitter between requests, and automatic retry
// with exponential backoff on 429/5xx (honoring Retry-After when present).
package httpclient

import (
	"context"
	"fmt"
	"io"
	"math/rand"
	"net/http"
	"net/http/cookiejar"
	"net/url"
	"strconv"
	"time"
)

const defaultUserAgent = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/124.0.0.0 Safari/537.36"

type Options struct {
	UserAgent  string
	Proxy      string        // optional upstream proxy URL, e.g. http://127.0.0.1:8080
	Timeout    time.Duration
	Delay      time.Duration // base politeness delay applied before every request
	MaxRetries int           // retries on 429/5xx before giving up
}

func DefaultOptions() Options {
	return Options{
		UserAgent:  defaultUserAgent,
		Timeout:    20 * time.Second,
		MaxRetries: 3,
	}
}

type Client struct {
	http *http.Client
	opts Options
}

func New(opts Options) (*Client, error) {
	if opts.UserAgent == "" {
		opts.UserAgent = defaultUserAgent
	}
	if opts.Timeout <= 0 {
		opts.Timeout = 20 * time.Second
	}

	jar, err := cookiejar.New(nil)
	if err != nil {
		return nil, err
	}

	transport := &http.Transport{}
	if opts.Proxy != "" {
		proxyURL, err := url.Parse(opts.Proxy)
		if err != nil {
			return nil, fmt.Errorf("invalid proxy URL %q: %w", opts.Proxy, err)
		}
		transport.Proxy = http.ProxyURL(proxyURL)
	}

	return &Client{
		http: &http.Client{Timeout: opts.Timeout, Jar: jar, Transport: transport},
		opts: opts,
	}, nil
}

// Get issues a GET with the shared headers, applying the politeness delay
// beforehand and retrying on 429/5xx with exponential backoff (honoring a
// numeric Retry-After header when the server sends one). The caller owns
// closing the returned response body.
func (c *Client) Get(ctx context.Context, targetURL string) (*http.Response, error) {
	var lastErr error
	for attempt := 0; attempt <= c.opts.MaxRetries; attempt++ {
		if err := c.wait(ctx, attempt); err != nil {
			return nil, err
		}

		req, err := http.NewRequestWithContext(ctx, http.MethodGet, targetURL, nil)
		if err != nil {
			return nil, err
		}
		req.Header.Set("User-Agent", c.opts.UserAgent)
		req.Header.Set("Accept", "*/*")
		req.Header.Set("Accept-Language", "en-US,en;q=0.9")

		resp, err := c.http.Do(req)
		if err != nil {
			lastErr = err
			continue
		}

		if resp.StatusCode == http.StatusTooManyRequests || resp.StatusCode >= 500 {
			lastErr = fmt.Errorf("received status %d from %s", resp.StatusCode, targetURL)
			retryAfter := resp.Header.Get("Retry-After")
			resp.Body.Close()
			if attempt == c.opts.MaxRetries {
				return nil, lastErr
			}
			if err := sleepCtx(ctx, backoffDelay(attempt, retryAfter)); err != nil {
				return nil, err
			}
			continue
		}

		return resp, nil
	}
	return nil, lastErr
}

// Do sends a caller-constructed request through the shared client (cookie
// jar, proxy) without the GET convenience wrapping — for cases needing a
// custom method, headers, or body (e.g. secret verification against a
// provider API). The caller owns closing the response body. A default
// User-Agent is set only if the caller didn't provide one.
func (c *Client) Do(req *http.Request) (*http.Response, error) {
	if req.Header.Get("User-Agent") == "" {
		req.Header.Set("User-Agent", c.opts.UserAgent)
	}
	return c.http.Do(req)
}

// GetBytes fetches a URL and returns its body, erroring on any non-200
// status. Convenience wrapper over Get for callers that just want the bytes
// (e.g. fetching a .js.map).
func (c *Client) GetBytes(ctx context.Context, targetURL string) ([]byte, error) {
	resp, err := c.Get(ctx, targetURL)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("status %d from %s", resp.StatusCode, targetURL)
	}
	return io.ReadAll(resp.Body)
}

// wait applies the base politeness delay (with jitter) before an attempt;
// retries additionally wait via backoffDelay in Get itself.
func (c *Client) wait(ctx context.Context, attempt int) error {
	if attempt > 0 || c.opts.Delay <= 0 {
		return nil
	}
	jitter := time.Duration(rand.Int63n(int64(c.opts.Delay)/3 + 1))
	return sleepCtx(ctx, c.opts.Delay+jitter)
}

func sleepCtx(ctx context.Context, d time.Duration) error {
	if d <= 0 {
		return nil
	}
	timer := time.NewTimer(d)
	defer timer.Stop()
	select {
	case <-timer.C:
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}

func backoffDelay(attempt int, retryAfter string) time.Duration {
	if retryAfter != "" {
		if secs, err := strconv.Atoi(retryAfter); err == nil && secs >= 0 {
			return time.Duration(secs) * time.Second
		}
	}
	d := time.Duration(1<<uint(attempt)) * time.Second
	if d > 30*time.Second {
		d = 30 * time.Second
	}
	return d
}
