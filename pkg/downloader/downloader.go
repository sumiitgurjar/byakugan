package downloader

import (
	"context"
	"crypto/sha256"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"time"

	"js-analyser-go/pkg/console"
	"js-analyser-go/pkg/httpclient"
)

type Downloader struct {
	JSDir  string
	Client *httpclient.Client
}

// NewDownloader builds a downloader using the given httpclient options
// (User-Agent, proxy, politeness delay, retry/backoff). Pass
// httpclient.DefaultOptions() for the previous zero-config behavior.
func NewDownloader(projectDir string, opts httpclient.Options) (*Downloader, error) {
	jsDir := filepath.Join(projectDir, "js")
	os.MkdirAll(jsDir, 0755)

	if opts.Timeout <= 0 {
		opts.Timeout = 20 * time.Second
	}
	client, err := httpclient.New(opts)
	if err != nil {
		return nil, err
	}

	return &Downloader{JSDir: jsDir, Client: client}, nil
}

type DownloadResult struct {
	URL  string
	Path string
}

// DownloadAll fetches every valid URL concurrently (bounded by a 16-worker
// semaphore). Once ctx is cancelled, workers that haven't started yet are
// skipped; in-flight downloads are left to finish.
func (d *Downloader) DownloadAll(ctx context.Context, urls []string) []DownloadResult {
	var validUrls []string
	for _, u := range urls {
		if d.isValidURL(u) {
			validUrls = append(validUrls, u)
		}
	}

	totalUrls := len(validUrls)
	if totalUrls == 0 {
		return nil
	}

	results := make([]DownloadResult, 0, totalUrls)
	var resultsMu sync.Mutex

	// Print start progress
	console.DrawProgressBar(0, totalUrls, "Downloading JS files", 30)

	var wg sync.WaitGroup
	// Concurrency control using semaphore channel (max 16 goroutines)
	sem := make(chan struct{}, 16)

	completedCount := 0
	var counterMu sync.Mutex

	for _, u := range validUrls {
		wg.Add(1)
		sem <- struct{}{}

		go func(urlVal string) {
			defer wg.Done()
			defer func() { <-sem }()

			if ctx.Err() == nil {
				path, err := d.downloadOne(ctx, urlVal)
				if err == nil {
					resultsMu.Lock()
					results = append(results, DownloadResult{URL: urlVal, Path: path})
					resultsMu.Unlock()
				}
			}

			counterMu.Lock()
			completedCount++
			console.DrawProgressBar(completedCount, totalUrls, "Downloading JS files", 30)
			counterMu.Unlock()
		}(u)
	}

	wg.Wait()
	return results
}

func (d *Downloader) downloadOne(ctx context.Context, targetURL string) (string, error) {
	resp, err := d.Client.Get(ctx, targetURL)
	if err != nil {
		return "", err
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		return "", fmt.Errorf("bad status code: %d", resp.StatusCode)
	}

	parsed, err := url.Parse(targetURL)
	if err != nil {
		return "", err
	}

	rawName := filepath.Base(parsed.Path)
	if rawName == "." || rawName == "/" || rawName == "" {
		rawName = "unnamed.js"
	}

	cleanName := d.sanitizeFilename(rawName)

	// Append hash to prevent collisions
	hash := sha256.Sum256([]byte(targetURL))
	urlHash := fmt.Sprintf("%x", hash)[:8]

	ext := filepath.Ext(cleanName)
	if ext == "" {
		ext = ".js"
	}
	stem := strings.TrimSuffix(cleanName, ext)
	uniqueName := fmt.Sprintf("%s_%s%s", stem, urlHash, ext)

	outPath := filepath.Join(d.JSDir, uniqueName)
	outFile, err := os.Create(outPath)
	if err != nil {
		return "", err
	}
	defer outFile.Close()

	_, err = io.Copy(outFile, resp.Body)
	if err != nil {
		return "", err
	}

	return outPath, nil
}

func (d *Downloader) isValidURL(targetURL string) bool {
	parsed, err := url.Parse(targetURL)
	if err != nil {
		return false
	}
	if parsed.Scheme != "http" && parsed.Scheme != "https" {
		return false
	}
	if parsed.Host == "" {
		return false
	}

	// Check for common JS syntax characters in the path (regex false positives)
	path := parsed.Path
	invalidChars := []string{"{", "}", "[", "]", "(", ")", ";", ",", "<", ">", ":"}
	for _, char := range invalidChars {
		if strings.Contains(path, char) {
			return false
		}
	}
	return true
}

func (d *Downloader) sanitizeFilename(filename string) string {
	reg := regexp.MustCompile(`[^a-zA-Z0-9_\-\.]`)
	sanitized := reg.ReplaceAllString(filename, "_")
	if sanitized == "" || strings.HasPrefix(sanitized, ".") {
		sanitized = "file_" + sanitized
	}
	return sanitized
}
