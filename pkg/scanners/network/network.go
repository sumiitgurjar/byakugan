package network

import (
	"fmt"
	"net"
	"net/url"
	"regexp"
	"strings"

	"js-analyser-go/pkg/models"
	"js-analyser-go/pkg/scanners"
)

var (
	UrlRe = regexp.MustCompile("\\b(?:https?|wss?|ftp|mongodb|redis|postgres|mysql|amqp|amqps)://[^\\s\"'<>`]+")
	IpRe  = regexp.MustCompile(`\b(?:\d{1,3}\.){3}\d{1,3}\b`)

	InternalHostSuffixes = []string{
		".local", ".lan", ".internal", ".corp", ".localdomain", ".private", ".home", ".test", ".onion", ".localhost",
	}
)

type NetworkScanner struct{}

func NewNetworkScanner() *NetworkScanner {
	return &NetworkScanner{}
}

func (s *NetworkScanner) Name() string {
	return "network"
}

func (s *NetworkScanner) Scan(documents []*models.JSDocument, rc scanners.RunContext) interface{} {
	var findings []models.NetworkIndicator

	for _, doc := range documents {
		if rc.Done(doc.SHA256) {
			rc.MarkDone(doc.SHA256)
			rc.OnProgress()
			continue
		}
		if rc.Cancelled() {
			rc.OnProgress()
			continue
		}

		seen := make(map[string]bool)

		addFinding := func(indType string, val string, charIndex int) {
			file, lineno := doc.Origin(charIndex)
			key := fmt.Sprintf("%s:%s:%d", indType, val, lineno)
			if !seen[key] {
				seen[key] = true
				findings = append(findings, models.NetworkIndicator{
					Type:  indType,
					Value: val,
					File:  file,
					Line:  lineno,
				})
			}
		}

		// 1. Match URLs
		matches := UrlRe.FindAllStringIndex(doc.Text, -1)
		for _, m := range matches {
			cleanUrl := strings.TrimRight(doc.Text[m[0]:m[1]], ".,;)\"']`")
			addFinding("url", cleanUrl, m[0])

			// Parse URL for internal hostnames & credentials
			parsed, err := url.Parse(cleanUrl)
			if err == nil {
				hostname := parsed.Hostname()
				if hostname != "" {
					if s.isInternalHost(hostname) {
						addFinding("internal_hostname", hostname, m[0])
					}
				}
				if parsed.User != nil {
					if parsed.User.Username() != "" {
						addFinding("url", fmt.Sprintf("[CREDENTIALS] %s", cleanUrl), m[0])
					}
				}
			}
		}

		// 2. Match IP addresses
		ipMatches := IpRe.FindAllStringIndex(doc.Text, -1)
		for _, m := range ipMatches {
			cleanIp := strings.TrimSpace(doc.Text[m[0]:m[1]])
			addFinding("ip", cleanIp, m[0])

			if s.isPrivateIP(cleanIp) {
				addFinding("internal_hostname", cleanIp, m[0])
			}
		}

		rc.MarkDone(doc.SHA256)
		rc.OnProgress()
	}

	return findings
}

func (s *NetworkScanner) isInternalHost(hostname string) bool {
	h := strings.ToLower(strings.TrimSpace(hostname))
	if h == "localhost" || h == "127.0.0.1" || h == "0.0.0.0" || h == "::1" {
		return true
	}
	for _, suffix := range InternalHostSuffixes {
		if strings.HasSuffix(h, suffix) {
			return true
		}
	}
	return false
}

func (s *NetworkScanner) isPrivateIP(ipStr string) bool {
	ip := net.ParseIP(ipStr)
	if ip == nil {
		return false
	}
	// Check if loopback
	if ip.IsLoopback() {
		return true
	}
	// Check private IPv4 ranges
	if ip4 := ip.To4(); ip4 != nil {
		return ip4[0] == 10 ||
			(ip4[0] == 172 && ip4[1] >= 16 && ip4[1] <= 31) ||
			(ip4[0] == 192 && ip4[1] == 168) ||
			(ip4[0] == 169 && ip4[1] == 254)
	}
	return false
}
