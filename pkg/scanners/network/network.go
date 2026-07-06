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
			
			// Parse URL for internal hostnames, credentials, and third-party filtering
			parsed, err := url.Parse(cleanUrl)
			if err == nil {
				hostname := parsed.Hostname()
				
				// Filter known third party, non-actionable domains
				if s.isKnownThirdParty(hostname) {
					continue
				}

				indType := "external_url"
				if rc.TargetBaseDomain != "" && (hostname == rc.TargetBaseDomain || strings.HasSuffix(hostname, "."+rc.TargetBaseDomain)) {
					indType = "in_scope_url"
				} else if s.isCloudURL(hostname) {
					indType = "cloud_url"
				}

				addFinding(indType, cleanUrl, m[0])

				if hostname != "" {
					if s.isInternalHost(hostname) {
						addFinding("internal_hostname", hostname, m[0])
					}
				}
				if parsed.User != nil {
					if parsed.User.Username() != "" {
						addFinding(indType, fmt.Sprintf("[CREDENTIALS] %s", cleanUrl), m[0])
					}
				}
			} else {
				// If we can't parse it but it matched regex, add it as external
				addFinding("external_url", cleanUrl, m[0])
			}
		}

		// 2. Match IP addresses
		ipMatches := IpRe.FindAllStringIndex(doc.Text, -1)
		for _, m := range ipMatches {
			cleanIp := strings.TrimSpace(doc.Text[m[0]:m[1]])
			
			// Validate that it's a real IP address (0-255 range per octet)
			if net.ParseIP(cleanIp) == nil {
				continue
			}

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

func (s *NetworkScanner) isKnownThirdParty(hostname string) bool {
	h := strings.ToLower(strings.TrimSpace(hostname))
	knownDomains := []string{
		"github.com", "w3.org", "datatables.net", "google-analytics.com",
		"facebook.com", "twitter.com", "cdnjs.cloudflare.com", "bootstrap.com",
		"jquery.com", "google.com", "fonts.googleapis.com", "unpkg.com",
		"jsdelivr.net", "stackoverflow.com", "youtube.com", "schema.org",
		"wordpress.org", "wordpress.com", "drupal.org", "joomla.org",
		"shopify.com", "wix.com", "squarespace.com", "vimeo.com",
		"instagram.com", "linkedin.com", "apple.com", "microsoft.com",
		"hubspot.com", "salesforce.com", "marketo.com",
		"fontawesome.com", "unsplash.com", "icons8.com", "fliphtml5.com",
		"shorturl.at", "rgstatic.net", "wikimedia.org", "vuejs.org",
		"googletagmanager.com", "keka.com",
	}

	for _, domain := range knownDomains {
		if h == domain || strings.HasSuffix(h, "."+domain) {
			return true
		}
	}
	return false
}

func (s *NetworkScanner) isCloudURL(hostname string) bool {
	h := strings.ToLower(strings.TrimSpace(hostname))
	cloudDomains := []string{
		"amazonaws.com", "core.windows.net", "azureedge.net", 
		"storage.googleapis.com", "firebaseio.com", "appspot.com", 
		"digitaloceanspaces.com", "herokuapp.com", "s3.amazonaws.com",
		"cloudfront.net", "azure.com", "cloudapp.net",
	}

	for _, domain := range cloudDomains {
		if h == domain || strings.HasSuffix(h, "."+domain) {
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
