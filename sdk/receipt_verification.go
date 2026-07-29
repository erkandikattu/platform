// CONTRACT:github.com/opentdf/platform:I1-VERIFY-KAS-RECEIPT.1.0
// Data model: CONTRACT:github.com/opentdf/platform:D1-KAS-RECEIPT.1.0

package sdk

import (
	"context"
	"crypto/ecdsa"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/opentdf/platform/sdk/httputil"
)

// Well-known configuration locations for the KAS receipt signing key. These
// mirror what the KAS service publishes in receiptSigningKeyConfig
// (service/kas/kas.go); the document is served unauthenticated from
// wellKnownConfigurationPath by service/wellknownconfiguration.
const (
	wellKnownConfigurationPath = ".well-known/opentdf-configuration"

	kasWellKnown               = "kas"
	receiptSigningKeyWellKnown = "receipt_signing_key"
	receiptSigningKeyPEM       = "public_key_pem"
	receiptSigningKeyID        = "kid"
)

const (
	// wellKnownFetchTimeout bounds a single well-known configuration fetch.
	wellKnownFetchTimeout = 30 * time.Second
	// maxWellKnownBodySize caps how much of the well-known response body is read.
	maxWellKnownBodySize = 1 << 20 // 1 MiB
)

// ErrReceiptKeyNotFound indicates the platform's well-known configuration
// carries no KAS receipt signing key. This is what a platform whose KAS predates
// the Attestable PDP work looks like, so callers can distinguish it from a
// transport failure and decide whether to proceed without verification.
var ErrReceiptKeyNotFound = errors.New("kas receipt: no receipt signing key published in well-known configuration")

// FetchKASReceiptKey retrieves the KAS receipt signing public key from a
// platform's well-known configuration document, fetched over plain HTTP(S) from
// {platformEndpoint}/.well-known/opentdf-configuration. The endpoint may omit a
// scheme, in which case https is assumed.
//
// It returns the parsed ECDSA public key and the key id (kid) KAS published
// alongside it. The published document has the shape:
//
//	{"kas": {"receipt_signing_key": {"kid": "...", "alg": "ES256", "public_key_pem": "..."}}}
//
// A platform that publishes no receipt signing key yields ErrReceiptKeyNotFound.
// The returned key is what WithReceiptVerification expects.
func FetchKASReceiptKey(platformEndpoint string) (*ecdsa.PublicKey, string, error) {
	endpoint, err := wellKnownConfigurationURL(platformEndpoint)
	if err != nil {
		return nil, "", err
	}

	ctx, cancel := context.WithTimeout(context.Background(), wellKnownFetchTimeout)
	defer cancel()

	req, err := http.NewRequestWithContext(ctx, http.MethodGet, endpoint, nil)
	if err != nil {
		return nil, "", fmt.Errorf("kas receipt: build well-known request: %w", err)
	}

	client := httputil.SafeHTTPClientWithTLSConfig(&tls.Config{MinVersion: tls.VersionTLS12})
	resp, err := client.Do(req)
	if err != nil {
		return nil, "", fmt.Errorf("kas receipt: fetch %s: %w", endpoint, err)
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		return nil, "", fmt.Errorf("kas receipt: fetch %s: unexpected status %s", endpoint, resp.Status)
	}

	// The raw HTTP route returns the configuration map directly, without the
	// `configuration` wrapper the Connect RPC response carries.
	var configuration map[string]any
	if err := json.NewDecoder(io.LimitReader(resp.Body, maxWellKnownBodySize)).Decode(&configuration); err != nil {
		return nil, "", fmt.Errorf("kas receipt: decode well-known configuration: %w", err)
	}

	return parseReceiptSigningKey(configuration)
}

// wellKnownConfigurationURL builds the well-known configuration URL for a
// platform endpoint, defaulting to https when no scheme is supplied.
func wellKnownConfigurationURL(platformEndpoint string) (string, error) {
	endpoint := strings.TrimSpace(platformEndpoint)
	if endpoint == "" {
		return "", errors.New("kas receipt: platform endpoint is empty")
	}
	if !strings.Contains(endpoint, schemeSeperator) {
		endpoint = schemeHTTPS + schemeSeperator + endpoint
	}

	parsed, err := url.Parse(endpoint)
	if err != nil {
		return "", fmt.Errorf("kas receipt: cannot parse platform endpoint (%s): %w", platformEndpoint, err)
	}
	if parsed.Host == "" {
		return "", fmt.Errorf("kas receipt: no host parsed from platform endpoint (%s)", platformEndpoint)
	}

	joined, err := url.JoinPath(endpoint, wellKnownConfigurationPath)
	if err != nil {
		return "", fmt.Errorf("kas receipt: cannot build well-known url for (%s): %w", platformEndpoint, err)
	}
	return joined, nil
}

// parseReceiptSigningKey digs the receipt signing key out of a decoded
// well-known configuration map and parses its PEM into an ECDSA public key.
func parseReceiptSigningKey(configuration map[string]any) (*ecdsa.PublicKey, string, error) {
	kasCfg, ok := configuration[kasWellKnown].(map[string]any)
	if !ok {
		return nil, "", ErrReceiptKeyNotFound
	}
	signingKey, ok := kasCfg[receiptSigningKeyWellKnown].(map[string]any)
	if !ok {
		return nil, "", ErrReceiptKeyNotFound
	}
	pemStr, ok := signingKey[receiptSigningKeyPEM].(string)
	if !ok || pemStr == "" {
		return nil, "", ErrReceiptKeyNotFound
	}
	kid, _ := signingKey[receiptSigningKeyID].(string)

	block, _ := pem.Decode([]byte(pemStr))
	if block == nil {
		return nil, "", fmt.Errorf("%w: published receipt signing key is not valid PEM", ErrReceiptMalformed)
	}
	pub, err := x509.ParsePKIXPublicKey(block.Bytes)
	if err != nil {
		return nil, "", fmt.Errorf("%w: parse published receipt signing key: %w", ErrReceiptMalformed, err)
	}
	ecPub, ok := pub.(*ecdsa.PublicKey)
	if !ok {
		return nil, "", fmt.Errorf("%w: published receipt signing key is %T, want *ecdsa.PublicKey", ErrReceiptMalformed, pub)
	}

	return ecPub, kid, nil
}

// WithReceiptVerification enables automatic verification of KAS decision
// receipts on the decrypt path. Every rewrap result returned by KAS is checked
// against kasPublicKey — the receipt signature must be authentic and the
// receipt's tdf_policy_hash must match the policy of the TDF being decrypted —
// before the payload key is reconstructed.
//
// Verification is fail-closed: any receipt that fails to verify fails the whole
// decrypt with an error wrapping ErrReceiptSignatureInvalid,
// ErrReceiptPolicyMismatch or ErrReceiptMalformed. A rewrap result that carries
// no receipt at all is skipped silently, so a KAS that predates receipt support
// keeps working unchanged.
//
// The key is normally obtained from FetchKASReceiptKey. When this option is not
// supplied the decrypt path is untouched and no verification is performed.
func WithReceiptVerification(kasPublicKey *ecdsa.PublicKey) Option {
	return func(c *config) {
		c.receiptVerificationKey = kasPublicKey
	}
}
