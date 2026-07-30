// Implements: CONTRACT:github.com/opentdf/platform:C1-LOGGING-KEY-MANAGER.1.2
// Data model: CONTRACT:github.com/opentdf/platform:D1-KAS-RECEIPT.1.1

package kas

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"encoding/pem"
	"fmt"
	"log/slog"
	"net"
	"net/url"
	"strings"

	"github.com/go-viper/mapstructure/v2"
	"github.com/opentdf/platform/lib/hashchain"
	"github.com/opentdf/platform/lib/ocrypto"
	kaspb "github.com/opentdf/platform/protocol/go/kas"
	"github.com/opentdf/platform/protocol/go/kas/kasconnect"
	"github.com/opentdf/platform/service/internal/security"
	"github.com/opentdf/platform/service/kas/access"
	"github.com/opentdf/platform/service/logger"
	"github.com/opentdf/platform/service/pkg/cache"
	"github.com/opentdf/platform/service/pkg/config"
	"github.com/opentdf/platform/service/pkg/serviceregistry"
	"github.com/opentdf/platform/service/trust"
	"github.com/opentdf/platform/service/wellknownconfiguration"
)

// pemBlockTypePublicKey is the PEM block type for a PKIX/SPKI-encoded public
// key, shared by the receipt-key publication and the key indexer's PEM parsing.
const pemBlockTypePublicKey = "PUBLIC KEY"

func OnConfigUpdate(p *access.Provider) serviceregistry.OnConfigUpdateHook {
	return func(ctx context.Context, cfg config.ServiceConfig) error {
		var kasCfg access.KASConfig
		if err := mapstructure.Decode(cfg, &kasCfg); err != nil {
			return fmt.Errorf("invalid kas cfg [%v] %w", cfg, err)
		}

		p.ApplyConfig(kasCfg, p.SecurityConfig())
		p.Logger.TraceContext(ctx, "kas config reloaded", slog.Any("config", p.KASConfig))
		logSupportedMechanisms(ctx, p.Logger, p.KeyDelegator, &p.KASConfig)

		return nil
	}
}

func NewRegistration() *serviceregistry.Service[kasconnect.AccessServiceHandler] {
	p := new(access.Provider)
	onConfigUpdate := OnConfigUpdate(p)
	return &serviceregistry.Service[kasconnect.AccessServiceHandler]{
		ServiceOptions: serviceregistry.ServiceOptions[kasconnect.AccessServiceHandler]{
			Namespace:      "kas",
			ServiceDesc:    &kaspb.AccessService_ServiceDesc,
			ConnectRPCFunc: kasconnect.NewAccessServiceHandler,
			OnConfigUpdate: onConfigUpdate,
			RegisterFunc: func(srp serviceregistry.RegistrationParams) (kasconnect.AccessServiceHandler, serviceregistry.HandlerServer) {
				var kasCfg access.KASConfig
				if err := mapstructure.Decode(srp.Config, &kasCfg); err != nil {
					panic(fmt.Errorf("invalid kas cfg [%v] %w", srp.Config, err))
				}

				var cacheClient *cache.Cache
				if kasCfg.KeyCacheExpiration != 0 {
					var err error
					cacheClient, err = srp.NewCacheClient(cache.Options{
						Expiration: kasCfg.KeyCacheExpiration,
					})
					if err != nil {
						panic(err)
					}
				}

				var kmgrs []string

				// Attestable PDP PoC: generate the ECDSA P-256 receipt signing
				// key (CONTRACT:github.com/opentdf/platform:C1-LOGGING-KEY-MANAGER.1.2
				// / CONTRACT:github.com/opentdf/platform:D1-KAS-RECEIPT.1.1). Fresh
				// per startup, not persisted (PoC scope). A failure here is
				// non-fatal: receipts are simply not produced.
				receiptSigningKey, receiptSigningKeyID := setupReceiptSigningKey(srp.Logger)

				// Attestable PDP PoC: resolve this KAS's public URL and the
				// platform's public base URL once, so every receipt is
				// self-contained — a holder can identify the issuing KAS (kas_url)
				// and locate the well-known document publishing its verifying key
				// (platform_endpoint). Best-effort; empty on failure.
				receiptSigner := newReceiptSigner(
					receiptSigningKey,
					receiptKASURL(srp, kasCfg),
					receiptPlatformEndpoint(srp),
					srp.Logger,
				)

				if kasCfg.Preview.KeyManagement {
					srp.Logger.Info("preview feature: key management is enabled")

					kasURL, err := determineKASURL(srp, kasCfg)
					if err != nil {
						panic(fmt.Errorf("failed to determine KAS URL: %w", err))
					}

					srp.Logger.Debug("determined KAS URL", slog.String("kas_url", kasURL.String()))

					// Configure new delegation service
					p.KeyDelegator = trust.NewDelegatingKeyService(NewPlatformKeyIndexer(srp.SDK, kasURL.String(), srp.Logger), srp.Logger, cacheClient)
					for _, manager := range srp.KeyManagerCtxFactories {
						p.KeyDelegator.RegisterKeyManagerCtxWithAlgorithms(manager.Name, manager.Factory, manager.SupportedAlgorithms)
						kmgrs = append(kmgrs, manager.Name)
					}

					// Register Basic Key Manager
					p.KeyDelegator.RegisterKeyManagerCtxWithAlgorithms(security.BasicManagerName, func(_ context.Context, opts *trust.KeyManagerFactoryOptions) (trust.KeyManager, error) {
						bm, err := security.NewBasicManager(opts.Logger, opts.Cache, kasCfg.RootKey)
						if err != nil {
							return nil, err
						}
						return bm, nil
					}, security.BasicManagerSupportedAlgorithms)
					kmgrs = append(kmgrs, security.BasicManagerName)
					// Explicitly set the default manager for session key generation.
					// This should be configurable, e.g., defaulting to BasicManager or an HSM if available.
					p.KeyDelegator.SetDefaultMode(security.BasicManagerName, "", nil) // Example: default to BasicManager

					// Attestable PDP PoC: in the key-management (lazy multi-manager)
					// path the receipt log is constructed as a log host. Receipts
					// are still produced from the rewrap handler via ReceiptLog;
					// per-manager Decrypt/DeriveKey interception is deferred here
					// (see CONTRACT:github.com/opentdf/platform:C1-LOGGING-KEY-MANAGER.1.2
					// "Future evolution").
					p.ReceiptLog = newReceiptLogHost(receiptSigner, srp.Logger)
				} else {
					// Set up both the legacy CryptoProvider and the new SecurityProvider
					kasCfg.UpgradeMapToKeyring(srp.OTDF.CryptoProvider)
					p.CryptoProvider = srp.OTDF.CryptoProvider //nolint:staticcheck // Legacy field retained during migration.

					inProcessService := initSecurityProviderAdapter(p.CryptoProvider, kasCfg, srp.Logger) //nolint:staticcheck // Legacy field retained during migration.

					p.KeyDelegator = trust.NewDelegatingKeyService(inProcessService, srp.Logger, nil)

					// Attestable PDP PoC: wrap the in-process manager with the
					// LoggingKeyManager so rewrap-path Decrypt/DeriveKey calls are
					// intercepted and the same instance hosts the receipt log
					// (CONTRACT:github.com/opentdf/platform:C1-LOGGING-KEY-MANAGER.1.2).
					// When no signing key is available, the in-process manager is
					// registered unwrapped so KAS still serves rewraps (without
					// receipts).
					registeredManager, logged := wrapWithReceiptLog(inProcessService, receiptSigner, srp.Logger)
					if logged != nil {
						p.ReceiptLog = logged
					}
					p.KeyDelegator.RegisterKeyManagerCtxWithAlgorithms(inProcessService.Name(), func(_ context.Context, _ *trust.KeyManagerFactoryOptions) (trust.KeyManager, error) {
						return registeredManager, nil
					}, security.InProcessSupportedAlgorithms)
					// Set default for non-key-management mode
					p.KeyDelegator.SetDefaultMode(inProcessService.Name(), "", nil)
					kmgrs = append(kmgrs, inProcessService.Name())
				}
				srp.Logger.Info("kas registered trust.KeyManagers", slog.Any("key_managers", kmgrs))

				p.SDK = srp.SDK
				p.Logger = srp.Logger
				p.ApplyConfig(kasCfg, srp.Security)
				p.Tracer = srp.Tracer

				srp.Logger.Debug("kas config loaded", slog.Any("config", p.KASConfig))
				logSupportedMechanisms(context.Background(), srp.Logger, p.KeyDelegator, &p.KASConfig)

				if err := srp.RegisterReadinessCheck("kas", p.IsReady); err != nil {
					srp.Logger.Error("failed to register kas readiness check", slog.String("error", err.Error()))
				}

				// Attestable PDP PoC: publish the receipt signing public key so
				// clients can fetch it from GET /.well-known/opentdf-configuration
				// and verify receipts offline
				// (CONTRACT:github.com/opentdf/platform:D1-KAS-RECEIPT.1.1).
				publishReceiptSigningKey(receiptSigningKey, receiptSigningKeyID, srp.Logger)

				return p, nil
			},
		},
	}
}

// setupReceiptSigningKey generates the ECDSA P-256 key used to sign decision
// receipts and computes its published key ID (SHA-256 thumbprint of the DER
// SubjectPublicKeyInfo, base64url). For PoC scope the key is generated fresh at
// every KAS startup and never persisted; production requires persistent,
// rotatable storage. On failure it returns (nil, "") and logs a warning so KAS
// continues to serve rewraps without receipts.
func setupReceiptSigningKey(l *logger.Logger) (*ecdsa.PrivateKey, string) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		if l != nil {
			l.Warn("attestable pdp: failed to generate receipt signing key; receipts disabled", slog.Any("error", err))
		}
		return nil, ""
	}
	kid, err := hashchain.KeyThumbprint(&key.PublicKey)
	if err != nil {
		if l != nil {
			l.Warn("attestable pdp: failed to compute receipt key id; receipts disabled", slog.Any("error", err))
		}
		return nil, ""
	}
	return key, kid
}

// newReceiptSigner builds the hash-chain signer that stamps and signs decision
// receipts. It is best-effort and non-fatal, consistent with the PoC's rule that
// the receipt path never fails a rewrap: on a nil key (receipts already
// disabled) or a construction failure it returns nil, which leaves
// Provider.ReceiptLog without a signer and suppresses receipt generation.
func newReceiptSigner(key *ecdsa.PrivateKey, kasURL, platformEndpoint string, l *logger.Logger) *hashchain.Signer {
	if key == nil {
		return nil
	}
	signer, err := hashchain.NewSigner(key, kasURL, platformEndpoint)
	if err != nil {
		if l != nil {
			l.Warn("attestable pdp: failed to construct receipt signer; receipts disabled", slog.Any("error", err))
		}
		return nil
	}
	return signer
}

// newReceiptLogHost builds a log-host-only LoggingKeyManager (no inner manager)
// for paths where receipts are produced from the rewrap handler but per-manager
// interception is not wired. Returns nil when receipts are disabled (no signer),
// which leaves Provider.ReceiptLog nil and suppresses receipt generation.
func newReceiptLogHost(signer *hashchain.Signer, l *logger.Logger) *trust.LoggingKeyManager {
	if signer == nil {
		return nil
	}
	return trust.NewLoggingKeyManager(nil, signer, l)
}

// wrapWithReceiptLog wraps inner with a LoggingKeyManager when a signer is
// available, so rewrap-path Decrypt/DeriveKey calls are intercepted and the same
// instance hosts the receipt log. It returns the manager to register and the
// receipt log; when receipts are disabled (no signer) it returns inner unwrapped
// and a nil log.
func wrapWithReceiptLog(inner trust.KeyManager, signer *hashchain.Signer, l *logger.Logger) (trust.KeyManager, *trust.LoggingKeyManager) {
	if signer == nil {
		return inner, nil
	}
	logged := trust.NewLoggingKeyManager(inner, signer, l)
	return logged, logged
}

// receiptKASURL resolves this KAS's public endpoint for embedding in receipts.
// It is best-effort and non-fatal: on failure it logs and returns an empty
// string so receipts are still produced (just without kas_url), consistent with
// the PoC's rule that the receipt path never fails a rewrap
// (CONTRACT:github.com/opentdf/platform:C1-LOGGING-KEY-MANAGER.1.2).
func receiptKASURL(srp serviceregistry.RegistrationParams, kasCfg access.KASConfig) string {
	kasURL, err := determineKASURL(srp, kasCfg)
	if err != nil {
		if srp.Logger != nil {
			srp.Logger.Warn("attestable pdp: could not determine KAS URL; receipts will omit kas_url", slog.Any("error", err))
		}
		return ""
	}
	return kasURL.String()
}

// receiptPlatformEndpoint resolves the platform's public base URL for embedding
// in receipts. This is the origin that serves
// GET /.well-known/opentdf-configuration, where the receipt signing key is
// published — deliberately not the KAS URL, which identifies the KAS service and
// may carry a path that is not a valid well-known base.
//
// It is best-effort and non-fatal: when the platform has no configured public
// hostname it returns an empty string, so receipts are still produced (just
// without platform_endpoint), consistent with the PoC's rule that the receipt
// path never fails a rewrap
// (CONTRACT:github.com/opentdf/platform:C1-LOGGING-KEY-MANAGER.1.2).
func receiptPlatformEndpoint(srp serviceregistry.RegistrationParams) string {
	if srp.OTDF == nil {
		return ""
	}
	hostname := strings.TrimSpace(srp.OTDF.PublicHostname)
	if hostname == "" {
		if srp.Logger != nil {
			srp.Logger.Warn("attestable pdp: no public hostname configured; receipts will omit platform_endpoint")
		}
		return ""
	}
	// PublicHostname is configured without a scheme; receipts carry an absolute
	// URL so a holder can use the value directly.
	if !strings.Contains(hostname, "://") {
		hostname = "https://" + hostname
	}
	return hostname
}

// publishReceiptSigningKey registers the receipt signing public key under the
// "kas" well-known namespace so SDK clients can fetch it and verify receipts
// offline. A registration failure (e.g. namespace already registered) is
// non-fatal and only logged.
func publishReceiptSigningKey(key *ecdsa.PrivateKey, kid string, l *logger.Logger) {
	if key == nil {
		return
	}
	cfg, err := receiptSigningKeyConfig(&key.PublicKey, kid)
	if err != nil {
		if l != nil {
			l.Warn("attestable pdp: failed to marshal receipt public key", slog.Any("error", err))
		}
		return
	}
	if err := wellknownconfiguration.RegisterConfiguration("kas", cfg); err != nil {
		if l != nil {
			l.Warn("attestable pdp: failed to publish receipt signing key to well-known", slog.Any("error", err))
		}
	}
}

// receiptSigningKeyConfig builds the "kas" well-known configuration payload that
// advertises the receipt signing public key. The PEM is a PKIX/SPKI-encoded
// ECDSA P-256 public key; a client fetches this from
// GET /.well-known/opentdf-configuration, parses the PEM, and uses the key to
// verify receipts offline (CONTRACT:github.com/opentdf/platform:D1-KAS-RECEIPT.1.1).
// The returned map is the single source of truth for the published shape and is
// exercised end-to-end by the well-known round-trip test.
func receiptSigningKeyConfig(pub *ecdsa.PublicKey, kid string) (map[string]any, error) {
	der, err := x509.MarshalPKIXPublicKey(pub)
	if err != nil {
		return nil, fmt.Errorf("marshal receipt public key: %w", err)
	}
	pemBytes := pem.EncodeToMemory(&pem.Block{Type: pemBlockTypePublicKey, Bytes: der})
	return map[string]any{
		"receipt_signing_key": map[string]any{
			"kid":            kid,
			"alg":            "ES256",
			"public_key_pem": string(pemBytes),
		},
	}, nil
}

func determineKASURL(srp serviceregistry.RegistrationParams, kasCfg access.KASConfig) (*url.URL, error) {
	if kasCfg.RegisteredKASURI != "" {
		srp.Logger.Debug("using registered KAS URL", slog.String("kas_url", kasCfg.RegisteredKASURI))
		kasURL, err := url.Parse(kasCfg.RegisteredKASURI)
		if err != nil {
			return nil, fmt.Errorf("invalid kas address [%s] %w", kasCfg.RegisteredKASURI, err)
		}
		return kasURL, nil
	}

	srp.Logger.Debug("no registered KAS URL found, determining based on configuration")

	// Determine KAS URL based on public hostname and server's listening port/scheme
	kasHost := srp.OTDF.PublicHostname
	serverAddr := srp.OTDF.HTTPServer.Addr

	// Extract port from serverAddr
	// serverAddr is typically in "host:port" or ":port" format
	_, port, err := net.SplitHostPort(serverAddr)
	if err != nil {
		// If SplitHostPort fails, it might be because serverAddr is just ":port"
		if strings.HasPrefix(serverAddr, ":") {
			port = strings.TrimPrefix(serverAddr, ":")
		} else {
			// Or if serverAddr is invalid or unexpected format
			return nil, fmt.Errorf("could not extract port from KAS server address '%s': %w", serverAddr, err)
		}
	}

	if kasHost == "" {
		// Fallback if PublicHostname is not configured
		hostFromServerAddr, _, _ := net.SplitHostPort(serverAddr) // Error already handled for port
		if hostFromServerAddr != "" && hostFromServerAddr != "0.0.0.0" {
			kasHost = hostFromServerAddr
		} else {
			// Default to localhost if listening on all interfaces or host is not specified in Addr
			kasHost = "localhost"
		}
	}

	scheme := "http"
	if srp.OTDF.HTTPServer.TLSConfig != nil {
		scheme = "https"
	}

	kasURLString := fmt.Sprintf("%s://%s", scheme, net.JoinHostPort(kasHost, port))

	kasURL, err := url.Parse(kasURLString)
	if err != nil {
		return nil, fmt.Errorf("invalid kas address [%s] %w", kasURLString, err)
	}

	return kasURL, nil
}

// logSupportedMechanisms emits a single INFO entry listing the cryptographic
// mechanisms this KAS instance is configured to serve. The mechanism set is
// sourced from the trust KeyManagers (what they could serve if a key were
// provisioned) and filtered by the same preview-feature gates rewrap.go
// enforces, so the log only advertises algorithms rewrap would actually accept.
func logSupportedMechanisms(ctx context.Context, l *logger.Logger, kd *trust.DelegatingKeyService, kasCfg *access.KASConfig) {
	if l == nil || kd == nil || kasCfg == nil {
		return
	}
	mechanisms := filterMechanismsByPreview(kd.SupportedAlgorithms(ctx), kasCfg)
	l.InfoContext(ctx, "kas trust mechanisms initialized", slog.Any("mechanisms", mechanisms))
}

// filterMechanismsByPreview drops algorithms whose corresponding rewrap path is
// disabled. Keep aligned with the gating in service/kas/access/rewrap.go for
// "ec-wrapped", "hybrid-wrapped", and "mlkem-wrapped" key access objects.
func filterMechanismsByPreview(algs []ocrypto.KeyType, kasCfg *access.KASConfig) []ocrypto.KeyType {
	ecEnabled := kasCfg.Preview.ECTDFEnabled

	out := make([]ocrypto.KeyType, 0, len(algs))
	for _, a := range algs {
		switch {
		case !ecEnabled && ocrypto.IsECKeyType(a):
			continue
		case !kasCfg.Preview.HybridTDFEnabled && ocrypto.IsHybridKeyType(a):
			continue
		case !kasCfg.Preview.MLKEMTDFEnabled && ocrypto.IsMLKEMKeyType(a):
			continue
		}
		out = append(out, a)
	}
	return out
}

func initSecurityProviderAdapter(cryptoProvider *security.StandardCrypto, kasCfg access.KASConfig, l *logger.Logger) trust.KeyService {
	var defaults []string
	var legacies []string
	for _, key := range kasCfg.Keyring {
		if key.Legacy {
			legacies = append(legacies, key.KID)
		} else {
			defaults = append(defaults, key.KID)
		}
	}
	if len(defaults) == 0 && len(legacies) == 0 {
		for _, alg := range []string{security.AlgorithmECP256R1, security.AlgorithmRSA2048, security.AlgorithmHPQTXWing} {
			kid := cryptoProvider.FindKID(alg)
			if kid != "" {
				defaults = append(defaults, kid)
			} else {
				l.Warn("no default key found for algorithm", slog.String("algorithm", alg))
			}
		}
	}

	return security.NewSecurityProviderAdapter(cryptoProvider, defaults, legacies)
}
