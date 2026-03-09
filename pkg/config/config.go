// Copyright 2021 The Sigstore Authors.
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//     http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.
//

package config

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"os"
	"reflect"
	"regexp"
	"strings"
	"text/template"
	"time"

	"github.com/coreos/go-oidc/v3/oidc"
	lru "github.com/hashicorp/golang-lru/v2"
	"github.com/sigstore/fulcio/pkg/certificate"
	fulciogrpc "github.com/sigstore/fulcio/pkg/generated/protobuf"
	"github.com/sigstore/fulcio/pkg/log"
	"github.com/sigstore/sigstore/pkg/signature"
	"github.com/spiffe/go-spiffe/v2/spiffeid"
	"gopkg.in/yaml.v3"
)

const defaultOIDCDiscoveryTimeout = 10 * time.Second

// All hostnames for subject and issuer OIDC claims must have at least a
// top-level and second-level domain
const minimumHostnameLength = 2

type verifierWithConfig struct {
	*oidc.IDTokenVerifier
	*oidc.Config
}

type bearerTokenTransport struct {
	Transport http.RoundTripper
	Token     string
}

func (t *bearerTokenTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	req = req.Clone(req.Context())
	req.Header.Set("Authorization", "Bearer "+t.Token)
	return t.Transport.RoundTrip(req)
}

type FulcioConfig struct {
	OIDCIssuers map[string]OIDCIssuer `json:"OIDCIssuers,omitempty" yaml:"oidc-issuers,omitempty"`

	// A meta issuer has a templated URL of the form:
	//   https://oidc.eks.*.amazonaws.com/id/*
	// Where * can match a single hostname or URI path parts
	// (in particular, no '.' or '/' are permitted, among
	// other special characters)  Some examples we want to match:
	// * https://oidc.eks.us-west-2.amazonaws.com/id/B02C93B6A2D30341AD01E1B6D48164CB
	// * https://container.googleapis.com/v1/projects/mattmoor-credit/locations/us-west1-b/clusters/tenant-cluster
	MetaIssuers map[string]OIDCIssuer `json:"MetaIssuers,omitempty" yaml:"meta-issuers,omitempty"`

	// It defines metadata to be used for the CIProvider identity provider principal.
	// The CI provider has a generic logic for ci providers, this metadata is used
	// to define the right behavior for each ci provider that is defined
	// on the configuration file
	CIIssuerMetadata map[string]IssuerMetadata `json:"CIIssuerMetadata,omitempty" yaml:"ci-issuer-metadata,omitempty"`

	// MTCSubtreeSigners defines multiple signers for MTC subtree signatures.
	MTCSubtreeSigners []SubtreeSignerConfig `json:"mtc_subtree_signers,omitempty" yaml:"mtc-subtree-signers,omitempty"`

	// HybridMode configures ITU-T X.509 (2019) hybrid certificates with both
	// classical (ECDSA) and alternative (ML-DSA) signatures.
	HybridMode *HybridModeConfig `json:"hybrid_mode,omitempty" yaml:"hybrid-mode,omitempty"`

	// verifiers is a fixed mapping from our OIDCIssuers to their OIDC verifiers.
	verifiers map[string][]*verifierWithConfig
	// lru is an LRU cache of recently used verifiers for our meta issuers.
	lru *lru.TwoQueueCache[string, []*verifierWithConfig]
}

type IssuerMetadata struct {
	// Defaults contains key-value pairs that can be used for filling the templates from ExtensionTemplates
	// If a key cannot be found on the token claims, the template will use the defaults
	DefaultTemplateValues map[string]string `json:"DefaultTemplateValues,omitempty" yaml:"default-template-values,omitempty"`
	// ExtensionTemplates contains a mapping between certificate extension and token claim
	// Provide either strings following https://pkg.go.dev/text/template syntax,
	// e.g "{{ .url }}/{{ .repository }}"
	// or non-templated strings with token claim keys to be replaced,
	// e.g "job_workflow_sha"
	ExtensionTemplates certificate.Extensions `json:"ExtensionTemplates,omitempty" yaml:"extension-templates,omitempty"`
	// Template for the Subject Alternative Name extension
	// It's typically the same value as Build Signer URI
	SubjectAlternativeNameTemplate string `json:"SubjectAlternativeNameTemplate,omitempty" yaml:"subject-alternative-name-template,omitempty"`
}

// SubtreeSignerConfig configures a single subtree signer for MTC batching.
type SubtreeSignerConfig struct {
	// KeySource specifies where the private key is stored: "file", "kms", "pkcs11"
	KeySource string `json:"key_source" yaml:"key-source"`

	// FileKeyPath is the path to a PEM-encoded private key file (for key_source="file")
	FileKeyPath string `json:"file_key_path,omitempty" yaml:"file-key-path,omitempty"`

	// FileKeyPassword is the optional password for encrypted key files (for key_source="file")
	FileKeyPassword string `json:"file_key_password,omitempty" yaml:"file-key-password,omitempty"`

	// KMSResourceID is a KMS URI identifying the key (for key_source="kms")
	KMSResourceID string `json:"kms_resource_id,omitempty" yaml:"kms-resource-id,omitempty"`

	// knrc - to implement
	// // PKCS11Config configures HSM access (for key_source="pkcs11")
	// PKCS11Config *PKCS11Config `json:"pkcs11,omitempty" yaml:"pkcs11,omitempty"`

	// Enabled determines if this signer is active
	Enabled bool `json:"enabled" yaml:"enabled"`
}

// PKCS11Config configures PKCS#11 HSM access for subtree signing.
// knrc - to implement
// type PKCS11Config struct {
// }

// HybridModeConfig configures ITU-T X.509 (2019) hybrid certificates.
type HybridModeConfig struct {
	// Enabled determines if hybrid certificate issuance is available.
	Enabled bool `json:"enabled" yaml:"enabled"`

	// DefaultEnabled determines if hybrid certificates are issued by default
	// when no specific mode is requested (and not MTC mode).
	DefaultEnabled bool `json:"default_enabled,omitempty" yaml:"default-enabled,omitempty"`

	// AltKeySource specifies where the alternative private key is stored: "file" or "kms".
	AltKeySource string `json:"alt_key_source" yaml:"alt-key-source"`

	// AltKeyPath is the path to a PEM-encoded alternative private key file (for alt_key_source="file").
	AltKeyPath string `json:"alt_key_path,omitempty" yaml:"alt-key-path,omitempty"`

	// AltKeyPassword is the optional password for encrypted alternative key files.
	AltKeyPassword string `json:"alt_key_password,omitempty" yaml:"alt-key-password,omitempty"`

	// AltKMSResourceID is a KMS URI identifying the alternative key (for alt_key_source="kms").
	AltKMSResourceID string `json:"alt_kms_resource_id,omitempty" yaml:"alt-kms-resource-id,omitempty"`

	// AltAlgorithm specifies the alternative algorithm using the registry flag format
	// (e.g., "ml-dsa-65", "ml-dsa-87").
	AltAlgorithm string `json:"alt_algorithm" yaml:"alt-algorithm"`
}

type OIDCIssuer struct {
	// The expected issuer of an OIDC token
	IssuerURL string `json:"IssuerURL,omitempty" yaml:"issuer-url,omitempty"`
	// The expected client ID of the OIDC token
	ClientID string `json:"ClientID" yaml:"client-id,omitempty"`
	// Used to determine the subject of the certificate and if additional
	// certificate values are needed
	Type IssuerType `json:"Type" yaml:"type,omitempty"`
	// CIProvider is an optional configuration to map token claims to extensions for CI workflows
	CIProvider string `json:"CIProvider,omitempty" yaml:"ci-provider,omitempty"`
	// Optional, if the issuer is in a different claim in the OIDC token
	IssuerClaim string `json:"IssuerClaim,omitempty" yaml:"issuer-claim,omitempty"`
	// The domain that must be present in the subject for 'uri' issuer types
	// Also used to create an email for 'username' issuer types
	SubjectDomain string `json:"SubjectDomain,omitempty" yaml:"subject-domain,omitempty"`
	// SPIFFETrustDomain specifies the trust domain that 'spiffe' issuer types
	// issue ID tokens for. Tokens with a different trust domain will be
	// rejected.
	SPIFFETrustDomain string `json:"SPIFFETrustDomain,omitempty" yaml:"spiffe-trust-domain,omitempty"`
	// Optional, the challenge claim expected for the issuer
	// Set if using a custom issuer
	ChallengeClaim string `json:"ChallengeClaim,omitempty" yaml:"challenge-claim,omitempty"`
	// Optional, the description for the issuer
	Description string `json:"Description,omitempty" yaml:"description,omitempty"`
	// Optional, the contact for the issuer team
	// Usually it is a email
	Contact string `json:"Contact,omitempty" yaml:"contact,omitempty"`

	// CACert is an optional parameter that holds the CA certificate in PEM format.
	// This is used to trust the TLS certificate signed by an internal CA when interacting
	// with some OIDC providers, preventing x509 certificate verification failures.
	CACert string `json:"CACert,omitempty" yaml:"ca-cert,omitempty"`

	// SkipEmailVerification skips the email_verified claim check for email-type issuers.
	// This should only be set to true for trusted internal identity providers (e.g., Microsoft Entra, ADFS)
	// that perform email verification through their own processes but don't include the email_verified claim.
	SkipEmailVerification bool `json:"SkipEmailVerification,omitempty" yaml:"skip-email-verification,omitempty"`
}

func metaRegex(issuer string) (*regexp.Regexp, error) {
	// Quote all of the "meta" characters like `.` to avoid
	// those literal characters in the URL matching any character.
	// This will ALSO quote `*`, so we replace the quoted version.
	quoted := regexp.QuoteMeta(issuer)

	// Replace the quoted `*` with a regular expression that
	// will match alpha-numeric parts with common additional
	// "special" characters.
	replaced := strings.ReplaceAll(quoted, regexp.QuoteMeta("*"), "[-_a-zA-Z0-9]+")

	// Compile into a regular expression.
	return regexp.Compile(replaced)
}

// GetIssuer looks up the issuer configuration for an `issuerURL`
// coming from an incoming OIDC token.  If no matching configuration
// is found, then it returns `false`.
func (fc *FulcioConfig) GetIssuer(issuerURL string) (OIDCIssuer, bool) {
	iss, ok := fc.OIDCIssuers[issuerURL]
	if ok {
		return iss, ok
	}

	for meta, iss := range fc.MetaIssuers {
		re, err := metaRegex(meta)
		if err != nil {
			continue // Shouldn't happen, we check parsing the config
		}
		if re.MatchString(issuerURL) {
			// If it matches, then return a concrete OIDCIssuer
			// configuration for this issuer URL.
			return OIDCIssuer{
				IssuerURL:             issuerURL,
				ClientID:              iss.ClientID,
				Type:                  iss.Type,
				IssuerClaim:           iss.IssuerClaim,
				SubjectDomain:         iss.SubjectDomain,
				CIProvider:            iss.CIProvider,
				SkipEmailVerification: iss.SkipEmailVerification,
			}, true
		}
	}

	return OIDCIssuer{}, false
}

// GetVerifier fetches a token verifier for the given `issuerURL`
// coming from an incoming OIDC token.  If no matching configuration
// is found, then it returns `false`.
func (fc *FulcioConfig) GetVerifier(issuerURL string, opts ...InsecureOIDCConfigOption) (*oidc.IDTokenVerifier, bool) {
	iss, ok := fc.GetIssuer(issuerURL)
	if !ok {
		return nil, false
	}
	cfg := &oidc.Config{ClientID: iss.ClientID}
	for _, o := range opts {
		o(cfg)
	}
	// Look up our fixed issuer verifiers
	v, ok := fc.verifiers[issuerURL]
	if ok {
		for _, c := range v {
			if reflect.DeepEqual(c.Config, cfg) {
				return c.IDTokenVerifier, true
			}
		}
	}

	// Look in the LRU cache for a verifier
	v, ok = fc.lru.Get(issuerURL)
	if ok {
		for _, c := range v {
			if reflect.DeepEqual(c.Config, cfg) {
				return c.IDTokenVerifier, true
			}
		}
	}

	// If this issuer hasn't been recently used, or we have special config options, then create a new verifier
	// and add it to the LRU cache.

	client, err := httpClientForIssuer(fc, iss)
	if err != nil {
		log.Logger.Warnf("error building http client for issuer %q: %s", iss.IssuerURL, err)
		return nil, false
	}

	ctx, cancel := context.WithTimeout(context.Background(), defaultOIDCDiscoveryTimeout)
	defer cancel()

	provider, err := oidc.NewProvider(oidc.ClientContext(ctx, client), issuerURL)
	if err != nil {
		log.Logger.Errorf("Failed to create provider for issuer URL %q: %v", issuerURL, err)
		return nil, false
	}

	vwf := &verifierWithConfig{provider.Verifier(cfg), cfg}
	if v == nil {
		v = []*verifierWithConfig{vwf}
	} else {
		v = append(v, vwf)
	}

	fc.lru.Add(issuerURL, v)
	return vwf.IDTokenVerifier, true
}

type InsecureOIDCConfigOption func(opt *oidc.Config)

func WithSkipExpiryCheck() InsecureOIDCConfigOption {
	return func(c *oidc.Config) {
		c.SkipExpiryCheck = true
	}
}

// ToIssuers returns a proto representation of the OIDC issuer configuration.
func (fc *FulcioConfig) ToIssuers() []*fulciogrpc.OIDCIssuer {
	var issuers []*fulciogrpc.OIDCIssuer

	for _, cfgIss := range fc.OIDCIssuers {
		issuer := &fulciogrpc.OIDCIssuer{
			Issuer:                &fulciogrpc.OIDCIssuer_IssuerUrl{IssuerUrl: cfgIss.IssuerURL},
			Audience:              cfgIss.ClientID,
			SpiffeTrustDomain:     cfgIss.SPIFFETrustDomain,
			ChallengeClaim:        issuerToChallengeClaim(cfgIss.Type, cfgIss.ChallengeClaim),
			IssuerType:            cfgIss.Type.String(),
			SubjectDomain:         cfgIss.SubjectDomain,
			SkipEmailVerification: cfgIss.SkipEmailVerification,
		}
		issuers = append(issuers, issuer)
	}

	for metaIss, cfgIss := range fc.MetaIssuers {
		issuer := &fulciogrpc.OIDCIssuer{
			Issuer:                &fulciogrpc.OIDCIssuer_WildcardIssuerUrl{WildcardIssuerUrl: metaIss},
			Audience:              cfgIss.ClientID,
			SpiffeTrustDomain:     cfgIss.SPIFFETrustDomain,
			ChallengeClaim:        issuerToChallengeClaim(cfgIss.Type, cfgIss.ChallengeClaim),
			IssuerType:            cfgIss.Type.String(),
			SubjectDomain:         cfgIss.SubjectDomain,
			SkipEmailVerification: cfgIss.SkipEmailVerification,
		}
		issuers = append(issuers, issuer)
	}

	return issuers
}

func httpClientForIssuer(fc *FulcioConfig, iss OIDCIssuer) (*http.Client, error) {
	transportProvider := func(transport *http.Transport) http.RoundTripper {
		return transport
	}

	_, hasK8SIssuer := fc.GetIssuer(k8sIssuerURL)
	if iss.Type == IssuerTypeKubernetes && hasK8SIssuer {
		// Add the Kubernetes cluster's CA to the client's CA pool
		certs, err := os.ReadFile(k8sCA)
		if err != nil {
			return nil, fmt.Errorf("unable to read cluster CA file: %w", err)
		}
		iss.CACert = string(certs)

		if _, err := os.Stat(k8sTokenFile); err == nil {
			// add the authentication header
			tokenBytes, err := os.ReadFile(k8sTokenFile)
			if err != nil {
				return nil, fmt.Errorf("unable to read cluster token file: %w", err)
			}
			transportProvider = func(transport *http.Transport) http.RoundTripper {
				return &bearerTokenTransport{
					Transport: transport,
					Token:     string(tokenBytes),
				}
			}
		} else {
			if errors.Is(err, os.ErrNotExist) {
				log.Logger.Warnf("Kubernetes token file can't be found on path: %s", k8sTokenFile)
			} else {
				return nil, err
			}
		}
	}

	if iss.CACert != "" {
		rootCAs, _ := x509.SystemCertPool()
		if rootCAs == nil {
			rootCAs = x509.NewCertPool()
		}
		if ok := rootCAs.AppendCertsFromPEM([]byte(iss.CACert)); !ok {
			return nil, fmt.Errorf("failed to append custom CA cert for issuer URL %q", iss.IssuerURL)
		}

		transport := &http.Transport{
			TLSClientConfig: &tls.Config{
				RootCAs:    rootCAs,
				MinVersion: tls.VersionTLS12,
			},
		}
		return &http.Client{Transport: transportProvider(transport)}, nil
	}
	return http.DefaultClient, nil
}

func (fc *FulcioConfig) prepare() error {
	fc.verifiers = make(map[string][]*verifierWithConfig, len(fc.OIDCIssuers))
	for _, iss := range fc.OIDCIssuers {
		if err := fc.insertVerifier(iss); err != nil {
			log.Logger.Errorf("error creating provider for issuer URL %q: %v", iss.IssuerURL, err)
			continue
		}
	}

	cache, err := lru.New2Q[string, []*verifierWithConfig](100 /* size */)
	if err != nil {
		return fmt.Errorf("lru: %w", err)
	}
	fc.lru = cache
	return nil
}

var (
	k8sCA = "/var/run/fulcio/ca.crt"
	// k8sTokenFile specifies the standard path where Kubernetes automatically
	// mounts the projected service account token for a pod.
	// This path is publicly known and not a sensitive credential itself,
	// hence the Gosec G101 warning is a false positive and is suppressed.
	// #nosec G101
	k8sTokenFile = "/var/run/secrets/kubernetes.io/serviceaccount/token"
	k8sIssuerURL = "https://kubernetes.default.svc"
)

func (fc *FulcioConfig) insertVerifier(iss OIDCIssuer) error {
	client, err := httpClientForIssuer(fc, iss)
	if err != nil {
		return err
	}

	ctx, cancel := context.WithTimeout(context.Background(), defaultOIDCDiscoveryTimeout)
	defer cancel()
	provider, err := oidc.NewProvider(oidc.ClientContext(ctx, client), iss.IssuerURL)
	if err != nil {
		return err
	}
	cfg := &oidc.Config{ClientID: iss.ClientID}
	fc.verifiers[iss.IssuerURL] = []*verifierWithConfig{{provider.Verifier(cfg), cfg}}
	return nil
}

type IssuerType string

func (it IssuerType) String() string {
	return string(it)
}

const (
	IssuerTypeBuildkiteJob      = "buildkite-job"
	IssuerTypeEmail             = "email"
	IssuerTypeGithubWorkflow    = "github-workflow"
	IssuerTypeCodefreshWorkflow = "codefresh-workflow"
	IssuerTypeGitLabPipeline    = "gitlab-pipeline"
	IssuerTypeChainguard        = "chainguard-identity"
	IssuerTypeKubernetes        = "kubernetes"
	IssuerTypeSpiffe            = "spiffe"
	IssuerTypeURI               = "uri"
	IssuerTypeUsername          = "username"
	IssuerTypeCIProvider        = "ci-provider"
)

func parseConfig(b []byte) (cfg *FulcioConfig, err error) {
	cfg = &FulcioConfig{}
	if err := json.Unmarshal(b, cfg); err != nil {
		if err = yaml.Unmarshal(b, cfg); err != nil {
			return nil, fmt.Errorf("unmarshal: %w", err)
		}
	}

	return cfg, nil
}

func validateConfig(conf *FulcioConfig) error {
	if conf == nil {
		return errors.New("nil config")
	}

	for _, issuer := range conf.OIDCIssuers {
		if issuer.CACert != "" {
			rootCAs := x509.NewCertPool()
			if ok := rootCAs.AppendCertsFromPEM([]byte(issuer.CACert)); !ok {
				return fmt.Errorf("failed to parse CA certificate for issuer %s", issuer.IssuerURL)
			}
		}

		if issuer.IssuerClaim != "" && issuer.Type != IssuerTypeEmail {
			return errors.New("only email issuers can use issuer claim mapping")
		}
		if issuer.Type == IssuerTypeSpiffe {
			if issuer.SPIFFETrustDomain == "" {
				return errors.New("spiffe issuer must have SPIFFETrustDomain set")
			}
			// verify that trust domain is valid
			if _, err := spiffeid.TrustDomainFromString(issuer.SPIFFETrustDomain); err != nil {
				return errors.New("spiffe trust domain is invalid")
			}
		}
		if issuer.Type == IssuerTypeURI {
			if issuer.SubjectDomain == "" {
				return errors.New("uri issuer must have SubjectDomain set")
			}
			uDomain, err := url.Parse(issuer.SubjectDomain)
			if err != nil {
				return err
			}
			if uDomain.Scheme == "" {
				return errors.New("SubjectDomain for uri must contain scheme")
			}
			uIssuer, err := url.Parse(issuer.IssuerURL)
			if err != nil {
				return err
			}
			if uIssuer.Scheme == "" {
				return errors.New("issuer for uri must contain scheme")
			}
			// The domain in the configuration must match the domain (excluding the subdomain) of the issuer
			// In order to declare this configuration, a test must have been done to prove ownership
			// over both the issuer and domain configuration values.
			// Valid examples:
			// * SubjectDomain = https://example.com, IssuerURL = https://accounts.example.com
			// * SubjectDomain = https://accounts.example.com, IssuerURL = https://accounts.example.com
			// * SubjectDomain = https://users.example.com, IssuerURL = https://accounts.example.com
			if err := isURISubjectAllowed(uDomain, uIssuer); err != nil {
				return err
			}
		}
		if issuer.Type == IssuerTypeUsername {
			if issuer.SubjectDomain == "" {
				return errors.New("username issuer must have SubjectDomain set")
			}
			uDomain, err := url.Parse(issuer.SubjectDomain)
			if err != nil {
				return err
			}
			if uDomain.Scheme != "" {
				return errors.New("SubjectDomain for username should not contain scheme")
			}
			uIssuer, err := url.Parse(issuer.IssuerURL)
			if err != nil {
				return err
			}
			if uIssuer.Scheme == "" {
				return errors.New("issuer for username must contain scheme")
			}
			// The domain in the configuration must match the domain (excluding the subdomain) of the issuer
			// In order to declare this configuration, a test must have been done to prove ownership
			// over both the issuer and domain configuration values.
			// Valid examples:
			// * SubjectDomain = example.com, IssuerURL = https://accounts.example.com
			// * SubjectDomain = accounts.example.com, IssuerURL = https://accounts.example.com
			// * SubjectDomain = users.example.com, IssuerURL = https://accounts.example.com
			if err := validateAllowedDomain(issuer.SubjectDomain, uIssuer.Hostname()); err != nil {
				return err
			}
		}

		if issuerToChallengeClaim(issuer.Type, issuer.ChallengeClaim) == "" {
			return errors.New("issuer missing challenge claim")
		}
	}

	for _, metaIssuer := range conf.MetaIssuers {
		if metaIssuer.CACert != "" {
			rootCAs := x509.NewCertPool()
			if ok := rootCAs.AppendCertsFromPEM([]byte(metaIssuer.CACert)); !ok {
				return fmt.Errorf("failed to parse CA certificate for meta issuer %s", metaIssuer.IssuerURL)
			}
		}

		if metaIssuer.Type == IssuerTypeSpiffe {
			// This would establish a many to one relationship for OIDC issuers
			// to trust domains so we fail early and reject this configuration.
			return errors.New("SPIFFE meta issuers not supported")
		}

		if issuerToChallengeClaim(metaIssuer.Type, metaIssuer.ChallengeClaim) == "" {
			return errors.New("issuer missing challenge claim")
		}
	}

	if err := validateCIIssuerMetadata(conf); err != nil {
		return err
	}

	if err := validateMTCSubtreeSigners(conf); err != nil {
		return err
	}

	return validateHybridMode(conf)
}

var DefaultConfig = &FulcioConfig{
	OIDCIssuers: map[string]OIDCIssuer{
		"https://oauth2.sigstore.dev/auth": {
			IssuerURL:   "https://oauth2.sigstore.dev/auth",
			ClientID:    "sigstore",
			IssuerClaim: "$.federated_claims.connector_id",
			Type:        IssuerTypeEmail,
		},
		"https://accounts.google.com": {
			IssuerURL: "https://accounts.google.com",
			ClientID:  "sigstore",
			Type:      IssuerTypeEmail,
		},
		"https://token.actions.githubusercontent.com": {
			IssuerURL: "https://token.actions.githubusercontent.com",
			ClientID:  "sigstore",
			Type:      IssuerTypeGithubWorkflow,
		},
	},
}

type configKey struct{}

func With(ctx context.Context, cfg *FulcioConfig) context.Context {
	ctx = context.WithValue(ctx, configKey{}, cfg)
	return ctx
}

func FromContext(ctx context.Context) *FulcioConfig {
	untyped := ctx.Value(configKey{})
	if untyped == nil {
		return nil
	}
	return untyped.(*FulcioConfig)
}

// It checks that the templates defined are parseable
// We should check it during the service bootstrap to avoid errors further
func validateCIIssuerMetadata(fulcioConfig *FulcioConfig) error {
	checkParse := func(temp string) error {
		t := template.New("").Option("missingkey=error")
		_, err := t.Parse(temp)
		return err
	}

	for _, ciIssuerMetadata := range fulcioConfig.CIIssuerMetadata {
		v := reflect.ValueOf(ciIssuerMetadata.ExtensionTemplates)
		for i := range v.NumField() {
			s := v.Field(i).String()
			err := checkParse(s)
			if err != nil {
				return err
			}
		}

		err := checkParse(ciIssuerMetadata.SubjectAlternativeNameTemplate)
		if err != nil {
			return err
		}
	}
	return nil
}

// validateMTCSubtreeSigners validates the MTC subtree signer configuration.
func validateMTCSubtreeSigners(fulcioConfig *FulcioConfig) error {
	if len(fulcioConfig.MTCSubtreeSigners) == 0 {
		return nil
	}

	enabledCount := 0

	for i, signer := range fulcioConfig.MTCSubtreeSigners {
		if !signer.Enabled {
			continue
		}

		enabledCount++

		switch signer.KeySource {
		case "file":
		case "kms":
		default:
			return fmt.Errorf("MTC subtree signer %d: invalid key_source %q, must be one of: file, kms", i, signer.KeySource)
		}

		configCount := 0
		if signer.FileKeyPath != "" {
			configCount++
		}
		if signer.KMSResourceID != "" {
			configCount++
		}
		// knrc - implement support for PKCS11
		// if signer.PKCS11Config != nil {
		// 	configCount++
		// }
		if configCount > 1 {
			return fmt.Errorf("MTC subtree signer %d: only one of file_key_path or kms_resource_id config can be specified", i)
		}
		if configCount == 0 {
			return fmt.Errorf("MTC subtree signer %d: must specify one of file_key_path or kms_resource_id config", i)
		}

		switch signer.KeySource {
		case "file":
			if signer.FileKeyPath == "" {
				return fmt.Errorf("MTC subtree signer %d: file_key_path is required for key_source=file", i)
			}
		case "kms":
			if signer.KMSResourceID == "" {
				return fmt.Errorf("MTC subtree signer %d: kms_resource_id is required for key_source=kms", i)
			}
			if !strings.Contains(signer.KMSResourceID, "://") {
				return fmt.Errorf("MTC subtree signer %d: kms_resource_id must be a valid URI (e.g., gcpkms://...)", i)
			}
			// knrc - implement support for PKCS11
			// case "pkcs11":
		}
	}

	if enabledCount == 0 {
		return errors.New("at least one MTC subtree signer must be enabled")
	}

	return nil
}

// validateHybridMode validates the hybrid certificate mode configuration.
func validateHybridMode(fulcioConfig *FulcioConfig) error {
	if fulcioConfig.HybridMode == nil || !fulcioConfig.HybridMode.Enabled {
		return nil
	}

	hybrid := fulcioConfig.HybridMode

	// Validate key source
	switch hybrid.AltKeySource {
	case "file":
		if hybrid.AltKeyPath == "" {
			return errors.New("hybrid mode: alt_key_path is required for alt_key_source=file")
		}
	case "kms":
		if hybrid.AltKMSResourceID == "" {
			return errors.New("hybrid mode: alt_kms_resource_id is required for alt_key_source=kms")
		}
		if !strings.Contains(hybrid.AltKMSResourceID, "://") {
			return errors.New("hybrid mode: alt_kms_resource_id must be a valid URI (e.g., gcpkms://...)")
		}
	case "":
		return errors.New("hybrid mode: alt_key_source is required when hybrid mode is enabled")
	default:
		return fmt.Errorf("hybrid mode: invalid alt_key_source %q, must be one of: file, kms", hybrid.AltKeySource)
	}

	if hybrid.AltAlgorithm == "" {
		return errors.New("hybrid mode: alt_algorithm is required")
	}
	if _, err := signature.ParseSignatureAlgorithmFlag(hybrid.AltAlgorithm); err != nil {
		return fmt.Errorf("hybrid mode: invalid alt_algorithm %q: %w", hybrid.AltAlgorithm, err)
	}

	return nil
}

// Load a config from disk, or use defaults
func Load(configPath string) (*FulcioConfig, error) {
	if _, err := os.Stat(configPath); os.IsNotExist(err) {
		log.Logger.Infof("No config at %s, using defaults: %v", configPath, DefaultConfig)
		config := DefaultConfig
		if err := config.prepare(); err != nil {
			return nil, err
		}
		return config, nil
	}
	b, err := os.ReadFile(configPath)
	if err != nil {
		return nil, fmt.Errorf("read file: %w", err)
	}
	return Read(b)
}

// Read parses the bytes of a config
func Read(b []byte) (*FulcioConfig, error) {
	config, err := parseConfig(b)
	if err != nil {
		return nil, fmt.Errorf("parse: %w", err)
	}

	err = validateConfig(config)
	if err != nil {
		return nil, fmt.Errorf("validate: %w", err)
	}

	if err := config.prepare(); err != nil {
		return nil, err
	}
	return config, nil
}

// isURISubjectAllowed compares the subject and issuer URIs,
// returning an error if the scheme or the hostnames do not match
func isURISubjectAllowed(subject, issuer *url.URL) error {
	if subject.Scheme != issuer.Scheme {
		return fmt.Errorf("subject (%s) and issuer (%s) URI schemes do not match", subject.Scheme, issuer.Scheme)
	}

	return validateAllowedDomain(subject.Hostname(), issuer.Hostname())
}

// validateAllowedDomain compares two hostnames, returning an error if the
// top-level and second-level domains do not match
// TODO: This does not work for domains that end in co.jp or co.uk. We should consider
// using eTLDs, or removing this validation when we can challenge domain ownership.
func validateAllowedDomain(subjectHostname, issuerHostname string) error {
	// If the hostnames exactly match, return early
	if subjectHostname == issuerHostname {
		return nil
	}

	// Compare the top level and second level domains
	sHostname := strings.Split(subjectHostname, ".")
	iHostname := strings.Split(issuerHostname, ".")
	if len(sHostname) < minimumHostnameLength {
		return fmt.Errorf("URI hostname too short: %s", subjectHostname)
	}
	if len(iHostname) < minimumHostnameLength {
		return fmt.Errorf("URI hostname too short: %s", issuerHostname)
	}
	if sHostname[len(sHostname)-1] == iHostname[len(iHostname)-1] &&
		sHostname[len(sHostname)-2] == iHostname[len(iHostname)-2] {
		return nil
	}
	return fmt.Errorf("hostname top-level and second-level domains do not match: %s, %s", subjectHostname, issuerHostname)
}

func issuerToChallengeClaim(issType IssuerType, challengeClaim string) string {
	if challengeClaim != "" {
		return challengeClaim
	}
	switch issType {
	case IssuerTypeBuildkiteJob:
		return "sub"
	case IssuerTypeGitLabPipeline:
		return "sub"
	case IssuerTypeEmail:
		return "email"
	case IssuerTypeGithubWorkflow:
		return "sub"
	case IssuerTypeCIProvider:
		return "sub"
	case IssuerTypeCodefreshWorkflow:
		return "sub"
	case IssuerTypeChainguard:
		return "sub"
	case IssuerTypeKubernetes:
		return "sub"
	case IssuerTypeSpiffe:
		return "sub"
	case IssuerTypeURI:
		return "sub"
	case IssuerTypeUsername:
		return "sub"
	default:
		return ""
	}
}
