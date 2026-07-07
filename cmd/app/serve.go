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

package app

import (
	"bytes"
	"context"
	"crypto"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"flag"
	"fmt"
	"net"
	"net/http"
	"os"
	"os/signal"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"syscall"
	"time"

	v1 "github.com/sigstore/protobuf-specs/gen/pb-go/common/v1"
	"github.com/sigstore/sigstore/pkg/signature"

	"chainguard.dev/go-grpc-kit/pkg/duplex"
	ctclient "github.com/google/certificate-transparency-go/client"
	"github.com/google/certificate-transparency-go/jsonclient"
	grpcmw "github.com/grpc-ecosystem/go-grpc-middleware"
	grpc_zap "github.com/grpc-ecosystem/go-grpc-middleware/logging/zap"
	grpc_recovery "github.com/grpc-ecosystem/go-grpc-middleware/recovery"
	grpc_retry "github.com/grpc-ecosystem/go-grpc-middleware/retry"
	grpc_prometheus "github.com/grpc-ecosystem/go-grpc-prometheus"
	"github.com/grpc-ecosystem/grpc-gateway/v2/runtime"
	"github.com/prometheus/client_golang/prometheus"
	"github.com/prometheus/client_golang/prometheus/promhttp"
	certauth "github.com/sigstore/fulcio/pkg/ca"
	cabaseca "github.com/sigstore/fulcio/pkg/ca/baseca"
	"github.com/sigstore/fulcio/pkg/ca/ephemeralca"
	"github.com/sigstore/fulcio/pkg/ca/fileca"
	googlecav1 "github.com/sigstore/fulcio/pkg/ca/googleca/v1"
	"github.com/sigstore/fulcio/pkg/ca/hybrid"
	"github.com/sigstore/fulcio/pkg/ca/kmsca"
	"github.com/sigstore/fulcio/pkg/ca/pkcs11ca"
	"github.com/sigstore/fulcio/pkg/ca/tinkca"
	"github.com/sigstore/fulcio/pkg/config"
	"github.com/sigstore/fulcio/pkg/ctl"
	"github.com/sigstore/fulcio/pkg/generated/protobuf"
	"github.com/sigstore/fulcio/pkg/generated/protobuf/legacy"
	"github.com/sigstore/fulcio/pkg/identity"
	"github.com/sigstore/fulcio/pkg/log"
	"github.com/sigstore/fulcio/pkg/server"
	"github.com/sigstore/sigstore/pkg/cryptoutils"
	"github.com/sigstore/sigstore/pkg/mtccrypto"
	"github.com/sigstore/sigstore/pkg/signature/kms/gcp"
	"github.com/spf13/cobra"
	"github.com/spf13/pflag"
	"github.com/spf13/viper"
	"go.uber.org/zap"
	"goa.design/goa/v3/grpc/middleware"
	"google.golang.org/api/option"
	"google.golang.org/grpc"
	"google.golang.org/grpc/credentials/insecure"
	health "google.golang.org/grpc/health/grpc_health_v1"
	"google.golang.org/grpc/keepalive"
)

const (
	serveCmdEnvPrefix        = "FULCIO_SERVE"
	defaultConfigPath string = "/etc/fulcio-config/config.yaml"
)

var serveCmdConfigFilePath string

func newServeCmd() *cobra.Command {
	cmd := &cobra.Command{
		Use:   "serve",
		Short: "start http server with configured api",
		Long:  `Starts a http server and serves the configured api`,
		Run:   runServeCmd,
	}

	cmd.Flags().StringVarP(&serveCmdConfigFilePath, "config", "c", "", "config file containing all settings")
	cmd.Flags().String("log_type", "dev", "logger type to use (dev/prod)")
	cmd.Flags().String("ca", "", "googleca | tinkca | pkcs11ca | fileca | kmsca | ephemeralca (for testing)")
	cmd.Flags().String("aws-hsm-root-ca-path", "", "Path to root CA on disk (only used with AWS HSM)")
	cmd.Flags().String("gcp_private_ca_parent", "", "private ca parent: projects/<project>/locations/<location>/caPools/<caPool> (only used with --ca googleca)"+
		"Optionally specify /certificateAuthorities/<caID>, which will bypass CA pool load balancing.")
	cmd.Flags().String("hsm-caroot-id", "", "HSM ID for Root CA (only used with --ca pkcs11ca)")
	cmd.Flags().String("ct-log-url", "http://localhost:6962/test", "host and path (with log prefix at the end) to the ct log")
	cmd.Flags().String("ct-log-public-key-path", "", "Path to a PEM-encoded public key of the CT log, used to verify SCTs")
	cmd.Flags().String("config-path", defaultConfigPath, "path to fulcio config yaml")
	cmd.Flags().String("pkcs11-config-path", "config/crypto11.conf", "path to fulcio pkcs11 config file")
	cmd.Flags().String("fileca-cert", "", "Path to CA certificate")
	cmd.Flags().String("fileca-key", "", "Path to CA encrypted private key")
	cmd.Flags().String("fileca-key-passwd", "", "Password to decrypt CA private key")
	cmd.Flags().Bool("fileca-watch", true, "Watch filesystem for updates")
	cmd.Flags().String("alt-ca", "", "Backend for the alternative signing key: fileca | kmsca | pkcs11ca | tinkca (enables dual-key mode)")
	cmd.Flags().String("alt-fileca-key", "", "Path to alternative private key PEM file (used with --alt-ca=fileca)")
	cmd.Flags().String("alt-fileca-key-passwd", "", "Password to decrypt alternative private key (used with --alt-ca=fileca)")
	cmd.Flags().String("alt-kmsca-resource", "", "KMS key resource URI for alternative key (used with --alt-ca=kmsca)")
	cmd.Flags().String("alt-pkcs11ca-config-path", "", "Path to PKCS#11 config file for alternative key (used with --alt-ca=pkcs11ca)")
	cmd.Flags().String("alt-pkcs11ca-key-label", "PKCS11CA_ALT", "PKCS#11 key label for alternative key (used with --alt-ca=pkcs11ca)")
	cmd.Flags().String("alt-tinkca-kms-resource", "", "KMS resource URI for decrypting alternative Tink keyset (used with --alt-ca=tinkca)")
	cmd.Flags().String("alt-tinkca-keyset-path", "", "Path to encrypted Tink keyset for alternative key (used with --alt-ca=tinkca)")
	cmd.Flags().Bool("mtc-primary", false, "Treat the CA primary key as MTC batch signer cosigner; primary signatureValue becomes an MTCProof")
	cmd.Flags().Bool("mtc-alt", false, "Use a separate alt key as MTC batch signer cosigner; AltSignatureValue becomes an MTCProof")
	cmd.Flags().String("mtc-alt-key", "", "Path to MTC alt cosigner private key (used with --mtc-alt; works for any CA backend)")
	cmd.Flags().String("mtc-alt-key-passwd", "", "Password to decrypt MTC alt cosigner private key")
	cmd.Flags().Int("mtc-log-number", 0, "MTC log number within this CA (1..65535)")
	cmd.Flags().Int("mtc-batch-size", 256, "MTC batch size: number of submissions that trigger an immediate flush")
	cmd.Flags().Duration("mtc-flush-interval", 2*time.Second, "MTC maximum time a submission waits before the batch is sealed")
	cmd.Flags().String("kms-resource", "", "KMS key resource path. Must be prefixed with awskms://, azurekms://, gcpkms://, or hashivault://")
	cmd.Flags().String("kms-cert-chain-path", "", "Path to PEM-encoded CA certificate chain for KMS-backed CA")
	cmd.Flags().Uint("gcp-kms-retries", 0, "Number of retries for GCP KMS requests")
	cmd.Flags().Uint("gcp-kms-timeout", 0, "sets the RPC timeout per call for GCP KMS requests in seconds, defaults to 0 (no timeout)")
	cmd.Flags().String("tink-kms-resource", "", "KMS key resource path for encrypted Tink keyset. Must be prefixed with gcp-kms:// or aws-kms://")
	cmd.Flags().String("tink-cert-chain-path", "", "Path to PEM-encoded CA certificate chain for Tink-backed CA")
	cmd.Flags().String("tink-keyset-path", "", "Path to KMS-encrypted keyset for Tink-backed CA")
	cmd.Flags().String("host", "0.0.0.0", "The host on which to serve requests for HTTP; --http-host is alias")
	cmd.Flags().String("port", "8080", "The port on which to serve requests for HTTP; --http-port is alias")
	cmd.Flags().String("grpc-host", "0.0.0.0", "The host on which to serve requests for GRPC")
	cmd.Flags().String("grpc-port", "8081", "The port on which to serve requests for GRPC")
	cmd.Flags().String("metrics-port", "2112", "The port on which to serve prometheus metrics endpoint")
	cmd.Flags().String("legacy-unix-domain-socket", LegacyUnixDomainSocket, "The Unix domain socket used for the legacy gRPC server")
	cmd.Flags().Duration("read-header-timeout", 10*time.Second, "The time allowed to read the headers of the requests in seconds")
	cmd.Flags().String("grpc-tls-certificate", "", "the certificate file to use for secure connections - only applies to grpc-port")
	cmd.Flags().String("grpc-tls-key", "", "the private key file to use for secure connections (without passphrase) - only applies to grpc-port")
	cmd.Flags().Duration("idle-connection-timeout", 30*time.Second, "The time allowed for connections (HTTP or gRPC) to go idle before being closed by the server")
	cmd.Flags().String("ct-log.tls-ca-cert", "", "Path to TLS CA certificate used to connect to ct-log")
	cmd.Flags().StringSlice("client-signing-algorithms", buildDefaultClientSigningAlgorithms(signature.SupportedSignatureAlgorithms()), "the list of allowed client signing algorithms")

	// convert "http-host" flag to "host" and "http-port" flag to be "port"
	cmd.Flags().SetNormalizeFunc(func(_ *pflag.FlagSet, name string) pflag.NormalizedName {
		switch name {
		case "http-port":
			name = "port"
		case "http-host":
			name = "host"
		}
		return pflag.NormalizedName(name)
	})
	viper.RegisterAlias("http-host", "host")
	viper.RegisterAlias("http-port", "port")

	return cmd
}

const (
	maxMsgSize int64 = 1 << 22 // 4MiB
)

// Adaptor for logging with the CT log
type logAdaptor struct {
	logger *zap.SugaredLogger
}

func (la logAdaptor) Printf(s string, args ...any) {
	la.logger.Infof(s, args...)
}

func runServeCmd(cmd *cobra.Command, args []string) { //nolint: revive
	ctx := cmd.Context()
	// If a config file is provided, modify the viper config to locate and read it
	if err := checkServeCmdConfigFile(); err != nil {
		log.Logger.Fatal(err)
	}

	if err := viper.BindPFlags(cmd.Flags()); err != nil {
		log.Logger.Fatal(err)
	}

	// Allow recognition of environment variables such as FULCIO_SERVE_CA etc.
	viper.SetEnvPrefix(serveCmdEnvPrefix)
	viper.AutomaticEnv()

	switch viper.GetString("ca") {
	case "":
		log.Logger.Fatal("required flag \"ca\" not set")

	case "pkcs11ca":
		if !viper.IsSet("hsm-caroot-id") {
			log.Logger.Fatal("hsm-caroot-id must be set when using pkcs11ca")
		}

	case "googleca":
		if !viper.IsSet("gcp_private_ca_parent") {
			log.Logger.Fatal("gcp_private_ca_parent must be set when using googleca")
		}
		if viper.IsSet("gcp_private_ca_version") {
			// There's a MarkDeprecated function in cobra/pflags, but it doesn't use log.Logger
			log.Logger.Warn("gcp_private_ca_version is deprecated and will soon be removed; please remove it")
		}
	case "fileca":
		if !viper.IsSet("fileca-cert") {
			log.Logger.Fatal("fileca-cert must be set to certificate path when using fileca")
		}
		if !viper.IsSet("fileca-key") {
			log.Logger.Fatal("fileca-key must be set to private key path when using fileca")
		}
		if !viper.IsSet("fileca-key-passwd") {
			log.Logger.Fatal("fileca-key-passwd must be set to encryption password for private key file when using fileca")
		}
	case "kmsca":
		if !viper.IsSet("kms-resource") {
			log.Logger.Fatal("kms-resource must be set when using kmsca")
		}
		if !viper.IsSet("kms-cert-chain-path") {
			log.Logger.Fatal("kms-cert-chain-path must be set when using kmsca")
		}
	case "tinkca":
		if !viper.IsSet("tink-kms-resource") {
			log.Logger.Fatal("tink-kms-resource must be set when using tinkca")
		}
		if !viper.IsSet("tink-cert-chain-path") {
			log.Logger.Fatal("tink-cert-chain-path must be set when using tinkca")
		}
		if !viper.IsSet("tink-keyset-path") {
			log.Logger.Fatal("tink-keyset-path must be set when using tinkca")
		}
	case "ephemeralca":
		// this is a no-op since this is a self-signed in-memory CA for testing
	default:
		log.Logger.Fatalf("--ca=%s is not a valid selection. Try: pkcs11ca, googleca, fileca, or ephemeralca", viper.GetString("ca"))
	}

	switch viper.GetString("alt-ca") {
	case "":
		// no alt key; single-key mode
	case "fileca":
		if !viper.IsSet("alt-fileca-key") {
			log.Logger.Fatal("alt-fileca-key must be set when using --alt-ca=fileca")
		}
	case "kmsca":
		if !viper.IsSet("alt-kmsca-resource") {
			log.Logger.Fatal("alt-kmsca-resource must be set when using --alt-ca=kmsca")
		}
	case "pkcs11ca":
		if !viper.IsSet("alt-pkcs11ca-config-path") {
			log.Logger.Fatal("alt-pkcs11ca-config-path must be set when using --alt-ca=pkcs11ca")
		}
	case "tinkca":
		if !viper.IsSet("alt-tinkca-kms-resource") {
			log.Logger.Fatal("alt-tinkca-kms-resource must be set when using --alt-ca=tinkca")
		}
		if !viper.IsSet("alt-tinkca-keyset-path") {
			log.Logger.Fatal("alt-tinkca-keyset-path must be set when using --alt-ca=tinkca")
		}
	default:
		log.Logger.Fatalf("--alt-ca=%s is not valid; use: fileca, kmsca, pkcs11ca, tinkca", viper.GetString("alt-ca"))
	}

	// Setup the logger to dev/prod
	log.ConfigureLogger(viper.GetString("log_type"))

	algorithmStrings := viper.GetStringSlice("client-signing-algorithms")
	var algorithmConfig []v1.PublicKeyDetails
	for _, s := range algorithmStrings {
		algorithmValue, err := signature.ParseSignatureAlgorithmFlag(s)
		if err != nil {
			log.Logger.Fatal(err)
		}
		algorithmConfig = append(algorithmConfig, algorithmValue)
	}
	algorithmRegistry, err := signature.NewAlgorithmRegistryConfig(algorithmConfig)
	if err != nil {
		log.Logger.Fatalf("error loading --client-signing-algorithms=%s: %v", algorithmConfig, err)
	}

	// from https://github.com/golang/glog/commit/fca8c8854093a154ff1eb580aae10276ad6b1b5f
	_ = flag.CommandLine.Parse([]string{})

	cp := viper.GetString("config-path")
	if cp == defaultConfigPath {
		if _, err := os.Stat(cp); os.IsNotExist(err) {
			log.Logger.Warnf("warn loading --config-path=%s: %v, fall back to json", cp, err)
			cp = strings.TrimSuffix(cp, ".yaml") + ".json"
		}
	}

	cfg, err := config.Load(cp)
	if err != nil {
		log.Logger.Fatalf("error loading --config-path=%s: %v", cp, err)
	}

	var baseca certauth.CertificateAuthority
	switch viper.GetString("ca") {
	case "googleca":
		baseca, err = googlecav1.NewCertAuthorityService(cmd.Context(), viper.GetString("gcp_private_ca_parent"))
	case "pkcs11ca":
		params := pkcs11ca.Params{
			ConfigPath: viper.GetString("pkcs11-config-path"),
			RootID:     viper.GetString("hsm-caroot-id"),
		}
		if viper.IsSet("aws-hsm-root-ca-path") {
			path := viper.GetString("aws-hsm-root-ca-path")
			params.CAPath = &path
		}
		baseca, err = pkcs11ca.NewPKCS11CA(params)
	case "fileca":
		baseca, err = fileca.NewFileCA(viper.GetString("fileca-cert"), viper.GetString("fileca-key"),
			viper.GetString("fileca-key-passwd"), viper.GetBool("fileca-watch"))
	case "ephemeralca":
		baseca, err = ephemeralca.NewEphemeralCA()
	case "kmsca":
		var data []byte
		data, err = os.ReadFile(filepath.Clean(viper.GetString("kms-cert-chain-path")))
		if err != nil {
			log.Logger.Fatalf("error reading the kms certificate chain from '%s': %v", viper.GetString("kms-cert-chain-path"), err)
		}
		var certs []*x509.Certificate
		certs, err = cryptoutils.LoadCertificatesFromPEM(bytes.NewReader(data))
		if err != nil {
			log.Logger.Fatalf("error loading the PEM certificates from the kms certificate chain from '%s': %v", viper.GetString("kms-cert-chain-path"), err)
		}
		opts := make([]signature.RPCOption, 0)
		callOpts := []grpc_retry.CallOption{grpc_retry.WithMax(viper.GetUint("gcp-kms-retries")), grpc_retry.WithPerRetryTimeout(time.Duration(viper.GetUint("gcp-kms-timeout")) * time.Second)}
		opts = append(opts, gcp.WithGoogleAPIClientOption(option.WithGRPCDialOption(grpc.WithUnaryInterceptor(grpc_retry.UnaryClientInterceptor(callOpts...)))))
		baseca, err = kmsca.NewKMSCA(cmd.Context(), viper.GetString("kms-resource"), certs, opts...)
	case "tinkca":
		baseca, err = tinkca.NewTinkCA(cmd.Context(),
			viper.GetString("tink-kms-resource"), viper.GetString("tink-keyset-path"), viper.GetString("tink-cert-chain-path"))
	default:
		err = fmt.Errorf("invalid value for configured CA: %v", baseca)
	}
	if err != nil {
		log.Logger.Fatal(err)
	}
	defer baseca.Close()

	if altCA := viper.GetString("alt-ca"); altCA != "" {
		altSigner, err := buildAltSigner(cmd.Context())
		if err != nil {
			log.Logger.Fatalf("error loading alt signer (--alt-ca=%s): %v", altCA, err)
		}
		signerCA, ok := baseca.(certauth.SignerWithChain)
		if !ok {
			log.Logger.Fatalf("--ca=%s does not support dual-key mode (must implement ca.SignerWithChain)", viper.GetString("ca"))
		}
		baseca, err = cabaseca.NewHybridBaseCA(signerCA, altSigner)
		if err != nil {
			log.Logger.Fatalf("error creating dual-key CA: %v", err)
		}
	}

	var ctClient ctl.CTLogClient
	if logURL := viper.GetString("ct-log-url"); logURL != "" {
		opts := jsonclient.Options{
			Logger: logAdaptor{logger: log.Logger},
		}
		// optionally add CT log public key to verify SCTs
		if pubKeyPath := viper.GetString("ct-log-public-key-path"); pubKeyPath != "" {
			pemPubKey, err := os.ReadFile(filepath.Clean(pubKeyPath))
			if err != nil {
				log.Logger.Fatal(err)
			}
			opts.PublicKey = string(pemPubKey)
		}
		var httpClient *http.Client
		if tlsCaCertPath := viper.GetString("ct-log.tls-ca-cert"); tlsCaCertPath != "" {
			tlsCaCert, err := os.ReadFile(filepath.Clean(tlsCaCertPath))
			if err != nil {
				log.Logger.Fatal(err)
			}
			caCertPool := x509.NewCertPool()
			if ok := caCertPool.AppendCertsFromPEM(tlsCaCert); !ok {
				log.Logger.Fatal("failed to append TLS CA certificate")
			}
			tlsConfig := &tls.Config{
				RootCAs:    caCertPool,
				MinVersion: tls.VersionTLS12,
			}
			transport := &http.Transport{
				TLSClientConfig: tlsConfig,
			}
			httpClient = &http.Client{
				Timeout:   30 * time.Second,
				Transport: transport,
			}
		} else {
			httpClient = &http.Client{
				Timeout: 30 * time.Second,
			}
		}
		inner, err := ctclient.New(logURL, httpClient, opts)
		if err != nil {
			log.Logger.Fatal(err)
		}
		ctClient = server.NewMultiSCTLogClient(inner, httpClient, logURL)
	}

	switch {
	case viper.GetBool("mtc-primary"):
		// Primary-slot MTC: signatureValue = MTCProof.
		// If --mtc-alt is also set, both keys become cosigners in one BatchSigner.
		signerCA, ok := baseca.(certauth.SignerWithChain)
		if !ok {
			log.Logger.Fatal("configured CA does not support MTC mode (must implement ca.SignerWithChain)")
		}
		_, primaryRawSigner := signerCA.GetSignerWithChain()
		primarySig, err := signature.LoadDefaultSigner(primaryRawSigner)
		if err != nil {
			log.Logger.Fatalf("error wrapping primary signer for MTC: %v", err)
		}
		cosigners := []signature.CosignerConfig{{Key: primarySig}}
		if viper.GetBool("mtc-alt") {
			altSig, err := loadAltMTCSigner()
			if err != nil {
				log.Logger.Fatalf("error loading MTC alt key: %v", err)
			}
			cosigners = append(cosigners, signature.CosignerConfig{Key: altSig})
		}
		certChain, _ := signerCA.GetSignerWithChain()
		var buildFinalLeaf signature.BuildFinalLeaf
		if ctClient != nil {
			buildFinalLeaf = hybrid.NewMTCCTBuildFinalLeaf(ctClient, certChain)
		}
		batchSigner, err := newMTCSignerFromFlags(cosigners, buildFinalLeaf, certChain[0].RawSubjectPublicKeyInfo)
		if err != nil {
			log.Logger.Fatalf("error creating MTC batch signer: %v", err)
		}
		batchSigner.Start(cmd.Context())
		defer batchSigner.Stop()
		baseca, err = cabaseca.NewMTCBaseCA(signerCA, batchSigner)
		if err != nil {
			log.Logger.Fatalf("error creating MTC primary CA: %v", err)
		}
		// CT submission is handled internally by the batch signer via buildFinalLeaf.
		// Clearing ctClient prevents grpc_server from also calling AddChain externally.
		ctClient = nil
	case viper.GetBool("mtc-alt"):
		// Alt-slot MTC: AltSignatureValue = MTCProof.
		signerCA, ok := baseca.(certauth.SignerWithChain)
		if !ok {
			log.Logger.Fatal("configured CA does not support MTC mode (must implement ca.SignerWithChain)")
		}
		altSig, err := loadAltMTCSigner()
		if err != nil {
			log.Logger.Fatalf("error loading MTC alt key: %v", err)
		}
		certChain, _ := signerCA.GetSignerWithChain()
		batchSigner, err := newMTCSignerFromFlags([]signature.CosignerConfig{{Key: altSig}}, nil, certChain[0].RawSubjectPublicKeyInfo)
		if err != nil {
			log.Logger.Fatalf("error creating MTC batch signer: %v", err)
		}
		batchSigner.Start(cmd.Context())
		defer batchSigner.Stop()
		baseca, err = cabaseca.NewHybridBaseCA(signerCA, batchSigner)
		if err != nil {
			log.Logger.Fatalf("error creating MTC alt CA: %v", err)
		}
	}
	ip := server.NewIssuerPool(cfg)

	portsMatch := viper.GetString("port") == viper.GetString("grpc-port")
	hostsMatch := viper.GetString("host") == viper.GetString("grpc-host")
	if portsMatch && hostsMatch {
		port := viper.GetInt("port")
		metricsPort := viper.GetInt("metrics-port")
		// StartDuplexServer will always return an error, log fatally if it's non-nil
		if err := StartDuplexServer(ctx, cfg, ctClient, baseca, algorithmRegistry, viper.GetString("host"), port, metricsPort, ip); err != http.ErrServerClosed {
			log.Logger.Fatal(err)
		}
		return
	}

	// waiting for http and grpc servers to shutdown gracefully
	var wg sync.WaitGroup

	httpServerEndpoint := fmt.Sprintf("%v:%v", viper.GetString("http-host"), viper.GetString("http-port"))

	reg := prometheus.NewRegistry()

	grpcServer, err := createGRPCServer(cfg, ctClient, baseca, algorithmRegistry, ip)
	if err != nil {
		log.Logger.Fatal(err)
	}
	grpcServer.setupPrometheus(reg)
	grpcServer.startTCPListener(&wg)

	legacyGRPCServer, err := createLegacyGRPCServer(cfg, viper.GetString("legacy-unix-domain-socket"), grpcServer.caService)
	if err != nil {
		log.Logger.Fatal(err)
	}
	legacyGRPCServer.startUnixListener()

	httpServer := createHTTPServer(ctx, httpServerEndpoint, grpcServer, legacyGRPCServer)
	httpServer.startListener(&wg)

	readHeaderTimeout := viper.GetDuration("read-header-timeout")
	prom := http.Server{
		Addr:              fmt.Sprintf(":%v", viper.GetString("metrics-port")),
		Handler:           promhttp.Handler(),
		ReadHeaderTimeout: readHeaderTimeout,
	}

	idleConnsClosed := make(chan struct{})
	go func() {
		sigint := make(chan os.Signal, 1)
		signal.Notify(sigint, syscall.SIGINT, syscall.SIGTERM)
		<-sigint

		// received an interrupt signal, shut down
		if err := prom.Shutdown(context.Background()); err != nil {
			// error from closing listeners, or context timeout
			log.Logger.Errorf("HTTP server Shutdown: %v", err)
		}
		close(idleConnsClosed)
		log.Logger.Info("stopped prom server")
	}()
	if err := prom.ListenAndServe(); err != nil && !errors.Is(err, http.ErrServerClosed) {
		log.Logger.Fatal(err)
	}
	<-idleConnsClosed
	log.Logger.Info("prom server shutdown")

	// wait for http and grpc servers to shutdown
	wg.Wait()
}

// buildAltSigner constructs a signature.Signer from the --alt-ca backend flags.
// It does not load a certificate chain; the alt key is validated against the
// primary CA cert's SubjectAltPublicKeyInfo inside NewHybridBaseCA.
func buildAltSigner(ctx context.Context) (signature.Signer, error) {
	var rawSigner crypto.Signer
	var err error
	switch viper.GetString("alt-ca") {
	case "fileca":
		rawSigner, err = fileca.NewSigner(viper.GetString("alt-fileca-key"), viper.GetString("alt-fileca-key-passwd"))
	case "kmsca":
		rawSigner, err = kmsca.NewSigner(ctx, viper.GetString("alt-kmsca-resource"))
	case "pkcs11ca":
		rawSigner, err = pkcs11ca.NewSigner(viper.GetString("alt-pkcs11ca-config-path"), viper.GetString("alt-pkcs11ca-key-label"))
	case "tinkca":
		rawSigner, err = tinkca.NewSigner(ctx, viper.GetString("alt-tinkca-kms-resource"), viper.GetString("alt-tinkca-keyset-path"))
	default:
		return nil, fmt.Errorf("unsupported --alt-ca=%s", viper.GetString("alt-ca"))
	}
	if err != nil {
		return nil, err
	}
	return signature.LoadDefaultSigner(rawSigner)
}

// loadAltMTCSigner loads the MTC alt cosigner key specified by --mtc-alt-key.
func loadAltMTCSigner() (signature.Signer, error) {
	altKeyPath := viper.GetString("mtc-alt-key")
	if altKeyPath == "" {
		return nil, errors.New("--mtc-alt-key must be set when --mtc-alt is set")
	}
	pf := cryptoutils.SkipPassword
	if passwd := viper.GetString("mtc-alt-key-passwd"); passwd != "" {
		pf = cryptoutils.StaticPasswordFunc([]byte(passwd))
	}
	return signature.LoadSignerFromPEMFileWithOpts(altKeyPath, pf)
}

// newMTCSignerFromFlags creates an MTCSigner using the MTC flags from viper.
// caCertSPKI is the DER-encoded SubjectPublicKeyInfo of the issuing CA
// certificate, it is used to derive the log origin.
// buildFinalLeaf may be nil when CT log submission is not configured.
func newMTCSignerFromFlags(cosigners []signature.CosignerConfig, buildFinalLeaf signature.BuildFinalLeaf, caCertSPKI []byte) (*signature.MTCSigner, error) {
	logNumber := uint16(viper.GetInt("mtc-log-number"))
	return signature.NewMTCSigner(signature.MTCSignerConfig{
		LogOrigin:      mtccrypto.ComputeLogOrigin(caCertSPKI, logNumber),
		LogNumber:      logNumber,
		Cosigners:      cosigners,
		BatchSize:      viper.GetInt("mtc-batch-size"),
		FlushInterval:  viper.GetDuration("mtc-flush-interval"),
		BuildFinalLeaf: buildFinalLeaf,
	})
}

func checkServeCmdConfigFile() error {
	if serveCmdConfigFilePath != "" {
		if _, err := os.Stat(serveCmdConfigFilePath); err != nil {
			return fmt.Errorf("unable to stat config file provided: %w", err)
		}
		abspath, err := filepath.Abs(serveCmdConfigFilePath)
		if err != nil {
			return fmt.Errorf("unable to determine absolute path of config file provided: %w", err)
		}
		extWithDot := filepath.Ext(abspath)
		ext := strings.TrimPrefix(extWithDot, ".")
		var extIsValid bool
		if slices.Contains(viper.SupportedExts, ext) {
			extIsValid = true
		}
		if !extIsValid {
			return fmt.Errorf("config file must have one of the following extensions: %s", strings.Join(viper.SupportedExts, ", "))
		}
		viper.SetConfigName(strings.TrimSuffix(filepath.Base(abspath), extWithDot))
		viper.SetConfigType(ext)
		viper.AddConfigPath(filepath.Dir(serveCmdConfigFilePath))
		if err := viper.ReadInConfig(); err != nil {
			return fmt.Errorf("unable to parse config file provided: %w", err)
		}
	}
	return nil
}

func duplexHealthz(_ context.Context, mux *runtime.ServeMux, endpoint string, opts []grpc.DialOption) error {
	cc, err := grpc.NewClient(endpoint, opts...)
	if err != nil {
		return err
	}
	registerHealthz := runtime.WithHealthzEndpoint(health.NewHealthClient(cc))
	registerHealthz(mux)
	return nil
}

func StartDuplexServer(ctx context.Context, cfg *config.FulcioConfig, ctClient ctl.CTLogClient, baseca certauth.CertificateAuthority, algorithmRegistry *signature.AlgorithmRegistryConfig, host string, port, metricsPort int, ip identity.IssuerPool) error {
	logger, opts := log.SetupGRPCLogging()

	d := duplex.New(
		port,
		grpc.WithTransportCredentials(insecure.NewCredentials()),
		grpc.KeepaliveParams(keepalive.ServerParameters{
			MaxConnectionIdle: viper.GetDuration("idle-connection-timeout"),
		}),
		runtime.WithMetadata(extractOIDCTokenFromAuthHeader),
		grpc.UnaryInterceptor(grpcmw.ChainUnaryServer(
			grpc_recovery.UnaryServerInterceptor(grpc_recovery.WithRecoveryHandlerContext(panicRecoveryHandler)), // recovers from per-transaction panics elegantly, so put it first
			middleware.UnaryRequestID(middleware.UseXRequestIDMetadataOption(true), middleware.XRequestMetadataLimitOption(128)),
			grpc_zap.UnaryServerInterceptor(logger, opts...),
			PassFulcioConfigThruContext(cfg),
			grpc_prometheus.UnaryServerInterceptor,
		)),
		grpc.MaxRecvMsgSize(int(maxMsgSize)),
		runtime.WithForwardResponseOption(setResponseCodeModifier),
	)

	// GRPC server
	grpcCAServer := server.NewGRPCCAServer(ctClient, baseca, algorithmRegistry, ip)
	protobuf.RegisterCAServer(d.Server, grpcCAServer)
	if err := d.RegisterHandler(ctx, protobuf.RegisterCAHandlerFromEndpoint); err != nil {
		return fmt.Errorf("registering grpc ca handler: %w", err)
	}

	// Legacy server
	legacyGRPCCAServer := server.NewLegacyGRPCCAServer(grpcCAServer)
	legacy.RegisterCAServer(d.Server, legacyGRPCCAServer)
	if err := d.RegisterHandler(ctx, legacy.RegisterCAHandlerFromEndpoint); err != nil {
		return fmt.Errorf("registering legacy grpc ca handler: %w", err)
	}

	// Prometheus
	reg := prometheus.NewRegistry()
	grpcMetrics := grpc_prometheus.DefaultServerMetrics
	grpcMetrics.EnableHandlingTimeHistogram()
	reg.MustRegister(grpcMetrics, server.MetricLatency, server.RequestsCount)
	grpc_prometheus.Register(d.Server)

	// Healthz
	health.RegisterHealthServer(d.Server, grpcCAServer)
	if err := d.RegisterHandler(ctx, duplexHealthz); err != nil {
		return fmt.Errorf("registering healthz endpoint: %w", err)
	}

	// Register prometheus handle.
	d.RegisterListenAndServeMetrics(metricsPort, false)

	lis, err := net.Listen("tcp", fmt.Sprintf("%s:%d", host, port))
	if err != nil {
		return fmt.Errorf("creating listener: %w", err)
	}
	logger.Info("Starting duplex server...")
	if err := d.Serve(ctx, lis); err != nil {
		return fmt.Errorf("duplex server: %w", err)
	}
	return nil
}

func buildDefaultClientSigningAlgorithms(allowedAlgorithms []v1.PublicKeyDetails) []string {
	var algorithmStrings []string
	for _, algorithm := range allowedAlgorithms {
		algorithmString, err := signature.FormatSignatureAlgorithmFlag(algorithm)
		if err != nil {
			log.Logger.Fatal(err)
		}
		algorithmStrings = append(algorithmStrings, algorithmString)
	}
	return algorithmStrings
}
