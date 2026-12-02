// Control-plane gRPC client. Adapted from agent-substrate/substrate
// internal/ateclient/builder.go (Apache-2.0, Copyright 2026 The Agent
// Substrate Authors); OTel tracing and the metrics clientset are dropped.
package substrate

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"fmt"
	"os"
	"strings"
	"sync"
	"time"

	"google.golang.org/grpc"
	"google.golang.org/grpc/credentials"

	"github.com/viveksupe/Trident/third_party/ateapi"

	authv1 "k8s.io/api/authentication/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/client-go/kubernetes"
	_ "k8s.io/client-go/plugin/pkg/client/auth" // gcp/oidc/oauth exec plugin support
	"k8s.io/client-go/rest"
)

// roundRobinServiceConfig spreads RPCs over every ateapi replica (headless
// Service) instead of pinning one connection. internal/ateapiauth dials with
// the same policy.
const roundRobinServiceConfig = `{"loadBalancingConfig": [{"round_robin":{}}]}`

// servingCertSignerName and liveBundleSelector mirror the ClusterTrustBundle
// projected-volume sources in-cluster clients mount to verify substrate
// Service serving certificates.
const (
	servingCertSignerName = "servicedns.podcert.ate.dev/identity"
	liveBundleSelector    = "podcert.ate.dev/canarying=live"
)

// APIClient wraps the ateapi ControlClient and owns its transport.
type APIClient struct {
	ateapi.ControlClient
	conn   *grpc.ClientConn
	cancel func() // stops the out-of-cluster tunnel resolver, if any
}

// Close tears down the connection and any port-forward.
func (c *APIClient) Close() {
	if c.conn != nil {
		_ = c.conn.Close()
	}
	if c.cancel != nil {
		c.cancel()
	}
}

// NewAPIClient connects to the ate api Service. An empty endpoint dials
// api.<namespace>.svc:443 in-cluster, or — when running outside the cluster —
// through a self-healing port-forward (see tunnel.go): the tunnel is
// re-established whenever its pinned api pod restarts, so the client
// survives node reboots and pod reschedules without a process restart.
// cfg comes from kubeConfig(); it is passed separately so tests and the
// dialer can share one kubeconfig load.
func NewAPIClient(ctx context.Context, cfg *rest.Config, endpoint, tokenFile, apiService, clientSA, systemNamespace string) (*APIClient, error) {
	clientset, err := kubeClientset(cfg)
	if err != nil {
		return nil, fmt.Errorf("k8s client: %w", err)
	}
	apiHost := serviceDNSName(apiService, systemNamespace)

	// Verify the server before the bearer token rides along below.
	tlsCfg, err := serverTLSConfig(ctx, clientset, apiHost)
	if err != nil {
		return nil, err
	}

	var opts []grpc.DialOption
	opts = append(opts, grpc.WithTransportCredentials(credentials.NewTLS(tlsCfg)))
	opts = append(opts, grpc.WithDefaultServiceConfig(roundRobinServiceConfig))

	tokenOpt, err := bearerTokenDialOption(ctx, clientset, tokenFile, clientSA, systemNamespace, apiHost)
	if err != nil {
		return nil, err
	}
	opts = append(opts, tokenOpt)

	target := endpoint
	var tunnels *tunnelBuilder
	if target == "" {
		if inCluster() {
			target = apiHost + ":443"
		} else {
			tunnelClientset, err := kubeClientset(cfg)
			if err != nil {
				return nil, fmt.Errorf("k8s client: %w", err)
			}
			tunnels = &tunnelBuilder{
				cfg:       cfg,
				clientset: tunnelClientset,
				namespace: systemNamespace,
				service:   apiService,
				port:      443,
			}
			// The resolver owns the tunnel lifecycle: it establishes the first
			// tunnel and re-establishes it whenever the pinned pod dies, so the
			// client survives node reboots and pod reschedules without a restart.
			target = "tunnel:///ateapi"
			opts = append(opts, grpc.WithResolvers(tunnels))
		}
	}
	conn, err := grpc.NewClient(target, opts...)
	if err != nil {
		if tunnels != nil {
			tunnels.closeAll()
		}
		return nil, fmt.Errorf("dial ateapi at %s: %w", target, err)
	}
	api := &APIClient{ControlClient: ateapi.NewControlClient(conn), conn: conn}
	if tunnels != nil {
		api.cancel = tunnels.closeAll
	}
	return api, nil
}

// serverTLSConfig verifies a Service's servicedns serving certificate for
// serverName via live ClusterTrustBundles. Adapted from
// internal/ateclient/builder.go's serverTLSConfig.
func serverTLSConfig(ctx context.Context, clientset kubernetes.Interface, serverName string) (*tls.Config, error) {
	bundles, err := newTrustBundleClient(clientset)
	if err != nil {
		return nil, fmt.Errorf("discover ClusterTrustBundle API: %w", err)
	}
	items, err := bundles.list(ctx, liveBundleSelector)
	if err != nil {
		return nil, fmt.Errorf("list ClusterTrustBundles: %w", err)
	}

	roots := x509.NewCertPool()
	found := false
	for _, item := range items {
		if item.signerName != servingCertSignerName {
			continue
		}
		if !roots.AppendCertsFromPEM([]byte(item.trustBundle)) {
			return nil, fmt.Errorf("ClusterTrustBundle %s contains no valid certificates", item.name)
		}
		found = true
	}
	if !found {
		return nil, fmt.Errorf("no live ClusterTrustBundle found for signer %q", servingCertSignerName)
	}

	return &tls.Config{
		MinVersion: tls.VersionTLS13,
		RootCAs:    roots,
		ServerName: serverName,
	}, nil
}

// bearerTokenDialOption attaches a token from tokenFile when set, else mints a
// clientSA ServiceAccount token with audience apiHost.
//
// The minted token authenticates as the ServiceAccount principal, not as
// whoever runs the client (same semantics as internal/ateclient).
func bearerTokenDialOption(ctx context.Context, clientset kubernetes.Interface, tokenFile, clientSA, systemNamespace, apiHost string) (grpc.DialOption, error) {
	if tokenFile != "" {
		return grpc.WithPerRPCCredentials(&staticBearer{path: tokenFile}), nil
	}
	// Long-running shims outlive a token minted at startup: the credential
	// re-mints itself whenever a call needs a token within 5 minutes of
	// expiry (a "long-lived shim" was silently bricked by the fixed 1 h
	// token in an earlier version).
	return grpc.WithPerRPCCredentials(&saTokenCreds{
		clientset:  clientset,
		namespace:  systemNamespace,
		sa:         clientSA,
		audience:   apiHost,
		expiration: 3600,
	}), nil
}

// staticBearer is a bearer-token gRPC credential backed by a token file; the
// file is re-read when it changes (a rotated projected token used to leave
// the shim pinned to the bytes minted at startup).
type staticBearer struct {
	mu   sync.Mutex
	path string
	tok  string
	mod  time.Time
}

func (c *staticBearer) token() (string, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	st, err := os.Stat(c.path)
	if err != nil {
		return "", fmt.Errorf("read token file: %w", err)
	}
	if c.tok == "" || !st.ModTime().Equal(c.mod) {
		b, err := os.ReadFile(c.path)
		if err != nil {
			return "", fmt.Errorf("read token file: %w", err)
		}
		tok := strings.TrimSpace(string(b))
		if tok == "" {
			return "", fmt.Errorf("token file %q is empty", c.path)
		}
		c.tok, c.mod = tok, st.ModTime()
	}
	return c.tok, nil
}

func (c *staticBearer) GetRequestMetadata(_ context.Context, _ ...string) (map[string]string, error) {
	tok, err := c.token()
	if err != nil {
		return nil, err
	}
	return map[string]string{"authorization": "Bearer " + tok}, nil
}
func (c *staticBearer) RequireTransportSecurity() bool { return true }

// saTokenCreds is a refreshing bearer credential: keeps a SA-minted token
// alive for the life of the process.
type saTokenCreds struct {
	mu         sync.Mutex
	clientset  kubernetes.Interface
	namespace  string
	sa         string
	audience   string
	expiration int64

	token   string
	expires time.Time
}

func (c *saTokenCreds) mint(ctx context.Context) (string, time.Time, error) {
	expirationSeconds := int64(3600)
	tr := &authv1.TokenRequest{
		Spec: authv1.TokenRequestSpec{
			Audiences:         []string{c.audience},
			ExpirationSeconds: &expirationSeconds,
		},
	}
	token, err := c.clientset.CoreV1().ServiceAccounts(c.namespace).CreateToken(ctx, c.sa, tr, metav1.CreateOptions{})
	if err != nil {
		return "", time.Time{}, fmt.Errorf("request ateapi bearer token for SA %s/%s: %w", c.namespace, c.sa, err)
	}
	if token.Status.Token == "" {
		return "", time.Time{}, fmt.Errorf("ateapi bearer token response was empty")
	}
	return token.Status.Token, time.Now().Add(time.Duration(expirationSeconds) * time.Second), nil
}

func (c *saTokenCreds) fresh(ctx context.Context) (string, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.token != "" && time.Until(c.expires) > 5*time.Minute {
		return c.token, nil
	}
	token, expiresAt, err := c.mint(ctx)
	if err != nil {
		return "", err
	}
	c.token, c.expires = token, expiresAt
	return token, nil
}

func (c *saTokenCreds) GetRequestMetadata(ctx context.Context, _ ...string) (map[string]string, error) {
	token, err := c.fresh(ctx)
	if err != nil {
		return nil, err
	}
	return map[string]string{"authorization": "Bearer " + token}, nil
}
func (c *saTokenCreds) RequireTransportSecurity() bool { return true }
