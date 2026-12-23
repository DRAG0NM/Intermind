// Package adapter provides native REST/infrastructure drivers for the Kubernetes module.
package adapter

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"strconv"
	"strings"
	"time"

	"github.com/DRAG0NM/Intermind/services/control-plane/modules/kubernetes/internal/domain"
)

const (
	EnvKubeAPIURL      = "KUBE_API_URL"
	EnvKubeBearerToken = "KUBE_BEARER_TOKEN"
	EnvKubeTokenFile   = "KUBE_TOKEN_FILE"
	EnvKubeCAFile      = "KUBE_CA_FILE"

	defaultInClusterTokenFile = "/var/run/secrets/kubernetes.io/serviceaccount/token"
	defaultInClusterCAFile    = "/var/run/secrets/kubernetes.io/serviceaccount/ca.crt"
	defaultKubeTimeout        = 10 * time.Second
	maxKubeResponseBytes      = 4 << 20 // 4 MiB

	annotationRollbackTargetRevision = "intermind.io/rollback-target-revision"
	annotationRestartedAt            = "kubectl.kubernetes.io/restartedAt"
)

// KubeClientConfig configures a KubeRESTClient.
type KubeClientConfig struct {
	BaseURL     string
	BearerToken string
	TokenFile   string
	CAFile      string
	HTTPClient  *http.Client
	Timeout     time.Duration
}

// KubeDeployment is a minimal representation of apps/v1 Deployment returned by the Kubernetes API.
type KubeDeployment struct {
	Namespace         string
	Name              string
	ContainerName     string
	Image             string
	Replicas          int32
	AvailableReplicas int32
	Revision          int64
	Annotations       map[string]string
	Labels            map[string]string
}

// KubeScaleResult is returned by ScaleDeployment.
type KubeScaleResult struct {
	Namespace string
	Name      string
	Replicas  int32
}

// KubeRESTClient is a lightweight stdlib-only Kubernetes apps/v1 REST API client.
type KubeRESTClient struct {
	baseURL     *url.URL
	bearerToken string
	tokenFile   string
	httpClient  *http.Client
	nowFn       func() time.Time
}

// NewKubeRESTClient constructs and validates a KubeRESTClient.
func NewKubeRESTClient(cfg KubeClientConfig) (*KubeRESTClient, error) {
	rawURL := strings.TrimSpace(cfg.BaseURL)
	if rawURL == "" {
		return nil, errors.New("kubernetes API base URL is required")
	}
	parsed, err := url.Parse(rawURL)
	if err != nil {
		return nil, fmt.Errorf("invalid kubernetes API URL %q: %w", rawURL, err)
	}
	switch strings.ToLower(parsed.Scheme) {
	case "http", "https":
	default:
		return nil, fmt.Errorf("unsupported kubernetes API URL scheme %q (expected http or https)", parsed.Scheme)
	}
	if parsed.Host == "" {
		return nil, fmt.Errorf("kubernetes API URL %q must include a host", rawURL)
	}
	parsed.Path = strings.TrimRight(parsed.Path, "/")
	parsed.RawQuery = ""
	parsed.Fragment = ""

	timeout := cfg.Timeout
	if timeout <= 0 {
		timeout = defaultKubeTimeout
	}

	httpClient := cfg.HTTPClient
	if httpClient == nil {
		transport := http.DefaultTransport.(*http.Transport).Clone()
		if caPath := strings.TrimSpace(cfg.CAFile); caPath != "" {
			pemBytes, err := os.ReadFile(caPath)
			if err != nil {
				return nil, fmt.Errorf("read kubernetes CA file %q: %w", caPath, err)
			}
			pool := x509.NewCertPool()
			if !pool.AppendCertsFromPEM(pemBytes) {
				return nil, fmt.Errorf("parse kubernetes CA certificates from %q", caPath)
			}
			transport.TLSClientConfig = &tls.Config{
				MinVersion: tls.VersionTLS12,
				RootCAs:    pool,
			}
		}
		httpClient = &http.Client{
			Timeout:   timeout,
			Transport: transport,
		}
	}

	tokenFile := strings.TrimSpace(cfg.TokenFile)
	if tokenFile == "" && strings.TrimSpace(cfg.BearerToken) == "" {
		tokenFile = defaultInClusterTokenFile
	}

	return &KubeRESTClient{
		baseURL:     parsed,
		bearerToken: strings.TrimSpace(cfg.BearerToken),
		tokenFile:   tokenFile,
		httpClient:  httpClient,
		nowFn:       func() time.Time { return time.Now().UTC() },
	}, nil
}

// NewKubeRESTClientFromEnv builds a KubeRESTClient when KUBE_API_URL is set.
// It returns (nil, nil) when KUBE_API_URL is empty so callers can fall back to simulation.
func NewKubeRESTClientFromEnv(getenv func(string) string) (*KubeRESTClient, error) {
	baseURL := strings.TrimSpace(getenv(EnvKubeAPIURL))
	if baseURL == "" {
		return nil, nil
	}
	caFile := strings.TrimSpace(getenv(EnvKubeCAFile))
	if caFile == "" {
		if info, err := os.Stat(defaultInClusterCAFile); err == nil && !info.IsDir() {
			caFile = defaultInClusterCAFile
		}
	}
	tokenFile := strings.TrimSpace(getenv(EnvKubeTokenFile))
	bearer := strings.TrimSpace(getenv(EnvKubeBearerToken))
	if bearer == "" && tokenFile == "" {
		if info, err := os.Stat(defaultInClusterTokenFile); err == nil && !info.IsDir() {
			tokenFile = defaultInClusterTokenFile
		}
	}
	return NewKubeRESTClient(KubeClientConfig{
		BaseURL:     baseURL,
		BearerToken: bearer,
		TokenFile:   tokenFile,
		CAFile:      caFile,
	})
}

func (c *KubeRESTClient) resolveToken() (string, error) {
	if c.bearerToken != "" {
		return c.bearerToken, nil
	}
	if c.tokenFile == "" {
		return "", nil
	}
	raw, err := os.ReadFile(c.tokenFile)
	if err != nil {
		if os.IsNotExist(err) && c.tokenFile == defaultInClusterTokenFile {
			return "", nil
		}
		return "", fmt.Errorf("read kubernetes bearer token file %q: %w", c.tokenFile, err)
	}
	return strings.TrimSpace(string(raw)), nil
}

func validateK8sSegment(label, val string) error {
	trimmed := strings.TrimSpace(val)
	if trimmed == "" {
		return fmt.Errorf("kubernetes %s is required", label)
	}
	if strings.ContainsAny(trimmed, "/\\?# \t\r\n") || trimmed == "." || trimmed == ".." {
		return fmt.Errorf("invalid kubernetes %s %q", label, val)
	}
	return nil
}

func (c *KubeRESTClient) deploymentEndpoint(namespace, name, suffix string) string {
	path := fmt.Sprintf("/apis/apps/v1/namespaces/%s/deployments/%s%s",
		url.PathEscape(namespace),
		url.PathEscape(name),
		suffix,
	)
	u := *c.baseURL
	u.Path = strings.TrimRight(c.baseURL.Path, "/") + path
	return u.String()
}

type kubeDeploymentWire struct {
	Metadata struct {
		Name        string            `json:"name"`
		Namespace   string            `json:"namespace"`
		Labels      map[string]string `json:"labels"`
		Annotations map[string]string `json:"annotations"`
	} `json:"metadata"`
	Spec struct {
		Replicas *int32 `json:"replicas"`
		Template struct {
			Spec struct {
				Containers []struct {
					Name  string `json:"name"`
					Image string `json:"image"`
				} `json:"containers"`
			} `json:"spec"`
		} `json:"template"`
	} `json:"spec"`
	Status struct {
		AvailableReplicas int32 `json:"availableReplicas"`
	} `json:"status"`
}

func (w kubeDeploymentWire) toDeployment(fallbackNS, fallbackName string) KubeDeployment {
	ns := w.Metadata.Namespace
	if ns == "" {
		ns = fallbackNS
	}
	name := w.Metadata.Name
	if name == "" {
		name = fallbackName
	}
	var replicas int32
	if w.Spec.Replicas != nil {
		replicas = *w.Spec.Replicas
	}
	var containerName, image string
	if len(w.Spec.Template.Spec.Containers) > 0 {
		containerName = w.Spec.Template.Spec.Containers[0].Name
		image = w.Spec.Template.Spec.Containers[0].Image
	}
	var revision int64
	if rawRev := w.Metadata.Annotations["deployment.kubernetes.io/revision"]; rawRev != "" {
		if parsed, err := strconv.ParseInt(rawRev, 10, 64); err == nil {
			revision = parsed
		}
	}
	return KubeDeployment{
		Namespace:         ns,
		Name:              name,
		ContainerName:     containerName,
		Image:             image,
		Replicas:          replicas,
		AvailableReplicas: w.Status.AvailableReplicas,
		Revision:          revision,
		Annotations:       w.Metadata.Annotations,
		Labels:            w.Metadata.Labels,
	}
}

type kubeScaleWire struct {
	Metadata struct {
		Name      string `json:"name"`
		Namespace string `json:"namespace"`
	} `json:"metadata"`
	Spec struct {
		Replicas int32 `json:"replicas"`
	} `json:"spec"`
}

func (c *KubeRESTClient) doJSON(ctx context.Context, method, endpoint, contentType string, body any, out any) error {
	var bodyReader io.Reader
	if body != nil {
		encoded, err := json.Marshal(body)
		if err != nil {
			return fmt.Errorf("marshal kubernetes request: %w", err)
		}
		bodyReader = bytes.NewReader(encoded)
	}
	req, err := http.NewRequestWithContext(ctx, method, endpoint, bodyReader)
	if err != nil {
		return fmt.Errorf("build kubernetes request: %w", err)
	}
	req.Header.Set("Accept", "application/json")
	if contentType != "" {
		req.Header.Set("Content-Type", contentType)
	}
	tok, err := c.resolveToken()
	if err != nil {
		return err
	}
	if tok != "" {
		req.Header.Set("Authorization", "Bearer "+tok)
	}

	resp, err := c.httpClient.Do(req)
	if err != nil {
		return fmt.Errorf("kubernetes API %s %s: %w", method, endpoint, err)
	}
	defer resp.Body.Close()

	respBytes, err := io.ReadAll(io.LimitReader(resp.Body, maxKubeResponseBytes))
	if err != nil {
		return fmt.Errorf("read kubernetes API response: %w", err)
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		msg := strings.TrimSpace(string(respBytes))
		if len(msg) > 512 {
			msg = msg[:512]
		}
		return fmt.Errorf("kubernetes API %s %s returned HTTP %d: %s", method, endpoint, resp.StatusCode, msg)
	}
	if out != nil && len(respBytes) > 0 {
		if err := json.Unmarshal(respBytes, out); err != nil {
			return fmt.Errorf("decode kubernetes API response: %w", err)
		}
	}
	return nil
}

// GetDeployment fetches a deployment from apps/v1 REST API.
func (c *KubeRESTClient) GetDeployment(ctx context.Context, namespace, name string) (KubeDeployment, error) {
	if err := validateK8sSegment("namespace", namespace); err != nil {
		return KubeDeployment{}, err
	}
	if err := validateK8sSegment("deployment name", name); err != nil {
		return KubeDeployment{}, err
	}
	var wire kubeDeploymentWire
	endpoint := c.deploymentEndpoint(namespace, name, "")
	if err := c.doJSON(ctx, http.MethodGet, endpoint, "", nil, &wire); err != nil {
		return KubeDeployment{}, err
	}
	return wire.toDeployment(namespace, name), nil
}

// ScaleDeployment patches /scale with application/merge-patch+json.
func (c *KubeRESTClient) ScaleDeployment(ctx context.Context, namespace, name string, replicas int32) (KubeScaleResult, error) {
	if err := validateK8sSegment("namespace", namespace); err != nil {
		return KubeScaleResult{}, err
	}
	if err := validateK8sSegment("deployment name", name); err != nil {
		return KubeScaleResult{}, err
	}
	if replicas < 0 || replicas > domain.MaxReplicas {
		return KubeScaleResult{}, fmt.Errorf("target replicas %d must be between 0 and %d", replicas, domain.MaxReplicas)
	}
	patch := map[string]any{
		"spec": map[string]any{
			"replicas": replicas,
		},
	}
	var wire kubeScaleWire
	endpoint := c.deploymentEndpoint(namespace, name, "/scale")
	if err := c.doJSON(ctx, http.MethodPatch, endpoint, "application/merge-patch+json", patch, &wire); err != nil {
		return KubeScaleResult{}, err
	}
	if wire.Spec.Replicas != replicas {
		return KubeScaleResult{}, fmt.Errorf("kubernetes scale verification failed: expected replicas=%d, got %d", replicas, wire.Spec.Replicas)
	}
	resNS := wire.Metadata.Namespace
	if resNS == "" {
		resNS = namespace
	}
	resName := wire.Metadata.Name
	if resName == "" {
		resName = name
	}
	return KubeScaleResult{
		Namespace: resNS,
		Name:      resName,
		Replicas:  wire.Spec.Replicas,
	}, nil
}

// RollbackDeployment fetches the live deployment to resolve the container name, patches
// spec.replicas and spec.template.spec.containers[0].image to the target revision values,
// and verifies the returned Deployment object matches before reporting success.
func (c *KubeRESTClient) RollbackDeployment(
	ctx context.Context,
	namespace, name string,
	targetRevision int64,
	targetImage string,
	targetReplicas int32,
) (KubeDeployment, error) {
	if err := validateK8sSegment("namespace", namespace); err != nil {
		return KubeDeployment{}, err
	}
	if err := validateK8sSegment("deployment name", name); err != nil {
		return KubeDeployment{}, err
	}
	if targetRevision < 0 {
		return KubeDeployment{}, fmt.Errorf("target revision %d must be >= 0", targetRevision)
	}
	img := strings.TrimSpace(targetImage)
	if img == "" {
		return KubeDeployment{}, errors.New("target container image is required for live kubernetes rollback")
	}
	if targetReplicas < 0 || targetReplicas > domain.MaxReplicas {
		return KubeDeployment{}, fmt.Errorf("target replicas %d must be between 0 and %d", targetReplicas, domain.MaxReplicas)
	}

	current, err := c.GetDeployment(ctx, namespace, name)
	if err != nil {
		return KubeDeployment{}, fmt.Errorf("fetch live deployment before rollback: %w", err)
	}
	containerName := strings.TrimSpace(current.ContainerName)
	if containerName == "" {
		containerName = name
	}

	nowRFC3339 := c.nowFn().UTC().Format(time.RFC3339)
	patch := map[string]any{
		"metadata": map[string]any{
			"annotations": map[string]string{
				annotationRollbackTargetRevision: strconv.FormatInt(targetRevision, 10),
			},
		},
		"spec": map[string]any{
			"replicas": targetReplicas,
			"template": map[string]any{
				"metadata": map[string]any{
					"annotations": map[string]string{
						annotationRollbackTargetRevision: strconv.FormatInt(targetRevision, 10),
						annotationRestartedAt:            nowRFC3339,
					},
				},
				"spec": map[string]any{
					"containers": []map[string]any{
						{
							"name":  containerName,
							"image": img,
						},
					},
				},
			},
		},
	}
	var wire kubeDeploymentWire
	endpoint := c.deploymentEndpoint(namespace, name, "")
	if err := c.doJSON(ctx, http.MethodPatch, endpoint, "application/strategic-merge-patch+json", patch, &wire); err != nil {
		return KubeDeployment{}, err
	}
	updated := wire.toDeployment(namespace, name)
	if updated.Replicas != targetReplicas || updated.Image != img {
		return KubeDeployment{}, fmt.Errorf(
			"kubernetes rollback verification failed: expected image=%q replicas=%d, got image=%q replicas=%d",
			img, targetReplicas, updated.Image, updated.Replicas,
		)
	}
	return updated, nil
}
