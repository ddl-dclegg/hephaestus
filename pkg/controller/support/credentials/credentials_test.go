package credentials

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"regexp"
	"testing"

	"github.com/docker/docker/api/types/registry"
	"github.com/go-logr/logr"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/client-go/kubernetes"
	"k8s.io/client-go/kubernetes/fake"
	"k8s.io/client-go/rest"

	hephv1 "github.com/dominodatalab/hephaestus/pkg/api/hephaestus/v1"
	"github.com/dominodatalab/hephaestus/pkg/controller/support/credentials/cloudauth"
)

func TestPersist(t *testing.T) {
	t.Run("all_secret_auths", func(t *testing.T) {
		config := DockerConfigJSON{
			Auths: AuthConfigs{
				"registry1.com": registry.AuthConfig{
					Username: "happy",
					Password: "gilmore",
				},
				"registry2.com": registry.AuthConfig{
					Username: "billy",
					Password: "madison",
				},
			},
		}
		expected, err := json.Marshal(config)
		require.NoError(t, err)

		clientsetFunc = func(*rest.Config) (kubernetes.Interface, error) {
			return fake.NewSimpleClientset(&corev1.Secret{
				ObjectMeta: metav1.ObjectMeta{
					Name:      "test-creds",
					Namespace: "test-ns",
				},
				Data:       map[string][]byte{corev1.DockerConfigJsonKey: expected},
				StringData: nil,
				Type:       corev1.SecretTypeDockerConfigJson,
			}), nil
		}

		credentials := []hephv1.RegistryCredentials{
			{
				Secret: &hephv1.SecretCredentials{
					Name:      "test-creds",
					Namespace: "test-ns",
				},
			},
		}

		result, err := Persist(context.Background(), logr.Discard(), nil, credentials)
		require.NoError(t, err)
		t.Cleanup(func() {
			os.RemoveAll(result.ConfigDir)
		})

		actual, err := os.ReadFile(filepath.Join(result.ConfigDir, "config.json"))
		require.NoError(t, err)

		assert.Equal(t, expected, actual)
		assert.Len(t, result.HelpMessage, 1)
		assert.Contains(t, result.HelpMessage[0], "secret \"test-creds\" in namespace \"test-ns\"")
		assert.Empty(t, result.CloudRegistries, "No cloud registries expected")
	})

	t.Run("cloud_auth_credentials_tracked_not_persisted", func(t *testing.T) {
		// Register a mock cloud auth loader for ACR pattern
		originalLoaders := CloudAuthRegistry
		CloudAuthRegistry = &cloudauth.Registry{}
		CloudAuthRegistry.Register(regexp.MustCompile(`.*\.azurecr\.io`), func(ctx context.Context, logger logr.Logger, server string) (*registry.AuthConfig, error) {
			return &registry.AuthConfig{Username: "mock", Password: "token"}, nil
		})
		t.Cleanup(func() {
			CloudAuthRegistry = originalLoaders
		})

		credentials := []hephv1.RegistryCredentials{
			{
				Server: "myregistry.azurecr.io",
				// No Secret or BasicAuth - will use cloud auth
			},
		}

		result, err := Persist(context.Background(), logr.Discard(), nil, credentials)
		require.NoError(t, err)
		t.Cleanup(func() {
			os.RemoveAll(result.ConfigDir)
		})

		// Verify cloud registry is tracked but not written to config
		assert.Len(t, result.CloudRegistries, 1)
		assert.Equal(t, "myregistry.azurecr.io", result.CloudRegistries[0])
		assert.Contains(t, result.HelpMessage[0], "cloud provider on-demand authentication")

		// Verify config file has empty auths
		data, err := os.ReadFile(filepath.Join(result.ConfigDir, "config.json"))
		require.NoError(t, err)

		var config DockerConfigJSON
		require.NoError(t, json.Unmarshal(data, &config))
		assert.Empty(t, config.Auths, "Cloud auth should not be written to config")
	})

	t.Run("cloud_auth_fails_for_unknown_registry", func(t *testing.T) {
		// Use empty cloud auth registry (no patterns registered)
		originalLoaders := CloudAuthRegistry
		CloudAuthRegistry = &cloudauth.Registry{}
		t.Cleanup(func() {
			CloudAuthRegistry = originalLoaders
		})

		credentials := []hephv1.RegistryCredentials{
			{
				Server: "unknown-registry.example.com",
				// No Secret or BasicAuth - will try cloud auth but fail
			},
		}

		result, err := Persist(context.Background(), logr.Discard(), nil, credentials)
		assert.Error(t, err, "Should fail when server doesn't match any cloud provider pattern")
		assert.Nil(t, result)
		assert.Contains(t, err.Error(), "does not match any cloud provider pattern")
	})

	t.Run("mixed_static_and_cloud_credentials", func(t *testing.T) {
		// Register a mock cloud auth loader for ACR pattern
		originalLoaders := CloudAuthRegistry
		CloudAuthRegistry = &cloudauth.Registry{}
		CloudAuthRegistry.Register(regexp.MustCompile(`.*\.azurecr\.io`), func(ctx context.Context, logger logr.Logger, server string) (*registry.AuthConfig, error) {
			return &registry.AuthConfig{Username: "mock", Password: "token"}, nil
		})
		t.Cleanup(func() {
			CloudAuthRegistry = originalLoaders
		})

		credentials := []hephv1.RegistryCredentials{
			{
				Server: "docker.io",
				BasicAuth: &hephv1.BasicAuthCredentials{
					Username: "static-user",
					Password: "static-pass",
				},
			},
			{
				Server: "myregistry.azurecr.io",
				// Cloud auth
			},
		}

		result, err := Persist(context.Background(), logr.Discard(), nil, credentials)
		require.NoError(t, err)
		t.Cleanup(func() {
			os.RemoveAll(result.ConfigDir)
		})

		// Verify cloud registry tracked
		assert.Len(t, result.CloudRegistries, 1)
		assert.Equal(t, "myregistry.azurecr.io", result.CloudRegistries[0])

		// Verify static credentials written to config
		data, err := os.ReadFile(filepath.Join(result.ConfigDir, "config.json"))
		require.NoError(t, err)

		var config DockerConfigJSON
		require.NoError(t, json.Unmarshal(data, &config))
		assert.Len(t, config.Auths, 1)
		assert.Equal(t, "static-user", config.Auths["docker.io"].Username)
	})
}
