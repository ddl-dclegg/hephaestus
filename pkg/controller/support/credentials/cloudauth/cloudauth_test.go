package cloudauth

import (
	"context"
	"regexp"
	"testing"

	"github.com/docker/docker/api/types/registry"
	"github.com/go-logr/logr"
)

func TestRegistry_RetrieveAuthorization(t *testing.T) {
	expected := &registry.AuthConfig{
		Username: "test-user",
		Password: "test-pass",
	}
	r := &Registry{}
	r.Register(regexp.MustCompile(`^my.cloud`), func(context.Context, logr.Logger, string) (*registry.AuthConfig, error) {
		return expected, nil
	})

	testLog := logr.Discard()

	ctx := context.Background()
	auth, err := r.RetrieveAuthorization(ctx, testLog, "my.cloud/best/cloud")
	if err != nil {
		t.Errorf("unexpected err: %v", err)
	}
	if auth != expected {
		t.Errorf("wrong auth: got %v, want %v", auth, expected)
	}

	auth, err = r.RetrieveAuthorization(ctx, testLog, "your.cloud/silly/cloud")
	if err != ErrNoLoader {
		t.Errorf("wrong err: got %v, want %v", err, ErrNoLoader)
	}
	if auth != nil {
		t.Errorf("unexpected auth: got %v", auth)
	}
}

func TestRegistry_Matches(t *testing.T) {
	r := &Registry{}
	r.Register(regexp.MustCompile(`.*\.azurecr\.io`), func(context.Context, logr.Logger, string) (*registry.AuthConfig, error) {
		return nil, nil
	})
	r.Register(regexp.MustCompile(`.*\.dkr\.ecr\..*\.amazonaws\.com`), func(context.Context, logr.Logger, string) (*registry.AuthConfig, error) {
		return nil, nil
	})

	tests := []struct {
		server   string
		expected bool
	}{
		{"myregistry.azurecr.io", true},
		{"123456789.dkr.ecr.us-east-1.amazonaws.com", true},
		{"docker.io", false},
		{"gcr.io", false},
		{"unknown.example.com", false},
	}

	for _, tt := range tests {
		t.Run(tt.server, func(t *testing.T) {
			if got := r.Matches(tt.server); got != tt.expected {
				t.Errorf("Matches(%q) = %v, want %v", tt.server, got, tt.expected)
			}
		})
	}
}

func TestRegistry_Matches_EmptyRegistry(t *testing.T) {
	r := &Registry{}

	if r.Matches("any.registry.io") {
		t.Error("Expected empty registry to not match any server")
	}
}
