// Copyright 2021 The Go Authors. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

package downscope

import (
	"context"
	"errors"
	"io"
	"net/http"
	"strings"
	"testing"

	"golang.org/x/oauth2"
	"golang.org/x/oauth2/google"
)

var (
	standardReqBody  = "grant_type=urn%3Aietf%3Aparams%3Aoauth%3Agrant-type%3Atoken-exchange&options=%7B%22accessBoundary%22%3A%7B%22accessBoundaryRules%22%3A%5B%7B%22availableResource%22%3A%22test1%22%2C%22availablePermissions%22%3A%5B%22Perm1%22%2C%22Perm2%22%5D%7D%5D%7D%7D&requested_token_type=urn%3Aietf%3Aparams%3Aoauth%3Atoken-type%3Aaccess_token&subject_token=Mellon&subject_token_type=urn%3Aietf%3Aparams%3Aoauth%3Atoken-type%3Aaccess_token"
	standardRespBody = `{"access_token":"Open Sesame","expires_in":432,"issued_token_type":"urn:ietf:params:oauth:token-type:access_token","token_type":"Bearer"}`
	standardRules    = []AccessBoundaryRule{
		{
			AvailableResource:    "test1",
			AvailablePermissions: []string{"Perm1", "Perm2"},
		},
	}
)

type countingTokenSource struct {
	calls int
}

func (cts *countingTokenSource) Token() (*oauth2.Token, error) {
	cts.calls++
	return &oauth2.Token{AccessToken: "Mellon"}, nil
}

type fakeSTS struct {
	t      *testing.T
	calls  int
	gotURL string
}

func (f *fakeSTS) RoundTrip(r *http.Request) (*http.Response, error) {
	f.calls++
	f.gotURL = r.URL.String()
	if r.Method != http.MethodPost {
		f.t.Errorf("Unexpected request method: got %v, wanted POST", r.Method)
	}
	body, err := io.ReadAll(r.Body)
	if err != nil {
		f.t.Fatalf("Failed to read request body: %v", err)
	}
	if got, want := string(body), standardReqBody; got != want {
		f.t.Errorf("Unexpected exchange payload: got %v, wanted %v", got, want)
	}
	return &http.Response{
		StatusCode: http.StatusOK,
		Header:     http.Header{"Content-Type": []string{"application/json"}},
		Body:       io.NopCloser(strings.NewReader(standardRespBody)),
		Request:    r,
	}, nil
}

func (f *fakeSTS) context() context.Context {
	return context.WithValue(context.Background(), oauth2.HTTPClient, &http.Client{Transport: f})
}

func credsWithUniverse(root oauth2.TokenSource, udp func() (string, error)) *google.Credentials {
	return &google.Credentials{TokenSource: root, UniverseDomainProvider: udp}
}

func staticUniverse(ud string) func() (string, error) {
	return func() (string, error) { return ud, nil }
}

func Test_DownscopedTokenSource(t *testing.T) {
	sts := &fakeSTS{t: t}
	root := &countingTokenSource{}
	dts, err := NewTokenSource(sts.context(), DownscopingConfig{
		RootSource: root,
		Rules:      standardRules,
	})
	if err != nil {
		t.Fatalf("NewTokenSource() failed: %v", err)
	}
	tok, err := dts.Token()
	if err != nil {
		t.Fatalf("Token() failed: %v", err)
	}
	if got, want := tok.AccessToken, "Open Sesame"; got != want {
		t.Errorf("AccessToken = %q, want %q", got, want)
	}
	if got, want := sts.gotURL, "https://sts.googleapis.com/v1/token"; got != want {
		t.Errorf("token exchange URL = %q, want %q", got, want)
	}
}

func Test_identityBindingEndpoint(t *testing.T) {
	tests := []struct {
		universeDomain string
		want           string
	}{
		{"", "https://sts.googleapis.com/v1/token"},
		{"googleapis.com", "https://sts.googleapis.com/v1/token"},
		{"example.com", "https://sts.example.com/v1/token"},
	}
	for _, tt := range tests {
		if got := identityBindingEndpoint(tt.universeDomain); got != tt.want {
			t.Errorf("identityBindingEndpoint(%q) = %q, want %q", tt.universeDomain, got, tt.want)
		}
	}
}

func TestNewTokenSource_Validations(t *testing.T) {
	root := &countingTokenSource{}
	tests := []struct {
		name string
		conf DownscopingConfig
	}{
		{
			name: "no_root",
			conf: DownscopingConfig{Rules: standardRules},
		},
		{
			name: "both_root_source_and_root_credentials",
			conf: DownscopingConfig{
				RootSource:      root,
				RootCredentials: credsWithUniverse(root, nil),
				Rules:           standardRules,
			},
		},
		{
			name: "root_credentials_without_token_source",
			conf: DownscopingConfig{
				RootCredentials: &google.Credentials{},
				Rules:           standardRules,
			},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if _, err := NewTokenSource(context.Background(), tt.conf); err == nil {
				t.Error("NewTokenSource() succeeded, want error")
			}
		})
	}
}

func TestToken_UniverseDomain(t *testing.T) {
	tests := []struct {
		name               string
		useRootCredentials bool
		sourceUDP          func() (string, error)
		confUniverseDomain string
		wantURL            string
	}{
		{
			name:    "root_source_default_universe_domain",
			wantURL: "https://sts.googleapis.com/v1/token",
		},
		{
			name:               "root_source_explicit_universe_domain",
			confUniverseDomain: "example.com",
			wantURL:            "https://sts.example.com/v1/token",
		},
		{
			name:               "root_credentials_default_universe_domain",
			useRootCredentials: true,
			wantURL:            "https://sts.googleapis.com/v1/token",
		},
		{
			name:               "inherited_from_root_credentials",
			useRootCredentials: true,
			sourceUDP:          staticUniverse("example.com"),
			wantURL:            "https://sts.example.com/v1/token",
		},
		{
			name:               "matching_explicit_universe_domain",
			useRootCredentials: true,
			sourceUDP:          staticUniverse("example.com"),
			confUniverseDomain: "example.com",
			wantURL:            "https://sts.example.com/v1/token",
		},
		{
			name:               "matching_explicit_default_universe_domain",
			useRootCredentials: true,
			confUniverseDomain: "googleapis.com",
			wantURL:            "https://sts.googleapis.com/v1/token",
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			sts := &fakeSTS{t: t}
			root := &countingTokenSource{}
			conf := DownscopingConfig{Rules: standardRules, UniverseDomain: tt.confUniverseDomain}
			if tt.useRootCredentials {
				conf.RootCredentials = credsWithUniverse(root, tt.sourceUDP)
			} else {
				conf.RootSource = root
			}
			dts, err := NewTokenSource(sts.context(), conf)
			if err != nil {
				t.Fatalf("NewTokenSource() failed: %v", err)
			}
			if _, err := dts.Token(); err != nil {
				t.Fatalf("Token() failed: %v", err)
			}
			if sts.gotURL != tt.wantURL {
				t.Errorf("token exchange URL = %q, want %q", sts.gotURL, tt.wantURL)
			}
		})
	}
}

func TestToken_UniverseDomainErrors(t *testing.T) {
	errUDP := errors.New("metadata server unavailable")
	tests := []struct {
		name               string
		sourceUDP          func() (string, error)
		confUniverseDomain string
	}{
		{
			name:               "mismatch_tpc_source_and_gdu_option",
			sourceUDP:          staticUniverse("tpc.example.com"),
			confUniverseDomain: "googleapis.com",
		},
		{
			name:               "mismatch_tpc_source_and_other_tpc_option",
			sourceUDP:          staticUniverse("tpc-a.example.com"),
			confUniverseDomain: "tpc-b.example.com",
		},
		{
			name:               "mismatch_gdu_source_and_tpc_option",
			confUniverseDomain: "tpc.example.com",
		},
		{
			name:      "source_universe_domain_error",
			sourceUDP: func() (string, error) { return "", errUDP },
		},
		{
			name:               "source_universe_domain_error_with_explicit_option",
			sourceUDP:          func() (string, error) { return "", errUDP },
			confUniverseDomain: "tpc.example.com",
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			sts := &fakeSTS{t: t}
			root := &countingTokenSource{}
			dts, err := NewTokenSource(sts.context(), DownscopingConfig{
				RootCredentials: credsWithUniverse(root, tt.sourceUDP),
				Rules:           standardRules,
				UniverseDomain:  tt.confUniverseDomain,
			})
			if err != nil {
				t.Fatalf("NewTokenSource() failed: %v", err)
			}
			if _, err := dts.Token(); err == nil {
				t.Fatal("Token() succeeded, want error")
			}
			if root.calls != 0 {
				t.Error("root Token() was called, want no root token fetch on universe domain failure")
			}
			if sts.calls != 0 {
				t.Error("HTTP request was sent to STS, want no network call on universe domain failure")
			}
		})
	}
}
