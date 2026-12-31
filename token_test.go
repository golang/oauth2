// Copyright 2014 The Go Authors. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

package oauth2

import (
	"bytes"
	"net/http"
	"strings"
	"testing"
	"time"
)

func TestTokenExtra(t *testing.T) {
	type testCase struct {
		key  string
		val  any
		want any
	}
	const key = "extra-key"
	cases := []testCase{
		{key: key, val: "abc", want: "abc"},
		{key: key, val: 123, want: 123},
		{key: key, val: "", want: ""},
		{key: "other-key", val: "def", want: nil},
	}
	for _, tc := range cases {
		extra := make(map[string]any)
		extra[tc.key] = tc.val
		tok := &Token{raw: extra}
		if got, want := tok.Extra(key), tc.want; got != want {
			t.Errorf("Extra(%q) = %q; want %q", key, got, want)
		}
	}
}

func TestTokenExpiry(t *testing.T) {
	now := time.Now()
	timeNow = func() time.Time { return now }
	defer func() { timeNow = time.Now }()

	cases := []struct {
		name string
		tok  *Token
		want bool
	}{
		{name: "12 seconds", tok: &Token{Expiry: now.Add(12 * time.Second)}, want: false},
		{name: "10 seconds", tok: &Token{Expiry: now.Add(defaultExpiryDelta)}, want: false},
		{name: "10 seconds-1ns", tok: &Token{Expiry: now.Add(defaultExpiryDelta - 1*time.Nanosecond)}, want: true},
		{name: "-1 hour", tok: &Token{Expiry: now.Add(-1 * time.Hour)}, want: true},
		{name: "12 seconds, custom expiryDelta", tok: &Token{Expiry: now.Add(12 * time.Second), expiryDelta: time.Second * 5}, want: false},
		{name: "5 seconds, custom expiryDelta", tok: &Token{Expiry: now.Add(time.Second * 5), expiryDelta: time.Second * 5}, want: false},
		{name: "5 seconds-1ns, custom expiryDelta", tok: &Token{Expiry: now.Add(time.Second*5 - 1*time.Nanosecond), expiryDelta: time.Second * 5}, want: true},
		{name: "-1 hour, custom expiryDelta", tok: &Token{Expiry: now.Add(-1 * time.Hour), expiryDelta: time.Second * 5}, want: true},
	}
	for _, tc := range cases {
		if got, want := tc.tok.expired(), tc.want; got != want {
			t.Errorf("expired (%q) = %v; want %v", tc.name, got, want)
		}
	}
}

func TestTokenTypeMethod(t *testing.T) {
	cases := []struct {
		name string
		tok  *Token
		want string
	}{
		{name: "bearer-mixed_case", tok: &Token{TokenType: "beAREr"}, want: "Bearer"},
		{name: "default-bearer", tok: &Token{}, want: "Bearer"},
		{name: "basic", tok: &Token{TokenType: "basic"}, want: "Basic"},
		{name: "basic-capitalized", tok: &Token{TokenType: "Basic"}, want: "Basic"},
		{name: "mac", tok: &Token{TokenType: "mac"}, want: "MAC"},
		{name: "mac-caps", tok: &Token{TokenType: "MAC"}, want: "MAC"},
		{name: "mac-mixed_case", tok: &Token{TokenType: "mAc"}, want: "MAC"},
	}
	for _, tc := range cases {
		if got, want := tc.tok.Type(), tc.want; got != want {
			t.Errorf("TokenType(%q) = %v; want %v", tc.name, got, want)
		}
	}
}

func TestRetrieveError(t *testing.T) {
	const limit = 1 << 10
	resp := &http.Response{Status: "502 Bad Gateway"}
	prefix := "oauth2: cannot fetch token: 502 Bad Gateway\nResponse: "

	cases := []struct {
		name string
		err  *RetrieveError
		want string
	}{
		{
			name: "short body",
			err:  &RetrieveError{Response: resp, Body: []byte("bad gateway")},
			want: prefix + "bad gateway",
		},
		{
			name: "exact limit",
			err:  &RetrieveError{Response: resp, Body: bytes.Repeat([]byte("a"), limit)},
			want: prefix + strings.Repeat("a", limit),
		},
		{
			name: "over limit ascii",
			err:  &RetrieveError{Response: resp, Body: bytes.Repeat([]byte("a"), limit+1)},
			want: prefix + strings.Repeat("a", limit) + "...",
		},
		{
			name: "split 2-byte utf8 rune",
			err:  &RetrieveError{Response: resp, Body: append(bytes.Repeat([]byte("a"), limit-1), []byte("é")...)},
			want: prefix + strings.Repeat("a", limit-1) + "...",
		},
		{
			name: "split 3-byte utf8 rune",
			err:  &RetrieveError{Response: resp, Body: append(bytes.Repeat([]byte("a"), limit-2), []byte("€")...)},
			want: prefix + strings.Repeat("a", limit-2) + "...",
		},
		{
			name: "split 4-byte utf8 rune",
			err:  &RetrieveError{Response: resp, Body: append(bytes.Repeat([]byte("a"), limit-3), []byte("😀")...)},
			want: prefix + strings.Repeat("a", limit-3) + "...",
		},
		{
			name: "complete utf8 rune at limit",
			err:  &RetrieveError{Response: resp, Body: append(bytes.Repeat([]byte("a"), limit-4), []byte("😀x")...)},
			want: prefix + strings.Repeat("a", limit-4) + "😀...",
		},
		{
			name: "invalid utf8 bytes",
			err:  &RetrieveError{Response: resp, Body: bytes.Repeat([]byte{0x80}, limit+10)},
			want: prefix + string(bytes.Repeat([]byte{0x80}, limit)) + "...",
		},
		{
			name: "structured error ignores large body",
			err: &RetrieveError{
				Response:         resp,
				Body:             bytes.Repeat([]byte("x"), limit*2),
				ErrorCode:        "invalid_grant",
				ErrorDescription: "expired",
			},
			want: `oauth2: "invalid_grant" "expired"`,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			origBody := append([]byte(nil), tc.err.Body...)
			if got := tc.err.Error(); got != tc.want {
				t.Errorf("Error() = %q (len %d); want %q (len %d)", got, len(got), tc.want, len(tc.want))
			}
			if !bytes.Equal(tc.err.Body, origBody) {
				t.Errorf("Error() mutated Body")
			}
		})
	}
}
