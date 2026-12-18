package auth

import (
	"errors"
	"net/http"
	"testing"
)

func TestGetAPIKey(t *testing.T) {
	tests := []struct {
		name        string
		headers     http.Header
		expectedKey string
		expectedErr error
	}{
		{
			name:        "valid api key",
			headers:     http.Header{"Authorization": []string{"ApiKey my-secret-key"}},
			expectedKey: "my-secret-key",
			expectedErr: nil,
		},
		{
			name:        "missing authorization header",
			headers:     http.Header{},
			expectedKey: "",
			expectedErr: ErrNoAuthHeaderIncluded,
		},
		{
			name:        "malformed authorization header - wrong prefix",
			headers:     http.Header{"Authorization": []string{"Bearer my-secret-key"}},
			expectedKey: "",
			expectedErr: errors.New("malformed authorization header"),
		},
		{
			name:        "malformed authorization header - missing key",
			headers:     http.Header{"Authorization": []string{"ApiKey"}},
			expectedKey: "",
			expectedErr: errors.New("malformed authorization header"),
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			key, err := GetAPIKey(tc.headers)

			if key != tc.expectedKey {
				t.Fatalf("expected key %q, got %q", tc.expectedKey, key)
			}

			if tc.expectedErr == nil && err != nil {
				t.Fatalf("expected no error, got %v", err)
			}
			if tc.expectedErr != nil {
				if err == nil {
					t.Fatalf("expected error %q, got nil", tc.expectedErr.Error())
				}
				if err.Error() != tc.expectedErr.Error() {
					t.Fatalf("expected error %q, got %q", tc.expectedErr.Error(), err.Error())
				}
			}
		})
	}
}
