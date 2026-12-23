package tun

import "testing"

func TestIsCompatibleWintunVersion(t *testing.T) {
	cases := []struct {
		ver  string
		want bool
	}{
		{"", true},
		{"unknown", true},
		{"0.14", true},
		{"0.14.1", true},
		{"0.15", true},
		{"1.0", true},
		{"0.13", false},
		{"0.13.1", false},
		{"0.12", false},
		{"0.10.2", false},
		{"0.1", false},
	}
	for _, tc := range cases {
		if got := isCompatibleWintunVersion(tc.ver); got != tc.want {
			t.Fatalf("isCompatibleWintunVersion(%q) = %v, want %v", tc.ver, got, tc.want)
		}
	}
}
