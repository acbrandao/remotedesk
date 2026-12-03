package scan

import "testing"

func TestParseRange(t *testing.T) {
	cases := []struct {
		in      string
		n       int
		first   string
		last    string
		wantErr bool
	}{
		{"192.168.1.0/24", 254, "192.168.1.1", "192.168.1.254", false},
		{"10.0.0.0/22", 1022, "10.0.0.1", "10.0.3.254", false},
		{"10.0.0.0/21", 0, "", "", true},
		{"192.168.1.10-20", 11, "192.168.1.10", "192.168.1.20", false},
		{"192.168.1.250-192.168.2.5", 12, "192.168.1.250", "192.168.2.5", false},
		{"192.168.1.20-10", 0, "", "", true},
		{"192.168.1.7", 1, "192.168.1.7", "192.168.1.7", false},
		{"192.168.1.8/31", 2, "192.168.1.8", "192.168.1.9", false},
		{"fe80::/120", 0, "", "", true},
		{"nonsense", 0, "", "", true},
	}
	for _, c := range cases {
		ips, err := ParseRange(c.in)
		if c.wantErr {
			if err == nil {
				t.Errorf("%s: expected error", c.in)
			}
			continue
		}
		if err != nil {
			t.Errorf("%s: %v", c.in, err)
			continue
		}
		if len(ips) != c.n || ips[0].String() != c.first || ips[len(ips)-1].String() != c.last {
			t.Errorf("%s: got %d %s..%s", c.in, len(ips), ips[0], ips[len(ips)-1])
		}
	}
}
