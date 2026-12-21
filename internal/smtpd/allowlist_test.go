package smtpd

import "testing"

func TestAllowList(t *testing.T) {
	l := BuildAllowList([]string{"192.168.1.0/24", "10.1.2.3", "fd00::/8"})
	for ip, want := range map[string]bool{
		"192.168.1.77": true, "::ffff:192.168.1.5": true, "10.1.2.3": true,
		"10.1.2.4": false, "fd12::1": true, "8.8.8.8": false,
	} {
		if l.Allowed(ip) != want {
			t.Errorf("%s: want %v", ip, want)
		}
	}
	if BuildAllowList(nil).Allowed("127.0.0.1") || BuildAllowList([]string{}).Allowed("8.8.8.8") {
		t.Error("empty list must allow no one")
	}
	any4 := BuildAllowList([]string{"0.0.0.0/0"})
	if !any4.Allowed("8.8.8.8") || !any4.Allowed("::ffff:8.8.8.8") || any4.Allowed("2001:db8::1") {
		t.Error("0.0.0.0/0 must allow every IPv4 address and no IPv6 one")
	}
	if !BuildAllowList([]string{"::/0"}).Allowed("2001:db8::1") {
		t.Error("::/0 must allow every IPv6 address")
	}
}
