package settings

import "testing"

func TestMergeAndValidate(t *testing.T) {
	s, errs := Merge(Default(25), map[string]any{"smtp": map[string]any{"port": 2525.0, "maxRecipients": 50.0, "bogus": 1.0}, "nope": map[string]any{}})
	if len(errs) != 0 || s.SMTP.Port != 25 || s.SMTP.MaxRecipients != 50 {
		t.Fatalf("merge: %+v %v", s.SMTP, errs)
	}
	if v := Validate(s); len(v) != 0 {
		t.Fatalf("valid settings rejected: %v", v)
	}
	s.SMTP.AllowedNetworks = []string{"10.0.0.0/33"}
	s.Sender.Allowed = []string{"not-an-address"}
	s.Sender.Mode = "fixed"
	if v := Validate(s); len(v) != 3 {
		t.Fatalf("want 3 errors, got %v", v)
	}
}

func TestMergeRejectsWrongTypes(t *testing.T) {
	s, errs := Merge(Default(25), map[string]any{
		"smtp":    map[string]any{"maxMessageMb": "nope", "maxRecipients": 5.0},
		"routing": map[string]any{"defaultDestinationId": nil},
	})
	if len(errs) != 1 || errs[0] != "Invalid value for smtp.maxMessageMb" || s.SMTP.MaxMessageMb != 25 || s.SMTP.MaxRecipients != 5 {
		t.Fatalf("%v %+v", errs, s.SMTP)
	}
}

func TestPortSwitches(t *testing.T) {
	// Keys from unreleased builds (plain, starttls, smtps, requireAuth, requireTlsForAuth) are ignored: the
	// three ports stay on and login stays optional.
	s, errs := Merge(Default(25), map[string]any{"smtp": map[string]any{
		"plain": false, "starttls": false, "smtps": false, "requireAuth": true, "requireTlsForAuth": true}})
	if len(errs) != 0 || !s.SMTP.RelayEnabled || !s.SMTP.SubmissionEnabled || !s.SMTP.SMTPSEnabled || s.SMTP.RequireLogin {
		t.Fatalf("stale keys: %+v %v", s.SMTP, errs)
	}
	s.SMTP.RelayEnabled, s.SMTP.SubmissionEnabled, s.SMTP.SMTPSEnabled = false, false, false
	if v := Validate(s); len(v) != 1 {
		t.Fatalf("all ports off: %v", v)
	}
}
