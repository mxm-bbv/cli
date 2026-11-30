package config

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestDefaultIsValid(t *testing.T) {
	if err := Default().Validate(); err != nil {
		t.Fatalf("Default() must validate: %v", err)
	}
}

func TestValidateRejects(t *testing.T) {
	cases := map[string]func(*Config){
		"bad username":        func(c *Config) { c.Username = "Bad User" },
		"root as deploy user": func(c *Config) { c.Username = "root" },
		"port zero":           func(c *Config) { c.SSHPort = 0 },
		"port too big":        func(c *Config) { c.SSHPort = 70000 },
		"negative swap":       func(c *Config) { c.SwapGB = -1 },
		"hostname injection":  func(c *Config) { c.Hostname = "web;reboot" },
		"hostname uppercase":  func(c *Config) { c.Hostname = "Web-01" },
		"unknown key source":  func(c *Config) { c.AdminKeySource = "ftp" },
		"unknown agent mode":  func(c *Config) { c.PortainerAccess = "wide-open" },
		"disk pct > 100": func(c *Config) {
			c.EnableAlerts = true
			c.AlertsChatID = "123456"
			c.AlertDiskPercent = 150
		},
		"alerts chat id injection": func(c *Config) {
			c.EnableAlerts = true
			c.AlertsChatID = "1$(reboot)"
		},
	}
	for name, mutate := range cases {
		cfg := Default()
		mutate(&cfg)
		if err := cfg.Validate(); err == nil {
			t.Errorf("%s: expected a validation error", name)
		}
	}
}

func TestValidHostname(t *testing.T) {
	for _, ok := range []string{"", "web-01", "web-01.example.com", "a"} {
		if err := ValidHostname(ok); err != nil {
			t.Errorf("%q should be valid: %v", ok, err)
		}
	}
	for _, bad := range []string{"-web", "web-", "web..com", "web_01", "a b", strings.Repeat("a", 64)} {
		if err := ValidHostname(bad); err == nil {
			t.Errorf("%q should be rejected", bad)
		}
	}
}

func TestLoadValidates(t *testing.T) {
	path := filepath.Join(t.TempDir(), "forge.yaml")
	if err := os.WriteFile(path, []byte("username: deploy\nssh_port: 99999\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := Load(path); err == nil || !strings.Contains(err.Error(), "ssh_port") {
		t.Fatalf("expected ssh_port validation error, got %v", err)
	}
}

func TestSaveNeverWritesSecrets(t *testing.T) {
	cfg := Default()
	cfg.DeployPassword = "pw-SECRET"
	cfg.TailscaleAuthKey = "tskey-SECRET"
	cfg.TelegramBotToken = "tg-SECRET"
	path := filepath.Join(t.TempDir(), "forge.yaml")
	if err := Save(cfg, path); err != nil {
		t.Fatal(err)
	}
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(data), "SECRET") {
		t.Fatalf("secret serialised:\n%s", data)
	}
	if info, _ := os.Stat(path); info.Mode().Perm() != 0o600 {
		t.Errorf("config mode = %o, want 600", info.Mode().Perm())
	}
}

func TestParseGitHubRepos(t *testing.T) {
	got, err := ParseGitHubRepos("mxm-bbv/app, https://github.com/mxm-bbv/site.git git@github.com:Org/api.git\nmxm-bbv/APP")
	if err != nil {
		t.Fatal(err)
	}
	if want := []string{"mxm-bbv/app", "mxm-bbv/site", "Org/api"}; strings.Join(got, " ") != strings.Join(want, " ") {
		t.Errorf("got %q, want %q (URLs stripped, case-insensitive duplicates dropped)", got, want)
	}
	if got, err := ParseGitHubRepos("  "); err != nil || len(got) != 0 {
		t.Errorf("blank input must mean no repos, got %q %v", got, err)
	}
	for _, bad := range []string{"app", "a/b/c", "-x/app", "o/..", "o/a;rm"} {
		if _, err := ParseGitHubRepos(bad); err == nil {
			t.Errorf("%q must be rejected", bad)
		}
	}
}

func TestTailnetNeedsTailscale(t *testing.T) {
	cfg := Default()
	cfg.InstallTailscale = false
	if err := cfg.Validate(); err == nil {
		t.Error("a tailnet-only Portainer Agent without Tailscale must be rejected")
	}
	cfg.PortainerAccess = PortainerPublic
	if err := cfg.Validate(); err != nil {
		t.Errorf("public agent without Tailscale is allowed: %v", err)
	}
}

func TestValidAgentSecret(t *testing.T) {
	for s, ok := range map[string]bool{"": true, "0123456789abcdef": true, "short": false, "has space in it 123": false, "q'uote0123456789": false} {
		if (ValidAgentSecret(s) == nil) != ok {
			t.Errorf("ValidAgentSecret(%q) ok=%v", s, !ok)
		}
	}
}

func TestValidAlertWebhook(t *testing.T) {
	long := "https://m.example/" + strings.Repeat("a", 290)
	for in, ok := range map[string]bool{
		"https://hosting.example.com/api/alerts": true,
		"https://hosting.example.com:8443/a?b=c": true,
		"":                                       false,
		"http://hosting.example.com/a":           false,
		"https:///path":                          false,
		"ftp://hosting.example.com":              false,
		"https://host.example/a b":               false,
		"https://host.example/a'b":               false,
		"https://host.example/a\"b":              false,
		"https://host.example/$(id)":             false,
		"https://host.example/`id`":              false,
		"https://host.example/a\\b":              false,
		"https://host.example/a\nb":              false,
		"https://host.example/a\tb":              false,
		long:                                     false,
	} {
		if err := ValidAlertWebhook(in); (err == nil) != ok {
			t.Errorf("ValidAlertWebhook(%q) = %v, want ok=%v", in, err, ok)
		}
	}
}

func TestValidAlertWebhookToken(t *testing.T) {
	for in, ok := range map[string]bool{
		strings.Repeat("a", 32):        true,
		strings.Repeat("A1_-", 32):     true,
		strings.Repeat("a", 128):       true,
		strings.Repeat("a", 31):        false,
		strings.Repeat("a", 129):       false,
		strings.Repeat("a", 31) + "$":  false,
		strings.Repeat("a", 31) + "\n": false,
		strings.Repeat("a", 31) + " ":  false,
		"":                             false,
	} {
		if err := ValidAlertWebhookToken(in); (err == nil) != ok {
			t.Errorf("ValidAlertWebhookToken(%q) = %v, want ok=%v", in, err, ok)
		}
	}
}
