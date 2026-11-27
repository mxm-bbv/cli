package steps

import (
	"strings"
	"testing"
)

func TestParseAptConfig(t *testing.T) {
	conf := parseAptConfig(`APT "";
APT::Periodic "";
APT::Periodic::Update-Package-Lists "1";
APT::Periodic::Unattended-Upgrade "1";
Unattended-Upgrade::Allowed-Origins "";
Unattended-Upgrade::Allowed-Origins:: "${distro_id}:${distro_codename}-security";
Unattended-Upgrade::Automatic-Reboot "true";
Unattended-Upgrade::Automatic-Reboot-Time "23:00";`)
	for key, want := range map[string]string{
		"APT::Periodic::Unattended-Upgrade":         "1",
		"Unattended-Upgrade::Automatic-Reboot":      "true",
		"Unattended-Upgrade::Automatic-Reboot-Time": "23:00",
	} {
		if conf[key] != want {
			t.Errorf("%s = %q, want %q", key, conf[key], want)
		}
	}
	if _, ok := conf["Unattended-Upgrade::Allowed-Origins::"]; ok {
		t.Error("a list entry is not a value")
	}
}

func TestRebootTime(t *testing.T) {
	for in, want := range map[string]string{"": "04:00", "23:00": "23:00", "4:00": "04:00", "24:00": "04:00", "03:30": "03:30"} {
		if got := RebootTime(in); got != want {
			t.Errorf("RebootTime(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestCaddyTag(t *testing.T) {
	for old, want := range map[string]string{"2.11.4-alpine": "2.11.9-alpine", "2.11.4": "2.11.9", "2-alpine": "2.11.9-alpine", "2": "2.11.9", "alpine": "2.11.9-alpine", "latest": "2.11.9", "v2.10.0": "2.11.9"} {
		if got := caddyTag(old, "2.11.9"); got != want {
			t.Errorf("caddyTag(%q) = %q, want %q", old, got, want)
		}
	}
	for _, image := range []string{"caddy:2.11.4-alpine", "docker.io/library/caddy:2", "library/caddy:latest"} {
		if !caddyImageRe.MatchString(image) {
			t.Errorf("%s is the official image", image)
		}
	}
	for _, image := range []string{"ghcr.io/me/caddy:2.11.4", "caddy", "caddy@sha256:abc", "mycaddy:2"} {
		if caddyImageRe.MatchString(image) {
			t.Errorf("%s is not the official image with a tag", image)
		}
	}
}

const compose = `networks:
  proxy-network:
    external: true

services:
  app:
    image: caddy:2.11.4-alpine   # not this one
  caddy:
    image: "caddy:2.11.4-alpine" # the edge
    container_name: main-server
    deploy:
      image: caddy:2.11.4-alpine
volumes:
  caddy-data:
`

func TestSetServiceImage(t *testing.T) {
	got, err := setServiceImage(compose, "caddy", "caddy:2.11.4-alpine", "caddy:2.11.9-alpine")
	if err != nil {
		t.Fatal(err)
	}
	want := strings.Replace(compose, `    image: "caddy:2.11.4-alpine" # the edge`, `    image: caddy:2.11.9-alpine # the edge`, 1)
	if got != want {
		t.Errorf("got\n%s\nwant\n%s", got, want)
	}
	if _, err := setServiceImage(compose, "caddy", "caddy:2.10.0", "caddy:2.11.9"); err == nil || !strings.Contains(err.Error(), "not caddy:2.10.0") {
		t.Errorf("another image in the file: %v", err)
	}
	if _, err := setServiceImage(compose, "web", "caddy:2.11.4-alpine", "caddy:2.11.9-alpine"); err == nil {
		t.Error("no such service")
	}
	if _, err := setServiceImage("services:\n  caddy:\n    build: .\n", "caddy", "caddy:2", "caddy:3"); err == nil {
		t.Error("a built service has no image line")
	}
}
