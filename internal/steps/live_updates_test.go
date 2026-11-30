package steps

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/mxm-bbv/cli/internal/config"
	"github.com/mxm-bbv/cli/internal/system"
)

// TestLiveUpdatesInContainer turns security updates on and off and installs
// what apt has waiting, on a distro's real apt, as root in a throwaway
// container (FORGE_LIVE=1, like TestLiveInContainer):
//
//	docker run --rm -e FORGE_LIVE=1 -v $PWD/steps.test:/steps.test:ro debian:12 \
//	  /steps.test -test.run LiveUpdates -test.v
func TestLiveUpdatesInContainer(t *testing.T) {
	if os.Getenv("FORGE_LIVE") != "1" || os.Geteuid() != 0 || !system.FileExists("/.dockerenv") {
		t.Skip("set FORGE_LIVE=1 and run as root inside a disposable Docker container")
	}
	system.DryRun = false
	shim := "#!/bin/sh\necho \"$0 $*\" >> /tmp/shim.log\nexit 0\n"
	if err := os.WriteFile("/usr/local/bin/systemctl", []byte(shim), 0o755); err != nil {
		t.Fatal(err)
	}
	timerEnabled = func(string) bool { return true } // the timer would be enabled on a booted server
	if _, err := aptGet("update"); err != nil {
		t.Fatal(err)
	}
	run := func(st []Step, c *Context) {
		t.Helper()
		for _, s := range st {
			if s.Skip != nil && s.Skip(c) {
				continue
			}
			if err := s.Run(c); err != nil {
				t.Fatalf("%s: %v", s.Name, err)
			}
		}
	}

	cfg := config.Default()
	cfg.AutoReboot, cfg.AutoRebootTime = true, "23:30"
	st, c := SecurityUpdatesSteps(cfg, true)
	run(st, c)
	got := ReadUpdatesState()
	if !got.Auto || !got.Reboot || got.RebootTime != "23:30" {
		t.Fatalf("on with a reboot at 23:30: %+v", got)
	}
	cfg.AutoReboot = false
	st, c = SecurityUpdatesSteps(cfg, true)
	run(st, c)
	if got = ReadUpdatesState(); !got.Auto || got.Reboot {
		t.Fatalf("on without a reboot: %+v", got)
	}
	st, c = SecurityUpdatesSteps(cfg, false)
	run(st, c)
	if got = ReadUpdatesState(); got.Auto {
		t.Fatalf("off: %+v", got)
	}

	// runc stands for the Docker Engine: held for the run, released after.
	if _, err := aptGet("install", "-y", "--no-install-recommends", "runc"); err != nil {
		t.Fatal(err)
	}
	st, c = UpgradeSteps(false)
	run(st, c)
	if c.Result["installed"] == nil || c.Result["reboot_required"] == nil {
		t.Fatalf("result: %v", c.Result)
	}
	if held, _ := system.Output("apt-mark", "showhold"); held != "" {
		t.Fatalf("still held after the run: %s", held)
	}
	t.Logf("installed %v, left %v, notes %v", c.Result["installed"], c.Result["left"], c.Notes)
}

// TestLiveCaddyVersion moves a real Caddy from one release to another and
// back the way caddy-version does, with this machine's Docker (FORGE_LIVE_DOCKER=1):
//
//	CGO_ENABLED=0 go test -c -o steps.test ./internal/steps
//	FORGE_LIVE_DOCKER=1 ./steps.test -test.run LiveCaddy -test.v
func TestLiveCaddyVersion(t *testing.T) {
	if os.Getenv("FORGE_LIVE_DOCKER") != "1" {
		t.Skip("set FORGE_LIVE_DOCKER=1 on a machine with Docker and compose")
	}
	system.DryRun = false
	dir := t.TempDir()
	file := filepath.Join(dir, "docker-compose.prod.yml")
	body := "services:\n  caddy:\n    image: caddy:2.10.0-alpine\n    container_name: forge-live-caddy\n    restart: always\n"
	if err := os.WriteFile(file, []byte(body), 0o644); err != nil {
		t.Fatal(err)
	}
	compose := func(args ...string) {
		t.Helper()
		if out, err := exec.Command("docker", append([]string{"compose", "-p", "forgelivecaddy", "--project-directory", dir, "-f", file}, args...)...).CombinedOutput(); err != nil {
			t.Fatalf("compose %v: %v\n%s", args, err, out)
		}
	}
	compose("up", "-d")
	t.Cleanup(func() { compose("down", "-v") })

	st, c := CaddyVersionSteps(config.Config{}, "2.10.2", "forge-live-caddy")
	if err := st[0].Run(c); err != nil {
		t.Fatal(err)
	}
	if c.Result["to"] != "caddy:2.10.2-alpine" {
		t.Fatalf("result: %v", c.Result)
	}
	if data, _ := os.ReadFile(file); !strings.Contains(string(data), "image: caddy:2.10.2-alpine\n") {
		t.Fatalf("compose file:\n%s", data)
	}

	// A release whose image doesn't exist: the old tag stays and Caddy runs on.
	st, c = CaddyVersionSteps(config.Config{}, "2.10.99", "forge-live-caddy")
	if err := st[0].Run(c); err == nil || !strings.Contains(err.Error(), "the old Caddy is back") {
		t.Fatalf("a missing release: %v", err)
	}
	if data, _ := os.ReadFile(file); !strings.Contains(string(data), "image: caddy:2.10.2-alpine\n") {
		t.Fatalf("compose file after the refusal:\n%s", data)
	}
	if out, _ := system.Output("docker", "exec", "forge-live-caddy", "caddy", "version"); !strings.HasPrefix(out, "v2.10.2") {
		t.Fatalf("caddy version after the refusal: %s", out)
	}
}
