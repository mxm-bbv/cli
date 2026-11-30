package steps

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/mxm-bbv/cli/internal/config"
	"github.com/mxm-bbv/cli/internal/system"
)

// Tailscale comes off with what it kept; a setup after it doesn't bring it, or
// a tailnet-only agent, back.
func TestRemoveTailscaleSteps(t *testing.T) {
	prevState, prevPkg := tailscaleState, pkgInstalled
	tailscaleState = filepath.Join(t.TempDir(), "tailscale")
	pkgInstalled = func(pkg string) bool { return pkg == "tailscale" }
	t.Cleanup(func() { tailscaleState, pkgInstalled = prevState, prevPkg })
	if err := os.MkdirAll(tailscaleState, 0o700); err != nil {
		t.Fatal(err)
	}
	system.DryRun = true
	system.CommandLog = nil
	t.Cleanup(func() { system.DryRun = false })

	cfg := config.Default()
	cfg.InstallPortainer, cfg.PortainerAccess = true, config.PortainerTailnet
	st, ctx, err := RemoveTailscaleSteps(cfg)
	if err != nil {
		t.Fatal(err)
	}
	if ctx.Cfg.InstallTailscale || ctx.Cfg.InstallPortainer {
		t.Error("the config still installs Tailscale or a tailnet agent")
	}
	want := []string{"Left the tailnet", "Tailscale removed", "Its apt source gone", "tailscale0 no longer trusted in the firewall"}
	if len(st) != len(want) {
		t.Fatalf("got %d steps, want %d", len(st), len(want))
	}
	for i, s := range st {
		if s.Name != want[i] {
			t.Errorf("step %d: got %q, want %q", i, s.Name, want[i])
		}
	}
	if st[1].Skip(ctx) {
		t.Fatal("the installed package wasn't going to be removed")
	}
	if err := st[1].Run(ctx); err != nil {
		t.Fatal(err)
	}
	if !containsCommand(system.CommandLog, "apt-get -o DPkg::Lock::Timeout=300 purge -y tailscale") || !containsCommand(system.CommandLog, "remove -r "+tailscaleState) {
		t.Errorf("no purge of the package and its state: %v", system.CommandLog)
	}
}

func containsCommand(log []string, cmd string) bool {
	for _, l := range log {
		if l == cmd {
			return true
		}
	}
	return false
}
