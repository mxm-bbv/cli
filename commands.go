package main

import (
	"bufio"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	tea "charm.land/bubbletea/v2"
	"github.com/charmbracelet/x/term"

	"github.com/mxm-bbv/cli/internal/config"
	"github.com/mxm-bbv/cli/internal/steps"
	"github.com/mxm-bbv/cli/internal/system"
	"github.com/mxm-bbv/cli/internal/tripwire"
	"github.com/mxm-bbv/cli/internal/ui"
	"github.com/mxm-bbv/cli/internal/update"
)

// runSteps drives steps in the live runner and reports whether they all
// succeeded (a failure has been reported to the operator already).
func runSteps(st []steps.Step, ctx *steps.Context, logPath string) bool {
	if !term.IsTerminal(os.Stdout.Fd()) {
		return runStepsPlain(st, ctx, logPath)
	}
	final, err := tea.NewProgram(ui.NewRunner(st, ctx, logPath)).Run()
	// An abort leaves the current step's goroutine behind: stop a login it may
	// still be waiting on, and drop its temporary credentials.
	system.StopWaiting()
	steps.Cleanup()
	if err != nil {
		ui.Println(ui.StyleErr.Render("  runner error: " + err.Error()))
		return false
	}
	ui.Println("\n" + ui.Recap(final.(ui.RunnerModel)))
	if final.(ui.RunnerModel).Failed {
		ui.Println(ui.StyleErr.Render("\n  Aborted with a failed step. Full log: " + logPath))
		return false
	}
	// What forge just changed is not an intrusion.
	if !system.DryRun && tripwire.Installed() {
		tripwire.Run(true)
	}
	return true
}

// runStepsPlain runs steps without the live view — over `ssh host forge …`
// with no terminal (rotate-agents) — printing one line per step and any
// operator action (a login link) as it appears.
func runStepsPlain(st []steps.Step, ctx *steps.Context, logPath string) bool {
	defer system.StopWaiting()
	defer steps.Cleanup()
	for _, s := range st {
		if s.Skip != nil && s.Skip(ctx) {
			fmt.Println("  ○  " + s.Name + "  · skipped")
			continue
		}
		done := make(chan error, 1)
		go func() { done <- s.Run(ctx) }()
		tick := time.NewTicker(500 * time.Millisecond)
		shown := ""
		var err error
	wait:
		for {
			select {
			case err = <-done:
				break wait
			case <-tick.C:
				if a := system.CurrentAttention(); a != nil && a.URL+a.Code != shown {
					shown = a.URL + a.Code
					fmt.Println("  ▶  " + a.Title + ": " + a.URL + " " + a.Code)
				}
			}
		}
		tick.Stop()
		if err != nil {
			fmt.Println("  ✗  " + s.Name + ": " + err.Error())
			fmt.Println("  Full log: " + logPath)
			return false
		}
		fmt.Println("  ✓  " + s.Name)
	}
	if !system.DryRun && tripwire.Installed() {
		tripwire.Run(true)
	}
	return true
}

// runCaddy installs (or updates) the Caddy web server from the given repo,
// the one chosen at setup, or the default.
func runCaddy(args []string) int {
	if !requireRoot("caddy " + strings.Join(args, " ")) {
		return 1
	}
	cfg, ok := loadState()
	if len(args) > 0 {
		cfg.CaddyRepo = args[0]
	} else if cfg.CaddyRepo == "" {
		cfg.CaddyRepo = config.CaddyBuiltin
	}
	if cfg.CaddyFromRepo() {
		if err := config.ValidGitHubRepo(cfg.CaddyRepo); err != nil {
			ui.Println(ui.StyleErr.Render("  " + cfg.CaddyRepo + ": " + err.Error() + "\n  usage: sudo forge caddy [owner/repo]"))
			return 2
		}
	}
	logPath := openLog(false)
	st, ctx := steps.CaddySteps(cfg)
	if !runSteps(st, ctx, logPath) {
		return 1
	}
	if ok {
		if saved, err := config.Load(config.StatePath); err == nil {
			saved.CaddyRepo = cfg.CaddyRepo
			_ = saveState(saved)
		}
	}
	ui.Println("\n" + ui.Report("Caddy is serving", ctx, logPath))
	return 0
}

// runSSH shows or changes whether SSH is reachable from the internet.
func runSSH(args []string) int {
	if !requireRoot("ssh " + strings.Join(args, " ")) {
		return 1
	}
	mode := ""
	if len(args) > 0 {
		mode = args[0]
	}
	switch mode {
	case "":
		if steps.SSHOpenToInternet() {
			ui.Println("  SSH: " + ui.StyleWarn.Render("open to the internet") +
				ui.StyleMuted.Render("  (only over Tailscale: sudo forge ssh tailnet-only)"))
		} else {
			ui.Println("  SSH: " + ui.StyleOK.Render("Tailscale only") +
				ui.StyleMuted.Render("  (reopen: sudo forge ssh public)"))
		}
		return 0

	case "tailnet-only":
		ip, err := steps.CheckTailnetOnly()
		if err != nil {
			ui.Println(ui.StyleErr.Render("  Not closing SSH: ") + err.Error())
			return 1
		}
		ok, err := ui.Confirm("Close SSH to the internet? Only Tailscale will reach it.",
			"The way back in if Tailscale ever fails: your provider's web console, then  sudo forge ssh public")
		if err != nil || !ok {
			ui.Println(ui.StyleMuted.Render("  Nothing changed."))
			return 0
		}
		if err := steps.SetSSHTailnetOnly(true); err != nil {
			ui.Println(ui.StyleErr.Render("  " + err.Error()))
			return 1
		}
		rememberSSHTailnetOnly(true)
		ui.Println(ui.StyleOK.Render("  SSH now answers only over Tailscale") + "  — " + ip +
			ui.StyleMuted.Render("\n  Keep this session open and check a new one before you log out."))
		return 0

	case "public":
		if err := steps.SetSSHTailnetOnly(false); err != nil {
			ui.Println(ui.StyleErr.Render("  " + err.Error()))
			return 1
		}
		rememberSSHTailnetOnly(false)
		ui.Println(ui.StyleOK.Render("  SSH is open to the internet again") + ui.StyleMuted.Render(" (key-only, fail2ban)"))
		return 0
	}
	ui.Println(ui.StyleErr.Render("  usage: sudo forge ssh [tailnet-only | public]"))
	return 2
}

// rememberSSHTailnetOnly records the choice, so a re-run of the setup keeps it.
func rememberSSHTailnetOnly(on bool) {
	if cfg, ok := loadState(); ok {
		cfg.SSHTailnetOnly = on
		_ = saveState(cfg)
	}
}

// runAgentSecret switches this box's Portainer Agent to the shared
// AGENT_SECRET (asked for hidden, never on the command line).
//
// With --stdin the secret is the first line of stdin — how rotate-agents
// hands it over SSH without it ever appearing on a command line.
func runAgentSecret(args []string) int {
	if !requireRoot("agent-secret") {
		return 1
	}
	var secret string
	var err error
	if len(args) > 0 && args[0] == "--stdin" {
		secret, err = bufio.NewReader(os.Stdin).ReadString('\n')
		secret = strings.TrimSpace(secret)
		if err != nil && secret == "" {
			ui.Println(ui.StyleErr.Render("  agent-secret --stdin: no secret on stdin"))
			return 2
		}
	} else if secret, err = ui.AskSecret("AGENT_SECRET of your Portainer Server"); err != nil {
		return 1
	}
	if secret == "" {
		ui.Println(ui.StyleMuted.Render("  Nothing changed."))
		return 0
	}
	if err := config.ValidAgentSecret(secret); err != nil {
		ui.Println(ui.StyleErr.Render("  AGENT_SECRET: " + err.Error()))
		return 2
	}
	if len(args) > 0 && args[0] == "--stdin" && !steps.TailnetUp() {
		// Nobody could see a login link over a non-interactive SSH session.
		ui.Println(ui.StyleErr.Render("  this server isn't logged in to Tailscale — run  sudo forge tailscale  on it first"))
		return 1
	}
	cfg, _ := loadState()
	cfg.AgentSecret = secret
	// The agent rides the tailnet, whatever it did before: a public one is
	// exactly what a rotation must not leave behind.
	cfg.InstallTailscale, cfg.InstallPortainer, cfg.PortainerAccess = true, true, config.PortainerTailnet
	logPath := openLog(false)
	st, ctx := steps.TailscaleSteps(cfg)
	if !runSteps(st, ctx, logPath) {
		return 1
	}
	ui.Println("\n" + ui.Report("Portainer Agent uses the shared secret", ctx, logPath))
	return 0
}

// runAgentRemove takes the Portainer Agent off this box for good: its
// containers are managed over SSH now (deploy.me). forge never starts it
// again; `forge agent-secret` brings it back.
func runAgentRemove(args []string) int {
	if !requireRoot("agent-remove") {
		return 1
	}
	if len(args) > 0 && args[0] != "--yes" {
		ui.Println(ui.StyleErr.Render("  usage: sudo forge agent-remove [--yes]"))
		return 2
	}
	if len(args) == 0 {
		ok, err := ui.Confirm("Remove the Portainer Agent from this server?",
			"Portainer loses this environment. forge forgets its AGENT_SECRET and closes :9001 in the container firewall.\nsudo forge agent-secret brings it back.")
		if err != nil || !ok {
			ui.Println(ui.StyleMuted.Render("  Nothing changed."))
			return 0
		}
	}
	cfg, _ := loadState()
	logPath := openLog(false)
	st, ctx := steps.RemoveAgentSteps(cfg)
	if !runSteps(st, ctx, logPath) {
		return 1
	}
	rememberAgentRemoved()
	ui.Println("\n" + ui.Report("Portainer Agent removed", ctx, logPath))
	return 0
}

// rememberAgentRemoved keeps forge from starting the agent again (tailscale,
// update images) on a box it provisioned.
func rememberAgentRemoved() {
	if cfg, ok := loadState(); ok {
		cfg.InstallPortainer = false
		_ = saveState(cfg)
	}
}

// rememberTailscaleRemoved keeps a later setup from putting Tailscale (and a
// tailnet-only Portainer Agent) back.
func rememberTailscaleRemoved() {
	if cfg, ok := loadState(); ok {
		cfg.InstallTailscale = false
		if cfg.PortainerAccess == config.PortainerTailnet {
			cfg.InstallPortainer = false
		}
		_ = saveState(cfg)
	}
}

// runTripwire is what the forge-tripwire timer runs every minute.
func runTripwire(args []string) int {
	if !requireRoot("tripwire") {
		return 1
	}
	switch {
	case len(args) == 0:
		return tripwire.Run(false)
	case args[0] == "--baseline":
		return tripwire.Run(true)
	case args[0] == "--show":
		tripwire.Show()
		return 0
	}
	ui.Println(ui.StyleErr.Render("  usage: sudo forge tripwire [--baseline | --show]"))
	return 2
}

// runAutoUpdate is `forge update auto on|off`: the timer that installs each
// newer signed release by itself (refresh rewrites it for this binary).
func runAutoUpdate(args []string) int {
	if !requireRoot("update auto on") {
		return 1
	}
	var err error
	switch {
	case len(args) == 1 && args[0] == "on":
		err = update.SetAuto(true)
	case len(args) == 1 && args[0] == "off":
		err = update.SetAuto(false)
	case len(args) == 1 && args[0] == "refresh":
		err = update.Refresh()
	default:
		ui.Println(ui.StyleErr.Render("  usage: sudo forge update auto on | off"))
		return 2
	}
	if err != nil {
		ui.Println(ui.StyleErr.Render("  " + err.Error()))
		return 1
	}
	if len(args) == 1 && args[0] != "refresh" {
		ui.Println("  " + ui.StyleOK.Render("✓") + "  automatic updates " + args[0])
	}
	return 0
}

// saveState records the wizard's answers (no secrets) at config.StatePath.
func saveState(cfg config.Config) error {
	if err := os.MkdirAll(filepath.Dir(config.StatePath), 0o700); err != nil {
		return err
	}
	return config.Save(cfg, config.StatePath)
}

// loadState returns the answers of the provisioning run, or ok=false when
// this box was not set up by forge.
func loadState() (cfg config.Config, ok bool) {
	cfg, err := config.Load(config.StatePath)
	if err != nil {
		return config.Default(), false
	}
	return cfg, true
}

// requireRoot prints the usual hint and reports whether we are root.
func requireRoot(cmd string) bool {
	if os.Geteuid() == 0 {
		return true
	}
	ui.Println(ui.StyleErr.Render("  This must run as root. Try:  sudo forge " + cmd))
	return false
}

// runTailscale logs the box in to Tailscale — the runner shows the login link
// as a QR code — and then starts what waited for the tailnet: the Portainer
// Agent, when the setup chose tailnet mode.
func runTailscale() int {
	if !requireRoot("tailscale") {
		return 1
	}
	cfg, ok := loadState()
	if !ok {
		// Not a forge-provisioned box: just log in, start nothing.
		cfg.InstallPortainer = false
	}
	cfg.InstallTailscale = true
	cfg.TailscaleAuthKey = os.Getenv("TS_AUTHKEY")

	logPath := openLog(false)
	st, ctx := steps.TailscaleSteps(cfg)
	if !runSteps(st, ctx, logPath) {
		return 1
	}
	ui.Println("\n" + ui.Report("Tailscale connected", ctx, logPath))
	return 0
}

// runGitHub gives the deploy user read-only deploy keys for the given repos
// (owner/repo or GitHub URLs) and remembers them for later runs.
func runGitHub(args []string) int {
	repos, err := config.ParseGitHubRepos(strings.Join(args, " "))
	if err != nil || len(repos) == 0 {
		msg := "usage: sudo forge github owner/repo [owner/repo …]"
		if err != nil {
			msg = err.Error() + "\n  " + msg
		}
		ui.Println(ui.StyleErr.Render("  " + msg))
		return 2
	}
	if !requireRoot("github " + strings.Join(args, " ")) {
		return 1
	}
	cfg, ok := loadState()
	cfg.GitHubRepos = repos

	logPath := openLog(false)
	st, ctx := steps.GitHubSteps(cfg)
	if !runSteps(st, ctx, logPath) {
		return 1
	}
	if ok {
		if saved, err := config.Load(config.StatePath); err == nil {
			saved.GitHubRepos, _ = config.ParseGitHubRepos(strings.Join(append(saved.GitHubRepos, repos...), " "))
			_ = saveState(saved)
		}
	}
	ui.Println("\n" + ui.Report("GitHub deploy keys ready", ctx, logPath))
	return 0
}
