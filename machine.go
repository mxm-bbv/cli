package main

// forge's machine mode: what a program — deploy.me over ssh, with no
// terminal — can ask of it.
//
//	forge modules --json       the catalog: each module, what it does, its inputs
//	forge run <module>         runs one; its inputs are a JSON object on the first
//	                           line of stdin ({"inputs": {...}}), so a secret never
//	                           shows on a command line; it says what happens as
//	                           lines of ::forge::{json}, other lines are its log
//	forge status --json        what `forge status` shows
//	forge audit --json         every check's result
//	sudo forge machine enable  lets the deploy user run those without a password
//
// A module is one of forge's own commands (forge tailscale, agent-secret,
// github, caddy, ssh …) with its questions as inputs: the same steps, the
// same checks, never anything a person at the server couldn't do.

import (
	"bufio"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/user"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/charmbracelet/x/term"

	"github.com/mxm-bbv/cli/internal/alerts"
	"github.com/mxm-bbv/cli/internal/config"
	"github.com/mxm-bbv/cli/internal/steps"
	"github.com/mxm-bbv/cli/internal/system"
	"github.com/mxm-bbv/cli/internal/tripwire"
	"github.com/mxm-bbv/cli/internal/update"
)

// eventPrefix starts every line a program reads; the rest is the log.
const eventPrefix = "::forge::"

// moduleInput is one question a module asks.
type moduleInput struct {
	Name     string   `json:"name"`
	Type     string   `json:"type"` // text, secret (never echoed or logged), choice
	Label    string   `json:"label"`
	Help     string   `json:"help,omitempty"`
	Required bool     `json:"required"`
	Options  []string `json:"options,omitempty"`
}

// module is one thing forge does for a program.
type module struct {
	Name        string        `json:"name"`
	Title       string        `json:"title"`
	Description string        `json:"description"`
	Danger      bool          `json:"danger"`   // changes how the server is reached or what it trusts: ask the person first
	Waits       bool          `json:"waits"`    // waits for a person: a login link or a code to approve
	Internal    bool          `json:"internal"` // a part of something a program does (a move), not a form to show a person
	Inputs      []moduleInput `json:"inputs"`

	build func(in map[string]string) ([]steps.Step, *steps.Context, error)
	// after runs once every step succeeded: what forge remembers about the server.
	after func(in map[string]string)
}

// step wraps work that isn't one of the provisioning steps.
func step(name string, run func() error) []steps.Step {
	return []steps.Step{{Name: name, Run: func(*steps.Context) error { return run() }}}
}

// sudoUID is the user sudo runs this for (SUDO_UID), root when there's none.
func sudoUID() int {
	if uid, err := strconv.Atoi(os.Getenv("SUDO_UID")); err == nil && uid >= 0 {
		return uid
	}
	return 0
}

// unprovisionedUser is who a module works for on a server no setup provisioned:
// there's no deploy user forge made, so it's the user machine mode lets run it
// (sudo says who in SUDO_USER), else the default when it exists, else root.
func unprovisionedUser(fallback, sudoUser string, exists func(string) bool) string {
	if sudoUser != "" && sudoUser != "root" && config.ValidUsername(sudoUser) == nil && exists(sudoUser) {
		return sudoUser
	}
	if exists(fallback) {
		return fallback
	}
	return "root"
}

func userExists(name string) bool {
	_, err := user.Lookup(name)
	return err == nil
}

// yesNo is the choice a program answers on/off questions with.
var yesNo = []string{"yes", "no"}

// setupInputs are the wizard's questions, for a program with a page of its own
// to ask them on. An empty answer takes what the wizard offers first, or what
// an earlier setup chose.
var setupInputs = []moduleInput{
	{Name: "username", Type: "text", Label: "Deploy user", Help: "created with sudo and docker access", Required: true},
	{Name: "password", Type: "secret", Label: "Its password", Help: "for sudo at the server; empty keeps the one it has"},
	{Name: "admin_key", Type: "text", Label: "Public key", Help: "the key that signs in as the deploy user", Required: true},
	{Name: "github_repos", Type: "text", Label: "GitHub repositories", Help: "owner/repo, each gets a read-only deploy key"},
	{Name: "base", Type: "choice", Label: "Base tuning", Options: yesNo},
	{Name: "hostname", Type: "text", Label: "Hostname"},
	{Name: "timezone", Type: "text", Label: "Timezone"},
	{Name: "swap_gb", Type: "text", Label: "Swap in GB"},
	{Name: "tailscale", Type: "choice", Label: "Tailscale", Options: yesNo},
	{Name: "tailscale_login", Type: "choice", Label: "Log in to Tailscale now", Options: yesNo},
	{Name: "tailscale_ssh", Type: "choice", Label: "Tailscale SSH", Options: yesNo},
	{Name: "docker_daemon", Type: "choice", Label: "Docker daemon hardening and log rotation", Options: yesNo},
	{Name: "portainer", Type: "choice", Label: "Portainer Agent", Options: []string{"off", "tailnet", "public"}},
	{Name: "agent_secret", Type: "secret", Label: "AGENT_SECRET"},
	{Name: "caddy", Type: "choice", Label: "Caddy web server", Options: yesNo},
	{Name: "caddy_repo", Type: "text", Label: "Your own Caddy repository", Help: "optional: empty is the official image, with no repository or keys"},
	{Name: "caddy_package", Type: "text", Label: "A Caddy setup as a package", Help: "base64 of a .tar.gz with its docker-compose.prod.yml, unpacked into ~/caddy-server: no repository or keys"},
	{Name: "projects", Type: "text", Label: "Projects folder", Help: "made for the deploy user, and mounted as /projects in a new Caddy"},
	{Name: "watchtower", Type: "choice", Label: "Watchtower", Options: yesNo},
	{Name: "firewall", Type: "choice", Label: "Firewall", Options: yesNo},
	{Name: "auto_updates", Type: "choice", Label: "Security updates", Options: yesNo},
	{Name: "auto_reboot", Type: "choice", Label: "Reboot at 04:00 when an update needs it", Options: yesNo},
	{Name: "kernel", Type: "choice", Label: "Kernel and network hardening", Options: yesNo},
	{Name: "alerts", Type: "choice", Label: "Telegram alerts", Options: yesNo},
	{Name: "token", Type: "secret", Label: "Bot token"},
	{Name: "chat", Type: "text", Label: "Chat ID"},
	{Name: "name", Type: "text", Label: "Name in messages"},
	{Name: "logins", Type: "choice", Label: "SSH logins", Options: []string{alerts.LoginsNew, alerts.LoginsAll, alerts.LoginsOff}},
	{Name: "quiet", Type: "text", Label: "Quiet addresses"},
	{Name: "tripwire", Type: "choice", Label: "Tripwire", Options: yesNo},
}

// adminKeyRe is one public key on one line: what authorized_keys gets. No
// options in front, so an answer can't sneak in a command= or from=.
var adminKeyRe = regexp.MustCompile(`^(ssh-ed25519|ssh-rsa|ecdsa-sha2-nistp(256|384|521)|sk-ssh-ed25519@openssh\.com|sk-ecdsa-sha2-nistp256@openssh\.com) [A-Za-z0-9+/]+={0,3}( [ -~]{0,200})?$`)

// setupConfig is the setup module's answers over what an earlier setup chose.
// sshd stays as it is here: closing it is ssh-login's, once the key is proved.
func setupConfig(in map[string]string) (config.Config, error) {
	cfg, _ := loadState()
	cfg.Username = in["username"]
	cfg.DeployPassword = in["password"]
	if !adminKeyRe.MatchString(in["admin_key"]) {
		return cfg, errors.New("admin_key: one public key on one line (ssh-ed25519 AAAA… comment)")
	}
	cfg.AdminKeySource, cfg.AdminKeyValue = config.AdminKeyPaste, in["admin_key"]

	on := func(name string, into *bool) {
		if in[name] != "" {
			*into = in[name] == "yes"
		}
	}
	on("base", &cfg.EnableBaseTuning)
	on("tailscale", &cfg.InstallTailscale)
	on("tailscale_ssh", &cfg.TailscaleSSH)
	on("docker_daemon", &cfg.EnableLogRotation)
	on("watchtower", &cfg.InstallWatchtower)
	on("firewall", &cfg.EnableFirewall)
	on("auto_updates", &cfg.EnableAutoUpdates)
	on("auto_reboot", &cfg.AutoReboot)
	on("kernel", &cfg.HardenKernel)
	on("tripwire", &cfg.Tripwire)

	repos, err := config.ParseGitHubRepos(in["github_repos"])
	if err != nil {
		return cfg, err
	}
	cfg.GitHubRepos = repos

	if in["hostname"] != "" {
		cfg.Hostname = in["hostname"]
	}
	if in["timezone"] != "" {
		if !timezoneRe.MatchString(in["timezone"]) {
			return cfg, errors.New("timezone: a name like Europe/Berlin")
		}
		cfg.Timezone = in["timezone"]
	}
	if in["swap_gb"] != "" {
		if cfg.SwapGB, err = strconv.Atoi(in["swap_gb"]); err != nil {
			return cfg, errors.New("swap_gb: a number of gigabytes")
		}
	}

	switch in["portainer"] {
	case "off":
		cfg.InstallPortainer = false
	case "tailnet", "public":
		cfg.InstallPortainer, cfg.PortainerAccess = true, config.PortainerAccess(in["portainer"])
	}
	if err := config.ValidAgentSecret(in["agent_secret"]); err != nil {
		return cfg, fmt.Errorf("AGENT_SECRET: %w", err)
	}
	cfg.AgentSecret = in["agent_secret"]

	switch {
	case in["caddy"] == "no":
		cfg.CaddyRepo = ""
	case in["caddy_package"] != "":
		cfg.CaddyRepo, cfg.CaddyPackageData = config.CaddyPackage, in["caddy_package"]
	case in["caddy_repo"] != "":
		cfg.CaddyRepo = in["caddy_repo"]
	case cfg.CaddyRepo == "":
		cfg.CaddyRepo = config.CaddyBuiltin
	}
	if p := in["projects"]; p != "" {
		// It's given to the deploy user: never a top-level folder like /opt or /home.
		if !filepath.IsAbs(p) || !movePathChars.MatchString(p) || strings.Contains(p, "..") || strings.Count(filepath.Clean(p), "/") < 2 {
			return cfg, errors.New("projects: an absolute folder at least two levels down, like /srv/projects")
		}
		cfg.CaddyProjects = filepath.Clean(p)
	}

	if in["alerts"] == "no" {
		cfg.EnableAlerts = false
	} else if in["alerts"] == "yes" {
		from, err := alertsConfig(map[string]string{"token": in["token"], "chat": in["chat"], "name": in["name"], "logins": in["logins"], "quiet": in["quiet"]})
		if err != nil {
			return cfg, err
		}
		cfg.EnableAlerts = true
		cfg.TelegramBotToken, cfg.AlertsChatID = from.TelegramBotToken, from.AlertsChatID
		cfg.AlertWebhookURL, cfg.AlertWebhookToken = from.AlertWebhookURL, from.AlertWebhookToken
		cfg.AlertName, cfg.AlertLogins, cfg.AlertQuietFrom = from.AlertName, from.AlertLogins, from.AlertQuietFrom
		cfg.AlertOnSSHLogin = from.AlertLogins != alerts.LoginsOff
	}

	// The port sshd answers on now: a program never moves it, and the firewall
	// must keep it open.
	cfg.SSHPort = steps.CurrentSSHPort()
	return cfg, cfg.Validate()
}

// timezoneRe is the shape of a tz database name: it goes to timedatectl.
var timezoneRe = regexp.MustCompile(`^[A-Za-z0-9_+-]+(/[A-Za-z0-9_+-]+){0,2}$`)

// sshLoginConfig is the ssh-login module's answers over the setup's: sign-in
// stays whichever way it is unless an answer says otherwise.
func sshLoginConfig(in map[string]string) (config.Config, error) {
	cfg, ok := loadState()
	if !ok {
		return cfg, errors.New("this server wasn't set up by forge: it doesn't know the deploy user")
	}
	if in["root"] != "" {
		cfg.DisableRootLogin = in["root"] == "off"
	}
	if in["passwords"] != "" {
		cfg.DisablePassauth = in["passwords"] == "off"
	}
	return cfg, nil
}

var modules = []module{
	{
		Name:        "setup",
		Title:       "Set up the server",
		Description: "The wizard's whole setup on a fresh server: the deploy user and its key, Docker, Tailscale, the firewall, Caddy, updates and alerts, and machine access for the deploy user. It leaves root and password sign-in as they are: ssh-login closes them, once the new sign-in is proved.",
		Danger:      true,
		Waits:       true,
		Internal:    true, // its questions are a page of the program's own, not a form to generate
		Inputs:      setupInputs,
		build: func(in map[string]string) ([]steps.Step, *steps.Context, error) {
			if !system.HasSystemd() && !system.DryRun {
				return nil, nil, errors.New("systemd is not running: forge needs it to manage services, timers and sshd")
			}
			cfg, err := setupConfig(in)
			if err != nil {
				return nil, nil, err
			}
			st, ctx := steps.ServerSteps(cfg, in["tailscale_login"] == "yes")
			if cfg.CaddyProjects != "" {
				st = append(st, steps.ProjectsFolderStep(cfg.Username, cfg.CaddyProjects))
			}
			st = append(st, steps.Step{Name: "Machine access for " + cfg.Username, Run: func(*steps.Context) error { return enableMachineAccess(cfg.Username) }})
			return st, ctx, nil
		},
		after: func(in map[string]string) {
			if cfg, err := setupConfig(in); err == nil {
				_ = saveState(cfg)
			}
		},
	},
	{
		Name:        "ssh-login",
		Title:       "Root and password sign-in",
		Description: "Whether root and passwords can sign in over SSH. Closing them refuses while the deploy user has no key; keep a way in you've tried. Safe to run again.",
		Danger:      true,
		Inputs: []moduleInput{
			{Name: "root", Type: "choice", Label: "Root sign-in", Options: []string{"off", "on"}},
			{Name: "passwords", Type: "choice", Label: "Password sign-in", Options: []string{"off", "on"}},
		},
		build: func(in map[string]string) ([]steps.Step, *steps.Context, error) {
			cfg, err := sshLoginConfig(in)
			if err != nil {
				return nil, nil, err
			}
			st, ctx := steps.SSHLoginSteps(cfg)
			return st, ctx, nil
		},
		after: func(in map[string]string) {
			if cfg, err := sshLoginConfig(in); err == nil {
				_ = saveState(cfg)
			}
		},
	},
	{
		Name:        "tailscale",
		Title:       "Log in to Tailscale",
		Description: "Joins the server to your tailnet with a login link to open, then starts what waited for it: the Portainer Agent on the tailnet address. Safe to run again.",
		Waits:       true,
		build: func(map[string]string) ([]steps.Step, *steps.Context, error) {
			cfg, ok := loadState()
			if !ok {
				cfg.InstallPortainer = false
			}
			cfg.InstallTailscale = true
			st, ctx := steps.TailscaleSteps(cfg)
			return st, ctx, nil
		},
	},
	{
		Name:        "agent-secret",
		Title:       "Portainer Agent: shared AGENT_SECRET",
		Description: "Switches the server's Portainer Agent to the secret your Portainer Server runs with, on the tailnet address only. The server must be logged in to Tailscale.",
		Danger:      true,
		Inputs:      []moduleInput{{Name: "secret", Type: "secret", Label: "AGENT_SECRET", Help: "16–128 characters: letters, digits and ._~+/=-", Required: true}},
		build: func(in map[string]string) ([]steps.Step, *steps.Context, error) {
			if err := config.ValidAgentSecret(in["secret"]); err != nil {
				return nil, nil, fmt.Errorf("AGENT_SECRET: %w", err)
			}
			if !steps.TailnetUp() {
				return nil, nil, errors.New("this server isn't logged in to Tailscale: run the tailscale module first")
			}
			cfg, _ := loadState()
			cfg.AgentSecret = in["secret"]
			cfg.InstallTailscale, cfg.InstallPortainer, cfg.PortainerAccess = true, true, config.PortainerTailnet
			st, ctx := steps.TailscaleSteps(cfg)
			return st, ctx, nil
		},
	},
	{
		Name:        "agent-remove",
		Title:       "Remove the Portainer Agent",
		Description: "Takes the Portainer Agent off the server — its container, the AGENT_SECRET forge kept and port 9001 in the container firewall — for a server whose containers are managed over SSH instead. forge never starts it again; agent-secret brings it back.",
		Danger:      true,
		build: func(map[string]string) ([]steps.Step, *steps.Context, error) {
			cfg, _ := loadState()
			st, ctx := steps.RemoveAgentSteps(cfg)
			return st, ctx, nil
		},
		after: func(map[string]string) { rememberAgentRemoved() },
	},
	{
		Name:        "tailscale-remove",
		Title:       "Remove Tailscale",
		Description: "Takes Tailscale off the server — it leaves the tailnet, the package goes with its state, then its apt source and the firewall's trust in tailscale0 — for a server reached over the internet instead. Refuses while SSH answers only over Tailscale. The tailscale module brings it back.",
		Danger:      true,
		build: func(map[string]string) ([]steps.Step, *steps.Context, error) {
			cfg, _ := loadState()
			return steps.RemoveTailscaleSteps(cfg)
		},
		after: func(map[string]string) { rememberTailscaleRemoved() },
	},
	{
		Name:        "github",
		Title:       "GitHub deploy keys",
		Description: "Gives the deploy user a read-only deploy key for each repository, registered through the GitHub API: approve once with a one-time code. git clone git@github.com:owner/repo.git then works on the server.",
		Waits:       true,
		Inputs:      []moduleInput{{Name: "repos", Type: "text", Label: "Repositories", Help: "owner/repo, several separated by spaces or commas", Required: true}},
		build: func(in map[string]string) ([]steps.Step, *steps.Context, error) {
			repos, err := config.ParseGitHubRepos(in["repos"])
			if err != nil {
				return nil, nil, err
			}
			if len(repos) == 0 {
				return nil, nil, errors.New("name at least one owner/repo")
			}
			cfg, _ := loadState()
			cfg.GitHubRepos = repos
			st, ctx := steps.GitHubSteps(cfg)
			return st, ctx, nil
		},
		after: func(in map[string]string) {
			if saved, ok := loadState(); ok {
				repos, _ := config.ParseGitHubRepos(strings.Join(saved.GitHubRepos, " ") + " " + in["repos"])
				saved.GitHubRepos = repos
				_ = saveState(saved)
			}
		},
	},
	{
		Name:        "caddy",
		Title:       "Caddy web server",
		Description: "Installs or updates Caddy on :80/:443, with the proxy-network its sites reach containers on: a whole Caddy setup sent as a package, else the official image. No repository or keys needed, unless you name a repository of your own.",
		Inputs: []moduleInput{
			{Name: "repo", Type: "text", Label: "Your own Caddy repository", Help: "optional: owner/repo with a docker-compose.prod.yml. Empty keeps what's set up, or the official image"},
			{Name: "package", Type: "text", Label: "A Caddy setup as a package", Help: "base64 of a .tar.gz with its docker-compose.prod.yml, unpacked into ~/caddy-server: no repository or keys"},
			{Name: "projects", Type: "text", Label: "Projects folder", Help: "mounted as /projects for the sites' files, on a new setup; empty is the deploy user's ~/projects"},
		},
		build: func(in map[string]string) ([]steps.Step, *steps.Context, error) {
			cfg, saved := loadState()
			if !saved {
				cfg.Username = unprovisionedUser(cfg.Username, os.Getenv("SUDO_USER"), userExists)
			}
			if p := in["projects"]; p != "" {
				if !filepath.IsAbs(p) || !movePathChars.MatchString(p) || strings.Contains(p, "..") || p == "/" {
					return nil, nil, errors.New("projects: an absolute folder")
				}
				cfg.CaddyProjects = filepath.Clean(p)
			}
			switch {
			case in["package"] != "":
				cfg.CaddyRepo, cfg.CaddyPackageData = config.CaddyPackage, in["package"]
			case in["repo"] != "":
				cfg.CaddyRepo = in["repo"]
			case cfg.CaddyRepo == "":
				cfg.CaddyRepo = config.CaddyBuiltin
			}
			if cfg.CaddyFromRepo() {
				if err := config.ValidGitHubRepo(cfg.CaddyRepo); err != nil {
					return nil, nil, fmt.Errorf("%s: %w", cfg.CaddyRepo, err)
				}
			}
			st, ctx := steps.CaddySteps(cfg)
			return st, ctx, nil
		},
		after: func(in map[string]string) {
			if saved, ok := loadState(); ok && (in["repo"] != "" || in["package"] != "" || in["projects"] != "") {
				if in["repo"] != "" {
					saved.CaddyRepo = in["repo"]
				}
				if in["package"] != "" {
					saved.CaddyRepo = config.CaddyPackage
				}
				if in["projects"] != "" {
					saved.CaddyProjects = filepath.Clean(in["projects"])
				}
				_ = saveState(saved)
			}
		},
	},
	{
		Name:        "ssh",
		Title:       "SSH from the internet",
		Description: "Closes SSH to the internet so only Tailscale reaches it, or opens it again. Closing refuses unless this very connection comes over Tailscale and the server's Tailscale key never expires.",
		Danger:      true,
		Inputs:      []moduleInput{{Name: "mode", Type: "choice", Label: "SSH answers", Required: true, Options: []string{"tailnet-only", "public"}}},
		build: func(in map[string]string) ([]steps.Step, *steps.Context, error) {
			if in["mode"] == "public" {
				return step("SSH open to the internet again (key-only, fail2ban)", func() error { return steps.SetSSHTailnetOnly(false) }), &steps.Context{}, nil
			}
			return step("SSH only over Tailscale", func() error {
				if _, err := steps.CheckTailnetOnly(); err != nil {
					return err
				}
				return steps.SetSSHTailnetOnly(true)
			}), &steps.Context{}, nil
		},
		after: func(in map[string]string) { rememberSSHTailnetOnly(in["mode"] == "tailnet-only") },
	},
	{
		Name:        "tripwire-baseline",
		Title:       "Tripwire: accept the server as it is",
		Description: "Records the tripwire's baseline again: what changed since the last one is no longer reported. Only once you know every change was yours.",
		Danger:      true,
		build: func(map[string]string) ([]steps.Step, *steps.Context, error) {
			if !tripwire.Installed() {
				return nil, nil, errors.New("the tripwire isn't set up on this server (it comes with Telegram alerts)")
			}
			return step("Record the tripwire's baseline", func() error {
				if tripwire.Run(true) != 0 {
					return errors.New("the tripwire couldn't record the baseline")
				}
				return nil
			}), &steps.Context{}, nil
		},
	},
	{
		Name:        "tripwire",
		Title:       "Tripwire",
		Description: "Turns on the tripwire on a server set up without it: a check every minute for new SSH keys, users, sudo rights, open ports, services, cron jobs and SUID files. It records the server as it is now as the baseline; alerts go wherever this server's alerts go, so set them up first. Already on: the baseline stays as it was.",
		build: func(map[string]string) ([]steps.Step, *steps.Context, error) {
			cfg, _ := loadState()
			return steps.TripwireSteps(cfg)
		},
	},
	{
		Name:        "repair-packages",
		Title:       "Finish half-installed packages",
		Description: "Finishes packages that apt left half-installed or half-configured (they make every later apt run fail). When it's GRUB on a BIOS server with no boot disk chosen, it chooses the disk that holds /boot first.",
		Danger:      true,
		build: func(map[string]string) ([]steps.Step, *steps.Context, error) {
			cfg, _ := loadState()
			st, ctx := steps.RepairPackagesSteps(cfg)
			return st, ctx, nil
		},
	},
	{
		Name:        "alerts",
		Title:       "Telegram alerts",
		Description: "Where this server's alerts go (its own Telegram bot, the hosting module at an https address, or both: an urgent alert the module misses still goes to the bot) and which SSH logins are worth a message: a user's first from an address each day (the rest go to a daily summary), every one, or none. Logins from quiet addresses only count in the summary, and more than 12 alerts in an hour wait for it too — never the tripwire or the audit.",
		Danger:      true, // it can mute what would tell you about an intruder
		Inputs: []moduleInput{
			{Name: "token", Type: "secret", Label: "Bot token", Help: "from @BotFather; empty keeps the bot this server has"},
			{Name: "chat", Type: "text", Label: "Chat ID", Help: "a number (-100… for a group) or @channel; empty keeps this server's"},
			{Name: "name", Type: "text", Label: "Name in messages", Help: "every alert starts with it; empty: the hostname"},
			{Name: "logins", Type: "choice", Label: "SSH logins", Options: []string{alerts.LoginsNew, alerts.LoginsAll, alerts.LoginsOff}},
			{Name: "quiet", Type: "text", Label: "Quiet addresses", Help: "IPs or networks whose logins only count in the summary, e.g. 203.0.113.7 100.64.0.0/10"},
			{Name: "webhook", Type: "text", Label: "Module address", Help: "https address of the hosting module that takes alerts; empty keeps this server's"},
			{Name: "webhook_token", Type: "secret", Label: "Module token", Help: "this server's token at the module; empty keeps it"},
			{Name: "telegram", Type: "choice", Label: "Telegram bot on this server", Options: []string{"keep", "off"}, Help: "off removes the bot token and chat from this server; only with a module address set"},
		},
		build: func(in map[string]string) ([]steps.Step, *steps.Context, error) {
			cfg, err := alertsConfig(in)
			if err != nil {
				return nil, nil, err
			}
			st, ctx := steps.AlertsSteps(cfg)
			return st, ctx, nil
		},
		after: func(in map[string]string) {
			cfg, err := alertsConfig(in)
			if err != nil {
				return
			}
			saved, ok := loadState()
			if !ok {
				return
			}
			saved.EnableAlerts, saved.AlertsChatID, saved.AlertWebhookURL = true, cfg.AlertsChatID, cfg.AlertWebhookURL
			saved.AlertName, saved.AlertLogins, saved.AlertQuietFrom = cfg.AlertName, cfg.AlertLogins, cfg.AlertQuietFrom
			saved.AlertOnSSHLogin = cfg.AlertLogins != alerts.LoginsOff
			_ = saveState(saved)
		},
	},
	{
		Name:        "update-images",
		Title:       "Re-pull forge's pinned images",
		Description: "Pulls the Portainer Agent and Watchtower at the versions this forge pins, and recreates the ones that drifted.",
		build: func(map[string]string) ([]steps.Step, *steps.Context, error) {
			return step("Pinned images", func() error {
				if update.Images() != 0 {
					return errors.New("not every image could be updated")
				}
				return nil
			}), &steps.Context{}, nil
		},
	},
	{
		Name:        "deploy-tools",
		Title:       "Deploy tools",
		Description: "What deploys need on the server and a setup from before didn't install: rsync, which uploads a release. Installs only what's missing; safe to run again.",
		build: func(map[string]string) ([]steps.Step, *steps.Context, error) {
			return []steps.Step{steps.DeployToolsStep()}, &steps.Context{}, nil
		},
	},
	{
		Name:        "security-updates",
		Title:       "Security updates",
		Description: "Whether the server installs security updates by itself every day (unattended-upgrades), and whether it then reboots at a time of its own day when one needs it. Services still on old libraries restart after an update.",
		Inputs: []moduleInput{
			{Name: "mode", Type: "choice", Label: "Security updates", Required: true, Options: []string{"on", "off"}},
			{Name: "reboot", Type: "choice", Label: "Reboot when an update needs it", Options: yesNo},
			{Name: "time", Type: "text", Label: "Reboot at", Help: "HH:MM in the server's own time; empty is 04:00"},
		},
		build: func(in map[string]string) ([]steps.Step, *steps.Context, error) {
			cfg, err := securityUpdatesConfig(in)
			if err != nil {
				return nil, nil, err
			}
			st, ctx := steps.SecurityUpdatesSteps(cfg, in["mode"] == "on")
			return st, ctx, nil
		},
		after: func(in map[string]string) {
			if saved, ok := loadState(); ok {
				if cfg, err := securityUpdatesConfig(in); err == nil {
					saved.EnableAutoUpdates, saved.AutoReboot, saved.AutoRebootTime = cfg.EnableAutoUpdates, cfg.AutoReboot, cfg.AutoRebootTime
					_ = saveState(saved)
				}
			}
		},
	},
	{
		Name:        "upgrade",
		Title:       "Install updates",
		Description: "Installs what apt has waiting, without questions: configuration files you changed stay, nothing is removed, services still on old libraries restart. The Docker Engine only when asked: every container restarts with it. Says whether the server then waits for a reboot.",
		Inputs:      []moduleInput{{Name: "docker", Type: "choice", Label: "The Docker Engine too", Help: "every container restarts with it", Options: yesNo}},
		build: func(in map[string]string) ([]steps.Step, *steps.Context, error) {
			st, ctx := steps.UpgradeSteps(in["docker"] == "yes")
			return st, ctx, nil
		},
	},
	{
		Name:        "reboot",
		Title:       "Reboot",
		Description: "Reboots the server in a minute, once this run has said so. Containers with a restart policy come back by themselves; the sites are down until they do.",
		Danger:      true,
		build: func(map[string]string) ([]steps.Step, *steps.Context, error) {
			st, ctx := steps.RebootSteps()
			return st, ctx, nil
		},
	},
	{
		Name:        "caddy-version",
		Title:       "Caddy version",
		Description: "Moves a Caddy that runs from the official image to another release: the tag in its compose file, the image pulled, the service up again. The old tag comes back if the new Caddy doesn't keep running.",
		Inputs: []moduleInput{
			{Name: "version", Type: "text", Label: "Release", Help: "like 2.11.9", Required: true},
			{Name: "container", Type: "text", Label: "Container", Help: "empty: the one answering on :443"},
		},
		build: func(in map[string]string) ([]steps.Step, *steps.Context, error) {
			if !steps.ValidCaddyRelease(in["version"]) {
				return nil, nil, errors.New("version: a release like 2.11.9")
			}
			if in["container"] != "" && !steps.ValidContainerName(in["container"]) {
				return nil, nil, errors.New("container: a container name")
			}
			cfg, _ := loadState()
			st, ctx := steps.CaddyVersionSteps(cfg, in["version"], in["container"])
			return st, ctx, nil
		},
	},
	{
		Name:        "update",
		Title:       "Update forge",
		Description: "Replaces this forge with the latest release, after checking its minisign signature and checksum. Fails closed. A program that keeps forge's version itself brings the release as a file instead: it's installed when its SHA256 matches, GitHub isn't asked, and automatic updates go off.",
		Inputs: []moduleInput{
			{Name: "file", Type: "text", Label: "A release on this server", Help: "where the program put the binary: a file of the user that runs this. Empty downloads the latest release"},
			{Name: "sha256", Type: "text", Label: "Its SHA256", Help: "with file"},
			{Name: "version", Type: "text", Label: "Its version", Help: "with file: what it says, as v1.2.3"},
		},
		build: func(in map[string]string) ([]steps.Step, *steps.Context, error) {
			if in["file"] != "" {
				if in["sha256"] == "" || in["version"] == "" {
					return nil, nil, errors.New("file goes with its sha256 and version")
				}
				return []steps.Step{{Name: "forge " + in["version"], Run: func(ctx *steps.Context) error {
					notes, err := update.FromFile(in["file"], in["sha256"], in["version"], sudoUID())
					ctx.Notes = append(ctx.Notes, notes...)
					return err
				}}}, &steps.Context{}, nil
			}
			if in["sha256"] != "" || in["version"] != "" {
				return nil, nil, errors.New("sha256 and version go with file")
			}
			return step("forge itself", func() error {
				if update.SelfUpdate(false) != 0 {
					return errors.New("the update didn't go through (signature, checksum or download)")
				}
				return nil
			}), &steps.Context{}, nil
		},
	},
	{
		Name:        "auto-update",
		Title:       "Automatic updates",
		Description: "Every 15 minutes forge looks for a newer release and installs it the way Update forge does: signature and checksum first, the old binary back if the new one doesn't run. Each update is a Telegram alert. It trusts releases to run as root without asking first.",
		Danger:      true,
		Inputs:      []moduleInput{{Name: "mode", Type: "choice", Label: "Automatic updates", Required: true, Options: []string{"on", "off"}}},
		build: func(in map[string]string) ([]steps.Step, *steps.Context, error) {
			if in["mode"] != "on" && in["mode"] != "off" {
				return nil, nil, errors.New("mode: on or off")
			}
			return step("Automatic updates "+in["mode"], func() error {
				return update.SetAuto(in["mode"] == "on")
			}), &steps.Context{}, nil
		},
	},
}

// securityUpdatesConfig is the security-updates module's answers over the
// setup's: a reboot only when asked, at the time given or 04:00.
func securityUpdatesConfig(in map[string]string) (config.Config, error) {
	cfg, _ := loadState()
	if in["time"] != "" && !steps.ValidRebootTime(in["time"]) {
		return cfg, errors.New("time: HH:MM, like 04:00")
	}
	cfg.EnableAutoUpdates = in["mode"] == "on"
	cfg.AutoReboot = cfg.EnableAutoUpdates && in["reboot"] == "yes"
	cfg.AutoRebootTime = steps.RebootTime(in["time"])
	return cfg, nil
}

// alertsConfig is the alerts module's inputs over what the server has: an
// empty token, chat, module address or module token keeps the server's own, so
// a program can change the name or the quiet list without handing the bot
// around again. The bot and the module are each enough on their own.
func alertsConfig(in map[string]string) (config.Config, error) {
	cfg, _ := loadState()
	cur := alerts.ReadEnv()
	cfg.TelegramBotToken = firstOf(in["token"], cur["TELEGRAM_BOT_TOKEN"])
	cfg.AlertsChatID = firstOf(in["chat"], cur["TELEGRAM_CHAT_ID"], cfg.AlertsChatID)
	cfg.AlertWebhookURL = firstOf(in["webhook"], cur["ALERT_WEBHOOK_URL"], cfg.AlertWebhookURL)
	cfg.AlertWebhookToken = firstOf(in["webhook_token"], cur["ALERT_WEBHOOK_TOKEN"])
	switch in["telegram"] {
	case "", "keep":
	case "off":
		if cfg.AlertWebhookURL == "" || cfg.AlertWebhookToken == "" {
			return cfg, errors.New("telegram off: give the module address and token first, or this server would have nowhere to send alerts")
		}
		cfg.TelegramBotToken, cfg.AlertsChatID = "", ""
	default:
		return cfg, errors.New("telegram: keep or off")
	}
	telegram := cfg.TelegramBotToken != "" || cfg.AlertsChatID != ""
	module := cfg.AlertWebhookURL != "" || cfg.AlertWebhookToken != ""
	if !telegram && !module {
		return cfg, errors.New("this server has no Telegram bot yet and no module address: give the bot token and the chat ID, or the module address and token")
	}
	if telegram {
		if err := config.ValidTelegramToken(cfg.TelegramBotToken); err != nil {
			return cfg, err
		}
		if err := config.ValidTelegramChatID(cfg.AlertsChatID); err != nil {
			return cfg, err
		}
	}
	if module {
		if err := config.ValidAlertWebhook(cfg.AlertWebhookURL); err != nil {
			return cfg, err
		}
		if err := config.ValidAlertWebhookToken(cfg.AlertWebhookToken); err != nil {
			return cfg, err
		}
	}
	if err := config.ValidAlertName(in["name"]); err != nil {
		return cfg, fmt.Errorf("name: %w", err)
	}
	cfg.AlertName = in["name"]
	cfg.AlertLogins = alerts.LoginsNew
	switch {
	case in["logins"] != "":
		cfg.AlertLogins = in["logins"]
	case cur != nil:
		cfg.AlertLogins = alerts.LoginMode(cur["ALERT_SSH_LOGIN"])
	}
	quiet, err := alerts.ParseQuiet(in["quiet"])
	if err != nil {
		return cfg, err
	}
	cfg.AlertQuietFrom = nil
	for _, p := range quiet {
		cfg.AlertQuietFrom = append(cfg.AlertQuietFrom, p.String())
	}
	return cfg, nil
}

func firstOf(vals ...string) string {
	for _, v := range vals {
		if v != "" {
			return v
		}
	}
	return ""
}

func findModule(name string) *module {
	for i := range modules {
		if modules[i].Name == name {
			return &modules[i]
		}
	}
	return nil
}

// emit prints one event line.
func emit(w io.Writer, event string, fields map[string]any) {
	if fields == nil {
		fields = map[string]any{}
	}
	fields["event"] = event
	out, _ := json.Marshal(fields)
	fmt.Fprintln(w, eventPrefix+string(out))
}

// runModules is `forge modules [--json]`.
func runModules(args []string) int {
	if slices.Contains(args, "--json") {
		list := slices.Clone(modules)
		for i := range list {
			if list[i].Inputs == nil {
				list[i].Inputs = []moduleInput{}
			}
		}
		out, _ := json.Marshal(map[string]any{"v": 1, "forge": version, "modules": list})
		fmt.Println(string(out))
		return 0
	}
	for _, m := range modules {
		fmt.Printf("  %-18s %s\n", m.Name, m.Title)
	}
	fmt.Println("\n  sudo forge run <module>   with its inputs as JSON on stdin: {\"inputs\": {…}}")
	return 0
}

// readInputs takes the module's inputs from the first line of r and checks
// them. A secret is never part of an error.
func readInputs(r io.Reader, m *module) (map[string]string, error) {
	in := map[string]string{}
	line, err := bufio.NewReader(r).ReadString('\n')
	if err != nil && !errors.Is(err, io.EOF) {
		return nil, err
	}
	if strings.TrimSpace(line) != "" {
		var body struct {
			Inputs map[string]any `json:"inputs"`
		}
		if err := json.Unmarshal([]byte(line), &body); err != nil {
			return nil, errors.New(`the first line of stdin must be JSON: {"inputs": {…}}`)
		}
		for k, v := range body.Inputs {
			s, ok := v.(string)
			if !ok {
				return nil, fmt.Errorf("input %q must be a string", k)
			}
			in[k] = strings.TrimSpace(s)
		}
	}
	known := map[string]bool{}
	for _, q := range m.Inputs {
		known[q.Name] = true
		v := in[q.Name]
		if q.Required && v == "" {
			return nil, fmt.Errorf("%s needs %q", m.Name, q.Name)
		}
		if q.Type == "choice" && v != "" && !slices.Contains(q.Options, v) {
			return nil, fmt.Errorf("%q must be one of %s", q.Name, strings.Join(q.Options, ", "))
		}
	}
	for k := range in {
		if !known[k] {
			return nil, fmt.Errorf("%s takes no input %q", m.Name, k)
		}
	}
	return in, nil
}

// runModule is `forge run <module>`.
func runModule(args []string) int {
	out := os.Stdout
	// Its stdin and stdout are rsync's own stream: no inputs, no events.
	if len(args) > 0 && args[0] == "move-receive" {
		return moveReceive(args[1:])
	}
	if len(args) == 0 {
		emit(out, "done", map[string]any{"ok": false, "error": "usage: forge run <module> (forge modules lists them)"})
		return 2
	}
	m := findModule(args[0])
	if m == nil {
		emit(out, "done", map[string]any{"ok": false, "error": "no module " + args[0] + " in forge " + version + " (forge modules lists them)"})
		return 2
	}
	if os.Geteuid() != 0 {
		emit(out, "done", map[string]any{"ok": false, "error": "forge run needs root: sudo forge run " + m.Name})
		return 1
	}

	var stdin io.Reader = os.Stdin
	if term.IsTerminal(os.Stdin.Fd()) {
		// A person at a terminal has forge's own commands; nothing to read here.
		stdin = strings.NewReader("")
	}
	in, err := readInputs(stdin, m)
	if err == nil {
		var st []steps.Step
		var ctx *steps.Context
		if st, ctx, err = m.build(in); err == nil {
			return machineRun(out, m, in, st, ctx)
		}
	}
	emit(out, "done", map[string]any{"ok": false, "error": err.Error()})
	return 2
}

// machineRun runs the steps, saying as it goes what each one does, any link
// or code a person must act on, and the last line of the command at work.
func machineRun(out io.Writer, m *module, in map[string]string, st []steps.Step, ctx *steps.Context) int {
	defer system.StopWaiting()
	defer steps.Cleanup()
	logPath := openLog(false)

	names := make([]string, len(st))
	for i, s := range st {
		names[i] = s.Name
	}
	emit(out, "start", map[string]any{"module": m.Name, "forge": version, "steps": names})

	ok := true
	for _, s := range st {
		if s.Skip != nil && s.Skip(ctx) {
			emit(out, "step", map[string]any{"name": s.Name, "state": "skipped"})
			continue
		}
		emit(out, "step", map[string]any{"name": s.Name, "state": "running"})
		done := make(chan error, 1)
		go func() { done <- s.Run(ctx) }()

		tick := time.NewTicker(500 * time.Millisecond)
		attention, activity := "", ""
		var err error
	wait:
		for {
			select {
			case err = <-done:
				break wait
			case <-tick.C:
				if a := system.CurrentAttention(); a != nil && a.Title+a.URL+a.Code != attention {
					attention = a.Title + a.URL + a.Code
					emit(out, "attention", map[string]any{"title": a.Title, "url": a.URL, "code": a.Code, "hint": a.Hint})
				} else if a == nil && attention != "" {
					attention = ""
					emit(out, "attention", map[string]any{"cleared": true})
				}
				if line := system.Activity(); line != activity {
					activity = line
					emit(out, "activity", map[string]any{"line": line})
				}
			}
		}
		tick.Stop()
		if err != nil {
			emit(out, "step", map[string]any{"name": s.Name, "state": "failed", "error": err.Error()})
			ok = false
			break
		}
		emit(out, "step", map[string]any{"name": s.Name, "state": "done"})
	}

	if ok {
		if m.after != nil {
			m.after(in)
		}
		// What forge just changed is not an intrusion.
		if !system.DryRun && tripwire.Installed() && m.Name != "tripwire-baseline" && m.Name != "tripwire" {
			tripwire.Run(true)
		}
	}
	notes := ctx.Notes
	if notes == nil {
		notes = []string{}
	}
	done := map[string]any{"ok": ok, "notes": notes, "tailnet_ip": ctx.TailnetIP, "log": logPath}
	if ctx.Result != nil {
		done["result"] = ctx.Result
	}
	emit(out, "done", done)
	if !ok {
		return 1
	}
	return 0
}

// machineSudoers is where `forge machine enable` lets the deploy user in.
const machineSudoers = "/etc/sudoers.d/forge-machine"

// sudoersFor is the rule: forge's machine-mode commands, nothing else, as root,
// without a password.
func sudoersFor(user, exe string) string {
	return fmt.Sprintf("# forge machine mode (sudo forge machine enable): %[1]s runs forge's modules and reads\n"+
		"# its status without a password, as deploy.me does over ssh. Remove: sudo forge machine disable\n"+
		"%[1]s ALL=(root) NOPASSWD: %[2]s run *, %[2]s status --json, %[2]s audit --json, %[2]s modules --json\n", user, exe)
}

// rootOnly reports why path (or its folder) isn't safe to run as root
// without a password: someone other than root could replace it.
func rootOnly(path string) error {
	for _, p := range []string{path, filepath.Dir(path)} {
		info, err := os.Stat(p)
		if err != nil {
			return err
		}
		st, ok := info.Sys().(*syscall.Stat_t)
		if !ok || st.Uid != 0 || info.Mode().Perm()&0o022 != 0 {
			return fmt.Errorf("%s must belong to root and be writable by root alone", p)
		}
	}
	return nil
}

// runMachineAccess is `forge machine [enable [user] | disable]`.
func runMachineAccess(args []string) int {
	if !requireRoot("machine " + strings.Join(args, " ")) {
		return 1
	}
	action := ""
	if len(args) > 0 {
		action = args[0]
	}
	switch action {
	case "":
		if data, err := os.ReadFile(machineSudoers); err == nil {
			fmt.Print("  Machine mode is on:\n\n" + string(data))
		} else {
			fmt.Println("  Machine mode is off. sudo forge machine enable [user] turns it on.")
		}
		return 0
	case "disable":
		if err := os.Remove(machineSudoers); err != nil && !os.IsNotExist(err) {
			fmt.Println("  " + err.Error())
			return 1
		}
		fmt.Println("  Machine mode is off: forge asks for the password again.")
		return 0
	case "enable":
		cfg, _ := loadState()
		user := cfg.Username
		if len(args) > 1 {
			user = args[1]
		}
		if err := config.ValidUsername(user); err != nil || user == "root" {
			fmt.Println("  usage: sudo forge machine enable [user] — the user deploy.me connects as")
			return 2
		}
		if err := enableMachineAccess(user); err != nil {
			fmt.Println("  " + err.Error())
			return 1
		}
		fmt.Println("  Machine mode is on: " + user + " runs forge's modules without a password (sudo forge machine disable).")
		return 0
	}
	fmt.Println("  usage: sudo forge machine [enable [user] | disable]")
	return 2
}

// enableMachineAccess writes the sudo rule for user, checked with visudo.
func enableMachineAccess(user string) error {
	if system.DryRun {
		system.CommandLog = append(system.CommandLog, "write "+machineSudoers+" for "+user)
		return nil
	}
	if _, err := system.Output("id", "-u", user); err != nil {
		return errors.New("there's no user " + user + " on this server")
	}
	exe, err := os.Executable()
	if err == nil {
		exe, err = filepath.EvalSymlinks(exe)
	}
	if err == nil {
		err = rootOnly(exe)
	}
	if err != nil {
		return errors.New("not turning machine mode on: " + err.Error())
	}
	tmp := machineSudoers + ".new"
	if err := os.WriteFile(tmp, []byte(sudoersFor(user, exe)), 0o440); err != nil {
		return err
	}
	if out, err := system.CombinedOutput("visudo", "-cf", tmp); err != nil {
		_ = os.Remove(tmp)
		return errors.New("visudo refused the rule: " + strings.TrimSpace(out))
	}
	return os.Rename(tmp, machineSudoers)
}
