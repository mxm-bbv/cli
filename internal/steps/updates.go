package steps

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"time"

	"github.com/mxm-bbv/cli/internal/config"
	"github.com/mxm-bbv/cli/internal/system"
)

// autoUpgradesConf turns apt's daily runs on: fresh lists, and unattended-upgrades.
const autoUpgradesConf = "/etc/apt/apt.conf.d/20auto-upgrades"

// unattendedLog is written on every unattended-upgrades run, even one that
// found nothing to install: its time is the last run.
const unattendedLog = "/var/log/unattended-upgrades/unattended-upgrades.log"

// rebootTimeRe is the HH:MM unattended-upgrades reboots at.
var rebootTimeRe = regexp.MustCompile(`^([01][0-9]|2[0-3]):[0-5][0-9]$`)

// ValidRebootTime reports whether s is an HH:MM time of day.
func ValidRebootTime(s string) bool { return rebootTimeRe.MatchString(s) }

// RebootTime is when an update that needs it reboots the server, in the
// server's own time: the given HH:MM, else 04:00.
func RebootTime(s string) string {
	if ValidRebootTime(s) {
		return s
	}
	return "04:00"
}

// SecurityUpdatesSteps turns the server's own security updates on — the
// setup's step, with a reboot at cfg.AutoRebootTime when cfg.AutoReboot — or
// off: apt still refreshes its lists, nothing installs by itself.
func SecurityUpdatesSteps(cfg config.Config, on bool) ([]Step, *Context) {
	c := &Context{Cfg: cfg}
	if on {
		c.Cfg.EnableAutoUpdates = true
		return []Step{autoUpdatesStep()}, c
	}
	return []Step{{
		Name: "Security updates off",
		Run: func(*Context) error {
			if err := system.WriteFile(autoUpgradesConf, "APT::Periodic::Update-Package-Lists \"1\";\nAPT::Periodic::Unattended-Upgrade \"0\";\n", 0o644); err != nil {
				return err
			}
			return system.RemoveFile(autoRebootConf)
		},
	}}, c
}

// UpdatesState is how the server takes its updates (forge ≥ 0.13): whether
// unattended-upgrades installs security updates by itself, whether it then
// reboots and at what time of the server's own day, when it last ran, whether
// what was installed waits for a reboot, and the server's time zone.
type UpdatesState struct {
	Auto           bool   `json:"auto"`
	Reboot         bool   `json:"reboot"`
	RebootTime     string `json:"reboot_time"`
	LastRun        string `json:"last_run"`
	RebootRequired bool   `json:"reboot_required"`
	Timezone       string `json:"timezone"`
}

// ReadUpdatesState reads it. It changes nothing.
func ReadUpdatesState() UpdatesState {
	var s UpdatesState
	conf := aptConfig()
	periodic := conf["APT::Periodic::Unattended-Upgrade"]
	s.Auto = system.PkgInstalled("unattended-upgrades") && periodic != "" && periodic != "0" && timerEnabled("apt-daily-upgrade.timer")
	if s.Auto && truthy(conf["Unattended-Upgrade::Automatic-Reboot"]) {
		s.Reboot = true
		// Unset, unattended-upgrades reboots right after the run that needs it.
		s.RebootTime = conf["Unattended-Upgrade::Automatic-Reboot-Time"]
		if s.RebootTime == "" {
			s.RebootTime = "now"
		}
	}
	if fi, err := os.Stat(unattendedLog); err == nil {
		s.LastRun = fi.ModTime().UTC().Format(time.RFC3339)
	}
	s.RebootRequired = system.FileExists("/var/run/reboot-required")
	s.Timezone = timezone()
	return s
}

// aptConfig is apt's effective configuration (every apt.conf.d file applied),
// key to value; list entries are left out.
func aptConfig() map[string]string {
	out, err := system.Output("apt-config", "dump")
	if err != nil {
		return map[string]string{}
	}
	return parseAptConfig(out)
}

func parseAptConfig(out string) map[string]string {
	conf := map[string]string{}
	for _, line := range strings.Split(out, "\n") {
		key, value, ok := strings.Cut(strings.TrimSpace(line), " ")
		if !ok || strings.HasSuffix(key, "::") {
			continue
		}
		value = strings.TrimSuffix(strings.TrimSpace(value), ";")
		conf[key] = strings.Trim(value, `"`)
	}
	return conf
}

func truthy(v string) bool {
	switch strings.ToLower(v) {
	case "1", "true", "yes", "on":
		return true
	}
	return false
}

var timerEnabled = func(unit string) bool {
	out, _ := system.Output("systemctl", "is-enabled", unit)
	return out == "enabled"
}

// timezone is the server's zone name (Asia/Almaty), empty when unknown.
func timezone() string {
	if link, err := os.Readlink("/etc/localtime"); err == nil {
		if _, zone, ok := strings.Cut(link, "zoneinfo/"); ok {
			return zone
		}
	}
	if data, err := os.ReadFile("/etc/timezone"); err == nil {
		return strings.TrimSpace(string(data))
	}
	return ""
}

// dockerPackages are the Docker Engine's own: upgrading one restarts the
// daemon, and every container with it.
var dockerPackages = []string{"docker-ce", "docker-ce-cli", "docker-ce-rootless-extras", "containerd.io", "docker.io", "containerd", "runc"}

// UpgradeSteps installs what apt has waiting, without questions: changed
// configuration files stay, packages that need new dependencies get them and
// none is removed, services still on old libraries restart (needrestart).
// The Docker Engine stays as it is unless docker: it's held for the run.
func UpgradeSteps(docker bool) ([]Step, *Context) {
	name := "Install updates (the Docker Engine stays)"
	if docker {
		name = "Install updates, the Docker Engine too"
	}
	return []Step{
		{Name: "Package lists", Run: func(*Context) error {
			_, err := upgradeApt(15*time.Minute, "update")
			return err
		}},
		{Name: name, Run: func(c *Context) error {
			before := waitingUpdates()
			var held []string
			if !docker {
				var err error
				if held, err = holdDocker(); err != nil {
					return err
				}
			}
			_, err := upgradeApt(45*time.Minute, "-y", "--with-new-pkgs",
				"-o", "Dpkg::Options::=--force-confdef", "-o", "Dpkg::Options::=--force-confold", "upgrade")
			if len(held) > 0 {
				if _, uerr := system.Run("apt-mark", append([]string{"unhold"}, held...)...); uerr != nil && err == nil {
					err = uerr
				}
			}
			if err != nil {
				return err
			}
			left := waitingUpdates()
			reboot := system.FileExists("/var/run/reboot-required")
			c.Result = map[string]any{"installed": max(before-left, 0), "left": left, "reboot_required": reboot}
			if left > 0 {
				c.Notes = append(c.Notes, fmt.Sprintf("%d updates are left: the Docker Engine when it stayed, or ones apt would install only by removing a package (apt full-upgrade, by hand)", left))
			}
			if reboot {
				c.Notes = append(c.Notes, "What was installed waits for a reboot: kernel and library fixes start working after it")
			}
			return nil
		}},
	}, &Context{}
}

// upgradeApt is aptGet for installing updates: services still on old
// libraries restart afterwards, the way unattended-upgrades runs here.
func upgradeApt(timeout time.Duration, args ...string) (string, error) {
	aptEnvReady()
	if !system.DryRun {
		os.Unsetenv("NEEDRESTART_SUSPEND")
	}
	full := append([]string{"-o", "DPkg::Lock::Timeout=300"}, args...)
	return system.RunProgress("apt-get "+strings.Join(full, " "), timeout, nil, "apt-get", full...)
}

// waitingUpdates is how many packages apt would install or upgrade now.
func waitingUpdates() int {
	if system.DryRun {
		return 0
	}
	out, _ := system.Output("apt-get", "-s", "-o", "Debug::NoLocking=1", "dist-upgrade")
	n := 0
	for _, line := range strings.Split(out, "\n") {
		if strings.HasPrefix(line, "Inst ") {
			n++
		}
	}
	return n
}

// holdDocker holds the installed Docker Engine packages that weren't held
// already, and says which: those are the ones to release.
func holdDocker() ([]string, error) {
	shown, _ := system.Output("apt-mark", "showhold")
	already := strings.Fields(shown)
	var hold []string
	for _, p := range dockerPackages {
		if system.PkgInstalled(p) && !slices.Contains(already, p) {
			hold = append(hold, p)
		}
	}
	if len(hold) == 0 {
		return nil, nil
	}
	_, err := system.Run("apt-mark", append([]string{"hold"}, hold...)...)
	return hold, err
}

// RebootSteps reboots the server in a minute, so the run ends and says so
// first. New logins wait for it.
func RebootSteps() ([]Step, *Context) {
	return []Step{{
		Name: "Reboot in a minute",
		Run: func(c *Context) error {
			if !system.HasSystemd() && !system.DryRun {
				return errors.New("systemd is not running: forge reboots through it")
			}
			if _, err := system.Run("shutdown", "-r", "+1", "forge: a reboot asked for over ssh"); err != nil {
				return err
			}
			c.Result = map[string]any{"at": time.Now().Add(time.Minute).UTC().Format(time.RFC3339)}
			c.Notes = append(c.Notes, "The server reboots in a minute; containers with a restart policy come back by themselves")
			return nil
		},
	}}, &Context{}
}

// caddyImageRe is the official Caddy image, with its tag.
var caddyImageRe = regexp.MustCompile(`^(?:docker\.io/)?(?:library/)?caddy:([A-Za-z0-9._-]+)$`)

// leadingVersionRe splits a tag into its version and what follows (-alpine).
var leadingVersionRe = regexp.MustCompile(`^v?[0-9]+(?:\.[0-9]+){0,2}(.*)$`)

// caddyReleaseRe is a Caddy release to move to.
var caddyReleaseRe = regexp.MustCompile(`^[0-9]+\.[0-9]+\.[0-9]+$`)

// ValidCaddyRelease reports whether v is a release like 2.11.9.
func ValidCaddyRelease(v string) bool { return caddyReleaseRe.MatchString(v) }

// caddyTag is the tag for release v in the flavour of the old one:
// 2.11.4-alpine → 2.11.9-alpine, 2-alpine → 2.11.9-alpine, alpine → 2.11.9-alpine.
func caddyTag(old, v string) string {
	if m := leadingVersionRe.FindStringSubmatch(old); m != nil {
		return v + m[1]
	}
	if old == "latest" {
		return v
	}
	return v + "-" + old
}

// containerNameRe is a Docker container name.
var containerNameRe = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9_.-]*$`)

// ValidContainerName reports whether s is a Docker container name.
func ValidContainerName(s string) bool { return containerNameRe.MatchString(s) }

// CaddyVersionSteps moves a Caddy that runs from the official image to
// release v: the tag in its compose file, the image pulled, the service up
// again. The container is the one named, else the one on :443. When the new
// one doesn't keep running or doesn't say that release, the old tag comes back.
func CaddyVersionSteps(cfg config.Config, v, container string) ([]Step, *Context) {
	return []Step{{
		Name: "Caddy " + v,
		Run: func(c *Context) error {
			if system.DryRun {
				return nil
			}
			name := container
			if name == "" {
				out, _ := system.Output("docker", "ps", "--filter", "publish=443", "--format", "{{.Names}}")
				names := strings.Fields(out)
				if len(names) != 1 {
					return errors.New("no single container answers on :443: name the Caddy container")
				}
				name = names[0]
			}
			svc, err := composeServiceOf(name)
			if err != nil {
				return err
			}
			m := caddyImageRe.FindStringSubmatch(svc.image)
			if m == nil {
				return fmt.Errorf("%s runs %s, not the official Caddy image: change it where that image is built", name, svc.image)
			}
			newImage := strings.TrimSuffix(svc.image, m[1]) + caddyTag(m[1], v)
			if newImage == svc.image {
				return fmt.Errorf("%s already runs %s", name, newImage)
			}
			old, err := os.ReadFile(svc.file)
			if err != nil {
				return err
			}
			changed, err := setServiceImage(string(old), svc.service, svc.image, newImage)
			if err != nil {
				return fmt.Errorf("%s: %w", svc.file, err)
			}
			info, err := os.Stat(svc.file)
			if err != nil {
				return err
			}
			if err := system.WriteFile(svc.file, changed, info.Mode().Perm()); err != nil {
				return err
			}
			if err := svc.up(true); err != nil {
				return restoreCaddy(svc, string(old), info.Mode().Perm(), err)
			}
			if err := caddyRuns(svc, v); err != nil {
				_, _ = system.Run("docker", "logs", "--tail", "40", name) // for the log
				return restoreCaddy(svc, string(old), info.Mode().Perm(), err)
			}
			c.Result = map[string]any{"container": name, "from": svc.image, "to": newImage}
			if cfg.CaddyRepo != "" && strings.HasPrefix(svc.file, cfg.HomeDir()+"/") {
				c.Notes = append(c.Notes, "This Caddy came from a package or a repository: set "+newImage+" there too, or the next install brings "+svc.image+" back")
			}
			return nil
		},
	}}, &Context{Cfg: cfg}
}

// restoreCaddy puts the old compose file back and the old Caddy up again.
func restoreCaddy(svc composeService, old string, mode os.FileMode, cause error) error {
	if err := system.WriteFile(svc.file, old, mode); err != nil {
		return fmt.Errorf("%w; the old compose file couldn't be put back either: %v", cause, err)
	}
	if err := svc.up(false); err != nil {
		return fmt.Errorf("%w; the old Caddy didn't come back up either: %v", cause, err)
	}
	return fmt.Errorf("%w: the old Caddy is back", cause)
}

// composeService is the compose service a container was made from.
type composeService struct {
	project, dir, file, service, image, owner string
	files                                     []string
}

// composeServiceOf reads where a container came from, by compose's labels.
func composeServiceOf(container string) (composeService, error) {
	if !ValidContainerName(container) {
		return composeService{}, errors.New("container: a container name")
	}
	out, err := system.Output("docker", "inspect", "--format",
		`{{index .Config.Labels "com.docker.compose.project"}}|{{index .Config.Labels "com.docker.compose.project.working_dir"}}|{{index .Config.Labels "com.docker.compose.project.config_files"}}|{{index .Config.Labels "com.docker.compose.service"}}|{{.Config.Image}}`, container)
	if err != nil {
		return composeService{}, fmt.Errorf("no container %s", container)
	}
	parts := strings.Split(out, "|")
	if len(parts) != 5 || parts[0] == "" || parts[1] == "" || parts[2] == "" || parts[3] == "" {
		return composeService{}, fmt.Errorf("%s wasn't started by docker compose: forge changes images in compose files only", container)
	}
	svc := composeService{project: parts[0], dir: parts[1], service: parts[3], image: parts[4], files: strings.Split(parts[2], ",")}
	for _, f := range svc.files {
		data, err := os.ReadFile(f)
		if err != nil {
			return composeService{}, fmt.Errorf("its compose file %s: %w", f, err)
		}
		if _, err := setServiceImage(string(data), svc.service, svc.image, svc.image); err == nil {
			svc.file = f
		}
	}
	if svc.file == "" {
		return composeService{}, fmt.Errorf("no compose file of %s sets image: %s for %s", container, svc.image, svc.service)
	}
	svc.owner = fileOwner(svc.file)
	return svc, nil
}

// up pulls (when asked) and starts the service again, as the compose file's owner.
func (s composeService) up(pull bool) error {
	base := []string{"docker", "compose", "-p", s.project, "--project-directory", s.dir}
	for _, f := range s.files {
		base = append(base, "-f", f)
	}
	if s.owner != "" && s.owner != "root" {
		base = append([]string{"runuser", "-u", s.owner, "--"}, base...)
	}
	if pull {
		if _, err := system.Run(base[0], append(base[1:], "pull", s.service)...); err != nil {
			return fmt.Errorf("the image didn't come: %w", err)
		}
	}
	_, err := system.Run(base[0], append(base[1:], "up", "-d", s.service)...)
	return err
}

// caddyRuns waits for the service's container to keep running and say release v.
func caddyRuns(s composeService, v string) error {
	var last string
	for range 6 {
		time.Sleep(5 * time.Second)
		id, _ := system.Output("docker", "ps", "-q", "--filter", "label=com.docker.compose.project="+s.project, "--filter", "label=com.docker.compose.service="+s.service)
		if id == "" || strings.Contains(id, "\n") {
			last = "its container isn't running"
			continue
		}
		state, _ := system.Output("docker", "inspect", "--format", "{{.State.Running}} {{.State.Restarting}}", id)
		if state != "true false" {
			last = "its container keeps restarting"
			continue
		}
		out, _ := system.Output("docker", "exec", id, "caddy", "version")
		if strings.HasPrefix(out, "v"+v) {
			return nil
		}
		last = "it says " + firstWord(out) + ", not v" + v
	}
	return errors.New("the new Caddy didn't settle: " + last)
}

func firstWord(s string) string {
	if f := strings.Fields(s); len(f) > 0 {
		return f[0]
	}
	return "nothing"
}

// serviceImageRe is an `image:` line, its indent and value.
var serviceImageRe = regexp.MustCompile(`^(\s+)image:\s*["']?([^"'\s#]+)["']?(\s*(#.*)?)$`)

// setServiceImage swaps image old for image new on service's own image line,
// leaving the rest of the file as it was. It refuses when the service or its
// image line isn't where it's expected.
func setServiceImage(yaml, service, old, image string) (string, error) {
	lines := strings.Split(yaml, "\n")
	inServices, inService, serviceIndent, childIndent := false, false, -1, -1
	for i, line := range lines {
		trimmed := strings.TrimSpace(line)
		if trimmed == "" || strings.HasPrefix(trimmed, "#") {
			continue
		}
		indent := len(line) - len(strings.TrimLeft(line, " "))
		if indent == 0 {
			inServices, inService = strings.HasPrefix(trimmed, "services:"), false
			continue
		}
		if !inServices {
			continue
		}
		if serviceIndent < 0 {
			serviceIndent = indent
		}
		if indent <= serviceIndent {
			key := strings.Trim(strings.TrimSuffix(trimmed, ":"), `"'`)
			inService, childIndent = indent == serviceIndent && key == service, -1
			continue
		}
		if inService {
			if childIndent < 0 {
				childIndent = indent
			}
			if m := serviceImageRe.FindStringSubmatch(line); m != nil && len(m[1]) == childIndent {
				if m[2] != old {
					return "", fmt.Errorf("%s has image %s, not %s", service, m[2], old)
				}
				lines[i] = m[1] + "image: " + image + m[3]
				return strings.Join(lines, "\n"), nil
			}
		}
	}
	return "", fmt.Errorf("no image line for the service %s", service)
}

// fileOwner is the name of the user that owns path, empty when unknown or
// when forge can't act as another user anyway (not root).
func fileOwner(path string) string {
	if os.Geteuid() != 0 {
		return ""
	}
	out, err := system.Output("stat", "-c", "%U", filepath.Clean(path))
	if err != nil || out == "UNKNOWN" {
		return ""
	}
	return out
}
