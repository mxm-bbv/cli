package steps

import (
	"errors"
	"strings"

	"github.com/mxm-bbv/cli/internal/config"
	"github.com/mxm-bbv/cli/internal/system"
)

// tailscaleState is what tailscaled keeps: the node key among it.
var tailscaleState = "/var/lib/tailscale"

// RemoveTailscaleSteps takes Tailscale off the server, for a box reached over
// the internet instead (deploy.me's own agent): the node leaves the tailnet,
// the package goes with what it kept, then its apt source and the firewall's
// trust in tailscale0. It refuses while sshd answers only on the tailnet, which
// would leave no way in; `forge ssh public` opens it first.
func RemoveTailscaleSteps(cfg config.Config) ([]Step, *Context, error) {
	if system.CommandExists("tailscale") && !system.DryRun && !SSHOpenToInternet() {
		return nil, nil, errors.New("SSH answers only over Tailscale here: open it to the internet first (ssh, mode public), or this would lock everyone out")
	}
	cfg.InstallTailscale = false
	if cfg.PortainerAccess == config.PortainerTailnet {
		cfg.InstallPortainer = false
	}
	return []Step{
		{
			Name: "Left the tailnet",
			Skip: func(*Context) bool { return !system.CommandExists("tailscale") || !tailscaleUp() },
			Run: func(c *Context) error {
				if _, err := system.Run("tailscale", "logout"); err != nil {
					return err
				}
				c.Notes = append(c.Notes, "Left the tailnet: "+system.Hostname()+" is gone from the Tailscale admin")
				return nil
			},
		},
		{
			Name: "Tailscale removed",
			Skip: func(*Context) bool { return !pkgInstalled("tailscale") && !system.FileExists(tailscaleState) },
			Run: func(*Context) error {
				if pkgInstalled("tailscale") {
					if _, err := aptGet("purge", "-y", "tailscale"); err != nil {
						return err
					}
				}
				return system.RemoveAll(tailscaleState)
			},
		},
		{
			Name: "Its apt source gone",
			Skip: func(*Context) bool { return !system.FileExists(tailscaleList) && !system.FileExists(tailscaleKeyring) },
			Run: func(*Context) error {
				if err := system.RemoveFile(tailscaleList); err != nil {
					return err
				}
				return system.RemoveFile(tailscaleKeyring)
			},
		},
		{
			Name: "tailscale0 no longer trusted in the firewall",
			Skip: func(*Context) bool {
				out, err := system.Output("ufw", "status")
				return err != nil || !strings.Contains(out, "tailscale0")
			},
			Run: func(*Context) error {
				_, err := system.Run("ufw", "delete", "allow", "in", "on", "tailscale0")
				return err
			},
		},
	}, &Context{Cfg: cfg}, nil
}
