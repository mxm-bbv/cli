package steps

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"github.com/mxm-bbv/cli/internal/config"
	"github.com/mxm-bbv/cli/internal/system"
)

// Seams: the host's package database, boot mode and disks.
var (
	// dpkgStatusFormat lists "<status> <package>" for every package dpkg knows.
	dpkgStatusFormat = "${db:Status-Abbrev} ${Package}\n"
	efiPath          = "/sys/firmware/efi"
	diskByIDDir      = "/dev/disk/by-id"

	dpkgList      = func() (string, error) { return system.Output("dpkg-query", "-W", "-f="+dpkgStatusFormat) }
	debconfShow   = func(pkg string) (string, error) { return system.Output("debconf-show", pkg) }
	findmntSource = func(mount string) (string, error) { return system.Output("findmnt", "-no", "SOURCE", mount) }
	lsblkParent   = func(dev string) (string, error) { return system.Output("lsblk", "-no", "PKNAME", dev) }
	lsblkType     = func(dev string) (string, error) { return system.Output("lsblk", "-dno", "TYPE", dev) }
	deviceExists  = func(dev string) bool { _, err := os.Stat(dev); return err == nil }
)

// halfInstalled parses dpkg-query output into the packages that are neither
// installed (ii), removed with config left (rc) nor unknown (un).
func halfInstalled(out string) []string {
	var pkgs []string
	for _, line := range strings.Split(out, "\n") {
		f := strings.Fields(line)
		if len(f) != 2 || len(f[0]) < 2 {
			continue
		}
		switch f[0] {
		case "ii", "rc", "un", "pn", "hi":
			continue
		}
		// The first letter is what was asked for, the second the state: "ii" is
		// fine, and a package that is wanted gone and is gone is too.
		if f[0][1] == 'n' || f[0][1] == 'c' {
			continue
		}
		pkgs = append(pkgs, f[1])
	}
	return pkgs
}

func listHalfInstalled() ([]string, error) {
	out, err := dpkgList()
	if err != nil {
		return nil, fmt.Errorf("dpkg-query: %w", err)
	}
	return halfInstalled(out), nil
}

// evalLink resolves a device path (a seam: tests have no /dev/vda).
var evalLink = filepath.EvalSymlinks

// bootDisk is the one whole disk holding /boot (or / when it isn't separate),
// as a stable /dev/disk/by-id link when there is one.
func bootDisk() (string, error) {
	var parents []string
	for _, mount := range []string{"/boot", "/"} {
		src, err := findmntSource(mount)
		src = strings.TrimSpace(src)
		if err != nil || !strings.HasPrefix(src, "/dev/") {
			continue
		}
		out, err := lsblkParent(src)
		if err != nil {
			continue
		}
		parents = append(parents, strings.Fields(out)...)
		if len(parents) > 0 {
			break
		}
	}
	// Dedupe: a mapping over several disks lists each once.
	seen := map[string]bool{}
	var disks []string
	for _, p := range parents {
		if !seen[p] {
			seen[p] = true
			disks = append(disks, p)
		}
	}
	if len(disks) != 1 {
		return "", fmt.Errorf("can't tell which disk holds /boot (found %d): choose it yourself with dpkg-reconfigure grub-pc", len(disks))
	}
	d := disks[0]
	if strings.HasPrefix(d, "sr") || strings.HasPrefix(d, "loop") || strings.HasPrefix(d, "fd") || strings.ContainsAny(d, "/ ") {
		return "", fmt.Errorf("/boot is on %q, which isn't a disk grub can be put on", d)
	}
	dev := "/dev/" + d
	// On LVM or RAID the parent of /boot's device is a partition or an array,
	// not a disk: grub must never be written there.
	if kind, err := lsblkType(dev); err != nil || strings.TrimSpace(kind) != "disk" {
		return "", fmt.Errorf("/boot sits on %s, which isn't a whole disk (LVM or RAID?): choose it yourself with dpkg-reconfigure grub-pc", dev)
	}
	if id := byIDLink(dev); id != "" {
		return id, nil
	}
	return dev, nil
}

// byIDLink is the shortest whole-disk /dev/disk/by-id link that points at dev
// (not a -partN one), or "".
func byIDLink(dev string) string {
	entries, err := os.ReadDir(diskByIDDir)
	if err != nil {
		return ""
	}
	want, err := evalLink(dev)
	if err != nil {
		want = dev
	}
	best := ""
	for _, e := range entries {
		name := e.Name()
		if strings.Contains(name, "-part") || strings.HasPrefix(name, "wwn-") || strings.HasPrefix(name, "nvme-eui.") {
			continue
		}
		link := filepath.Join(diskByIDDir, name)
		got, err := evalLink(link)
		if err != nil || got != want {
			continue
		}
		if best == "" || len(link) < len(best) {
			best = link
		}
	}
	return best
}

// grubNeedsDisk: grub-pc is half-installed, the machine boots BIOS and debconf
// has no disk chosen for it (dpkg --configure would stop to ask).
func grubNeedsDisk(pkgs []string) bool {
	has := false
	for _, p := range pkgs {
		if p == "grub-pc" {
			has = true
		}
	}
	if !has || system.FileExists(efiPath) {
		return false
	}
	out, err := debconfShow("grub-pc")
	if err != nil {
		return false
	}
	for _, line := range strings.Split(out, "\n") {
		if i := strings.Index(line, "grub-pc/install_devices:"); i >= 0 {
			return !anyDeviceExists(strings.TrimSpace(line[i+len("grub-pc/install_devices:"):]))
		}
	}
	return false
}

// anyDeviceExists tells whether a debconf multiselect of devices ("a, b") still
// names a device on this machine. One moved to other hardware keeps the old
// one (a /dev/disk/by-id link of the old controller), and grub-install then
// refuses: that counts as no disk chosen.
func anyDeviceExists(list string) bool {
	for _, dev := range strings.Split(list, ",") {
		if dev = strings.TrimSpace(dev); dev != "" && deviceExists(dev) {
			return true
		}
	}
	return false
}

// RepairPackagesSteps finishes what apt left half-installed.
func RepairPackagesSteps(cfg config.Config) ([]Step, *Context) {
	var pending []string
	return []Step{
		{
			Name: "Half-installed packages listed",
			Run: func(c *Context) error {
				var err error
				pending, err = listHalfInstalled()
				if err != nil {
					return err
				}
				if len(pending) == 0 {
					c.Notes = append(c.Notes, "No package is half-installed: nothing to finish")
				}
				return nil
			},
		},
		{
			Name: "Boot disk chosen for GRUB",
			Skip: func(*Context) bool { return len(pending) == 0 || !grubNeedsDisk(pending) },
			Run: func(c *Context) error {
				dev, err := bootDisk()
				if err != nil {
					return err
				}
				if err := system.RunInput("grub-pc grub-pc/install_devices multiselect "+dev+"\n", "debconf-set-selections"); err != nil {
					return err
				}
				c.Notes = append(c.Notes, "GRUB had no boot disk chosen, or one this machine no longer has: it goes on "+dev+", the disk that holds /boot")
				return nil
			},
		},
		{
			Name: "Packages configured",
			Skip: func(*Context) bool { return len(pending) == 0 },
			Run: func(*Context) error {
				if _, err := system.RunEnv([]string{"DEBIAN_FRONTEND=noninteractive"}, "dpkg", "--configure", "-a"); err != nil {
					return err
				}
				_, err := aptGet("-f", "install", "-y")
				return err
			},
		},
		{
			Name: "Nothing left half-installed",
			Skip: func(*Context) bool { return len(pending) == 0 || system.DryRun },
			Run: func(c *Context) error {
				left, err := listHalfInstalled()
				if err != nil {
					return err
				}
				if len(left) > 0 {
					return errors.New("still half-installed: " + strings.Join(left, ", "))
				}
				c.Notes = append(c.Notes, "Finished: "+strings.Join(pending, ", "))
				return nil
			},
		},
	}, &Context{Cfg: cfg}
}
