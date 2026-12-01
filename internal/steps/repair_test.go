package steps

import (
	"errors"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	"github.com/mxm-bbv/cli/internal/alerts"
	"github.com/mxm-bbv/cli/internal/config"
	"github.com/mxm-bbv/cli/internal/system"
)

func TestHalfInstalled(t *testing.T) {
	out := "ii  bash\nrc  oldpkg\nun  ghost\niF  grub-pc\niU  libfoo\nHF  held-broken\npn  purged\nhi  pinned\nii  curl\n\nweird\n"
	got := halfInstalled(out)
	want := []string{"grub-pc", "libfoo", "held-broken"}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("got %v, want %v", got, want)
	}
}

// fakeHost sets the seams for a BIOS box with grub-pc half-installed on /dev/vda.
type fakeHost struct {
	efi        bool
	mounts     map[string]string // mount point -> source
	parents    map[string]string // partition -> parent disk
	types      map[string]string // device -> lsblk TYPE; unset is "disk"
	debconf    string
	dpkgOut    []string // successive dpkg-query answers
	byID       []string // names of links in by-id, all pointing at /dev/vda
	selectedBy string
}

func useFakeHost(t *testing.T, h *fakeHost) {
	t.Helper()
	dir := t.TempDir()
	prev := [8]any{efiPath, diskByIDDir, dpkgList, debconfShow, findmntSource, lsblkParent, lsblkType, deviceExists}
	prevDry := system.DryRun
	t.Cleanup(func() {
		efiPath, diskByIDDir = prev[0].(string), prev[1].(string)
		dpkgList = prev[2].(func() (string, error))
		debconfShow = prev[3].(func(string) (string, error))
		findmntSource = prev[4].(func(string) (string, error))
		lsblkParent = prev[5].(func(string) (string, error))
		lsblkType = prev[6].(func(string) (string, error))
		deviceExists = prev[7].(func(string) bool)
		system.DryRun = prevDry
		system.CommandLog = nil
	})
	system.DryRun = true
	system.CommandLog = nil

	efiPath = filepath.Join(dir, "efi")
	if h.efi {
		if err := os.MkdirAll(efiPath, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	diskByIDDir = filepath.Join(dir, "by-id")
	if err := os.MkdirAll(diskByIDDir, 0o755); err != nil {
		t.Fatal(err)
	}
	disk := filepath.Join(dir, "vda")
	if err := os.WriteFile(disk, nil, 0o644); err != nil {
		t.Fatal(err)
	}
	prevEval := evalLink
	t.Cleanup(func() { evalLink = prevEval })
	evalLink = func(p string) (string, error) {
		if p == "/dev/vda" {
			return disk, nil
		}
		return filepath.EvalSymlinks(p)
	}
	for _, name := range h.byID {
		if err := os.Symlink(disk, filepath.Join(diskByIDDir, name)); err != nil {
			t.Fatal(err)
		}
	}
	n := 0
	dpkgList = func() (string, error) {
		i := n
		if i >= len(h.dpkgOut) {
			i = len(h.dpkgOut) - 1
		}
		n++
		return h.dpkgOut[i], nil
	}
	debconfShow = func(string) (string, error) { return h.debconf, nil }
	findmntSource = func(m string) (string, error) {
		if s, ok := h.mounts[m]; ok {
			return s, nil
		}
		return "", errors.New("not a mount point")
	}
	lsblkParent = func(dev string) (string, error) { return h.parents[dev], nil }
	// On the fake box /dev/vda and its by-id links exist; nothing else does.
	deviceExists = func(dev string) bool {
		if dev == "/dev/vda" {
			return true
		}
		_, err := os.Stat(filepath.Join(diskByIDDir, filepath.Base(dev)))
		return strings.HasPrefix(dev, "/dev/disk/by-id/") && err == nil
	}
	lsblkType = func(dev string) (string, error) {
		if k, ok := h.types[dev]; ok {
			return k, nil
		}
		return "disk", nil
	}
}

const grubUnset = "* grub-pc/install_devices:\n  grub-pc/timeout: 5\n"

func TestBootDisk(t *testing.T) {
	t.Run("partition to its parent", func(t *testing.T) {
		useFakeHost(t, &fakeHost{mounts: map[string]string{"/": "/dev/vda1"}, parents: map[string]string{"/dev/vda1": "vda"}, dpkgOut: []string{""}})
		got, err := bootDisk()
		if err != nil || got != "/dev/vda" {
			t.Errorf("got %q, %v", got, err)
		}
	})
	t.Run("separate /boot wins over /", func(t *testing.T) {
		useFakeHost(t, &fakeHost{
			mounts:  map[string]string{"/boot": "/dev/vdb1", "/": "/dev/vda1"},
			parents: map[string]string{"/dev/vdb1": "vdb", "/dev/vda1": "vda"}, dpkgOut: []string{""}})
		got, err := bootDisk()
		if err != nil || got != "/dev/vdb" {
			t.Errorf("got %q, %v", got, err)
		}
	})
	t.Run("by-id link preferred, partitions and wwn skipped", func(t *testing.T) {
		useFakeHost(t, &fakeHost{
			mounts: map[string]string{"/": "/dev/vda1"}, parents: map[string]string{"/dev/vda1": "vda"}, dpkgOut: []string{""},
			byID: []string{"wwn-0x5000", "virtio-serial1", "virtio-serial1-part1"}})
		got, err := bootDisk()
		if err != nil || got != filepath.Join(diskByIDDir, "virtio-serial1") {
			t.Errorf("got %q, %v", got, err)
		}
	})
	t.Run("a CD-ROM is never chosen", func(t *testing.T) {
		useFakeHost(t, &fakeHost{mounts: map[string]string{"/": "/dev/sr0"}, parents: map[string]string{"/dev/sr0": "sr0"}, dpkgOut: []string{""}})
		if got, err := bootDisk(); err == nil {
			t.Errorf("chose %q", got)
		}
	})
	t.Run("two disks are ambiguous", func(t *testing.T) {
		useFakeHost(t, &fakeHost{mounts: map[string]string{"/": "/dev/md0"}, parents: map[string]string{"/dev/md0": "sda\nsdb"}, dpkgOut: []string{""}})
		if got, err := bootDisk(); err == nil {
			t.Errorf("chose %q", got)
		}
	})
	t.Run("no parent is refused", func(t *testing.T) {
		useFakeHost(t, &fakeHost{mounts: map[string]string{"/": "/dev/vda"}, parents: map[string]string{}, dpkgOut: []string{""}})
		if _, err := bootDisk(); err == nil {
			t.Error("a bare disk has no parent: refuse")
		}
	})
}

func runAllSteps(t *testing.T, st []Step, ctx *Context) error {
	t.Helper()
	for _, s := range st {
		if s.Skip != nil && s.Skip(ctx) {
			continue
		}
		if err := s.Run(ctx); err != nil {
			return err
		}
	}
	return nil
}

func TestRepairPackagesGrub(t *testing.T) {
	useFakeHost(t, &fakeHost{
		mounts: map[string]string{"/": "/dev/vda1"}, parents: map[string]string{"/dev/vda1": "vda"},
		debconf: grubUnset, dpkgOut: []string{"iF  grub-pc\nii  bash\n", "ii  grub-pc\nii  bash\n"},
	})
	// DryRun skips the final re-list; run it for real to see the check too.
	st, ctx := RepairPackagesSteps(config.Default())
	if err := st[0].Run(ctx); err != nil {
		t.Fatal(err)
	}
	if st[1].Skip(ctx) {
		t.Fatal("grub-pc half-installed on BIOS with no disk: the disk step must run")
	}
	if err := st[1].Run(ctx); err != nil {
		t.Fatal(err)
	}
	if err := st[2].Run(ctx); err != nil {
		t.Fatal(err)
	}
	log := strings.Join(system.CommandLog, "\n")
	for _, want := range []string{"debconf-set-selections  (stdin hidden)", "dpkg --configure -a", "apt-get -o DPkg::Lock::Timeout=300 -f install -y"} {
		if !strings.Contains(log, want) {
			t.Errorf("%q missing from %v", want, system.CommandLog)
		}
	}
	if !strings.Contains(strings.Join(ctx.Notes, "\n"), "/dev/vda") {
		t.Errorf("the chosen disk isn't in the notes: %v", ctx.Notes)
	}
	if strings.Index(log, "debconf-set-selections") > strings.Index(log, "dpkg --configure") {
		t.Error("the disk must be chosen before dpkg configures grub")
	}
	system.DryRun = false
	if err := st[3].Run(ctx); err != nil {
		t.Errorf("everything is ii now: %v", err)
	}
}

func TestRepairPackagesStillBroken(t *testing.T) {
	useFakeHost(t, &fakeHost{dpkgOut: []string{"iF  libfoo\n", "iF  libfoo\niU  libbar\n"}})
	st, ctx := RepairPackagesSteps(config.Default())
	if err := st[0].Run(ctx); err != nil {
		t.Fatal(err)
	}
	system.DryRun = false
	err := st[3].Run(ctx)
	if err == nil || !strings.Contains(err.Error(), "libfoo, libbar") {
		t.Errorf("got %v", err)
	}
}

func TestRepairPackagesNothingToDo(t *testing.T) {
	useFakeHost(t, &fakeHost{dpkgOut: []string{"ii  bash\nrc  old\n"}})
	st, ctx := RepairPackagesSteps(config.Default())
	if err := runAllSteps(t, st, ctx); err != nil {
		t.Fatal(err)
	}
	if len(system.CommandLog) != 0 || len(ctx.Notes) != 1 {
		t.Errorf("nothing was half-installed, yet: %v %v", system.CommandLog, ctx.Notes)
	}
}

func TestRepairPackagesEFIAndChosenDisk(t *testing.T) {
	for name, h := range map[string]*fakeHost{
		"efi":                                {efi: true, debconf: grubUnset, dpkgOut: []string{"iF  grub-pc\n"}},
		"disk chosen":                        {debconf: "* grub-pc/install_devices: /dev/vda\n", dpkgOut: []string{"iF  grub-pc\n"}},
		"one of two chosen disks still here": {debconf: "* grub-pc/install_devices: /dev/disk/by-id/scsi-0QEMU_gone, /dev/vda\n", dpkgOut: []string{"iF  grub-pc\n"}},
		"not grub-pc":                        {debconf: grubUnset, dpkgOut: []string{"iF  libfoo\n"}},
	} {
		useFakeHost(t, h)
		st, ctx := RepairPackagesSteps(config.Default())
		if err := st[0].Run(ctx); err != nil {
			t.Fatal(err)
		}
		if !st[1].Skip(ctx) {
			t.Errorf("%s: the GRUB disk step must be skipped", name)
		}
		if st[2].Skip(ctx) {
			t.Errorf("%s: dpkg --configure must still run", name)
		}
	}
}

func TestTripwireSteps(t *testing.T) {
	prevLoad, prevInst := alertsSettings, tripwireInstalled
	t.Cleanup(func() {
		alertsSettings, tripwireInstalled = prevLoad, prevInst
		system.DryRun = false
		system.CommandLog = nil
	})
	system.DryRun = true

	alertsSettings = func() (alerts.Settings, bool) { return alerts.Settings{}, false }
	if _, _, err := TripwireSteps(config.Default()); err == nil || !strings.Contains(err.Error(), "alerts aren't set up") {
		t.Errorf("no alerts: got %v", err)
	}
	alertsSettings = func() (alerts.Settings, bool) { return alerts.Settings{}, true }
	if _, _, err := TripwireSteps(config.Default()); err == nil {
		t.Error("alerts with nowhere to send to: refuse")
	}

	alertsSettings = func() (alerts.Settings, bool) { return alerts.Settings{Configured: true}, true }
	for _, had := range []bool{false, true} {
		tripwireInstalled = func() bool { return had }
		system.CommandLog = nil
		st, ctx, err := TripwireSteps(config.Default())
		if err != nil {
			t.Fatal(err)
		}
		if len(st) != 1 || st[0].Skip(ctx) {
			t.Fatalf("one step that runs: %d, skip %v", len(st), st[0].Skip != nil && st[0].Skip(ctx))
		}
		if err := st[0].Run(ctx); err != nil {
			t.Fatal(err)
		}
		log := strings.Join(system.CommandLog, "\n")
		if !strings.Contains(log, "forge-tripwire.timer") || !strings.Contains(log, "enable --now forge-tripwire.timer") {
			t.Errorf("had=%v: units not written or timer not enabled: %v", had, system.CommandLog)
		}
		if baseline := strings.Contains(log, "tripwire --baseline"); baseline == had {
			t.Errorf("had=%v: baseline recorded = %v", had, baseline)
		}
		if noted := strings.Contains(strings.Join(ctx.Notes, " "), "already on"); noted != had {
			t.Errorf("had=%v: notes %v", had, ctx.Notes)
		}
	}
}

// On LVM /boot's parent is a partition (the PV), not a disk: grub must not go there.
func TestBootDiskRefusesAPartition(t *testing.T) {
	useFakeHost(t, &fakeHost{
		mounts:  map[string]string{"/": "/dev/mapper/vg-root"},
		parents: map[string]string{"/dev/mapper/vg-root": "vda3"},
		types:   map[string]string{"/dev/vda3": "part"},
		dpkgOut: []string{"ii base\n"},
	})
	if _, err := bootDisk(); err == nil || !strings.Contains(err.Error(), "isn't a whole disk") {
		t.Fatalf("bootDisk() error = %v, want a refusal for a partition", err)
	}
}

// library-1, 2026-12-01: the server moved to other hardware and debconf still
// named the old controller's disk; grub-install refused it. A chosen disk that
// no longer exists counts as none chosen.
func TestGrubNeedsDiskWhenTheChosenOneIsGone(t *testing.T) {
	useFakeHost(t, &fakeHost{
		mounts:  map[string]string{"/": "/dev/vda1"},
		parents: map[string]string{"/dev/vda1": "vda"},
		debconf: "* grub-pc/install_devices: /dev/disk/by-id/scsi-0QEMU_QEMU_HARDDISK_drive-scsi0-0-0-0\n",
		dpkgOut: []string{"iF  grub-pc\n"},
	})
	if !grubNeedsDisk([]string{"grub-pc"}) {
		t.Fatal("grubNeedsDisk() = false, want true for a chosen disk that no longer exists")
	}
}
