package main

import (
	"bufio"
	"fmt"
	"math"
	"os"
	"sort"
	"strconv"
	"strings"
)

// ProcInfo describes a candidate target process.
type ProcInfo struct {
	PID        int     `json:"pid"`
	Name       string  `json:"name"`
	Cmd        string  `json:"cmd"`
	MemPercent float64 `json:"memPercent"`
	RSSMB      float64 `json:"rssMB"`
	IsGame     bool    `json:"isGame"`

	rssKB  uint64
	hidden bool
}

// Exact process names (lowercased) that are never interesting targets.
var systemNames = map[string]bool{
	"bash": true, "sh": true, "zsh": true, "fish": true, "dash": true, "login": true, "agetty": true,
	"sudo": true, "su": true, "scanmem": true, "stdbuf": true, "deckmem": true, "ps": true, "top": true,
	"htop": true, "less": true, "vim": true, "nano": true, "sleep": true, "timeout": true, "tmux": true,
	"screen": true, "sshd": true, "ssh-agent": true, "gpg-agent": true, "cron": true, "crond": true,
	"polkitd": true, "udisksd": true, "upowerd": true, "rtkit-daemon": true, "avahi-daemon": true,
	"networkmanager": true, "iwd": true, "wpa_supplicant": true, "bluetoothd": true, "dhcpcd": true,
	"wireplumber": true, "pulseaudio": true, "xwayland": true, "xbindkeys": true, "steam": true,
	"steamwebhelper": true, "reaper": true, "pv-bwrap": true, "bwrap": true, "wineserver": true,
	"mangoapp": true, "powerbuttond": true, "inputplumber": true, "hhd": true, "kdeconnectd": true,
	"dconf-service": true, "ksmserver": true, "krunner": true, "dolphin": true, "konsole": true,
	"python3": true, "python": true, "fwupd": true, "colord": true, "cupsd": true, "accounts-daemon": true,
	"gamemoded": true, "zenity": true, "lsfg": true, "ibus-daemon": true, "fcitx5": true, "xdg-desktop-portal": true,
	"steam-runtime-launcher-service": true, "srt-logger": true, "socat": true,
}

// Name prefixes (lowercased) of system daemons/desktop components.
var systemPrefixes = []string{
	"systemd", "dbus", "sddm", "kwin", "plasma", "kded", "kactivity", "kglobal", "pipewire", "polkit",
	"xdg-", "at-spi", "gvfs", "gamescope", "steam-runtime", "pressure-vessel", "srt-", "jupiter-",
	"steamos-", "baloo", "kio", "org_kde", "ibus", "evolution", "gnome-", "gsd-", "tracker-",
}

// Wine/Proton helper executables that are not the game itself.
var wineHelpers = map[string]bool{
	"winedevice.exe": true, "services.exe": true, "explorer.exe": true, "plugplay.exe": true,
	"svchost.exe": true, "rpcss.exe": true, "tabtip.exe": true, "conhost.exe": true, "start.exe": true,
	"steam.exe": true, "rundll32.exe": true, "winemenubuilder.exe": true, "wineboot.exe": true,
	"wine64-preloader": true, "wine-preloader": true, "crashpad_handler.exe": true, "unitycrashhandler64.exe": true,
	"unitycrashhandler32.exe": true, "crashreportclient.exe": true, "easyanticheat.exe": true, "msiexec.exe": true,
	"cmd.exe": true, "regedit.exe": true, "iexplore.exe": true, "wmplayer.exe": true, "winecfg.exe": true,
	"mscorsvw.exe": true, "ngen.exe": true,
}

// Command-line fragments that identify Steam/Proton launch tooling.
var launcherMarkers = []string{
	"steamapps/common/proton", "steamapps/common/steamlinuxruntime", "steamapps/common/steamworks shared",
	"pressure-vessel", "/reaper", "steam-launch-wrapper", "_v2-entry-point", "/ubuntu12_32/", "/ubuntu12_64/",
}

func readTrim(path string) string {
	b, err := os.ReadFile(path)
	if err != nil {
		return ""
	}
	return strings.TrimSpace(string(b))
}

func pidExists(pid int) bool {
	_, err := os.Stat(fmt.Sprintf("/proc/%d", pid))
	return err == nil
}

func readMemTotalKB() uint64 {
	f, err := os.Open("/proc/meminfo")
	if err != nil {
		return 0
	}
	defer f.Close()
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		if f := strings.Fields(sc.Text()); len(f) >= 2 && f[0] == "MemTotal:" {
			v, _ := strconv.ParseUint(f[1], 10, 64)
			return v
		}
	}
	return 0
}

func readArgs(pid int) []string {
	raw, err := os.ReadFile(fmt.Sprintf("/proc/%d/cmdline", pid))
	if err != nil || len(raw) == 0 {
		return nil
	}
	return strings.Split(strings.TrimRight(string(raw), "\x00"), "\x00")
}

func baseName(p string) string {
	if i := strings.LastIndexAny(p, `/\`); i >= 0 {
		return p[i+1:]
	}
	return p
}

// displayName prefers the Windows .exe name for Wine processes (whose comm is
// truncated to 15 chars), falling back to comm.
func displayName(comm string, args []string) string {
	if len(args) > 0 {
		b := baseName(args[0])
		if strings.HasSuffix(strings.ToLower(b), ".exe") {
			return b
		}
		if comm == "" {
			return b
		}
	}
	return comm
}

// processName returns a human-friendly name for pid ("" if unknown).
func processName(pid int) string {
	return displayName(readTrim(fmt.Sprintf("/proc/%d/comm", pid)), readArgs(pid))
}

func isSystemName(n string) bool {
	if systemNames[n] {
		return true
	}
	for _, p := range systemPrefixes {
		if strings.HasPrefix(n, p) {
			return true
		}
	}
	return false
}

func classify(name, comm, cmd string) (isGame, hidden bool) {
	ln, lc, lcmd := strings.ToLower(name), strings.ToLower(comm), strings.ToLower(cmd)
	if wineHelpers[ln] || wineHelpers[lc] {
		return false, true
	}
	isExe := strings.HasSuffix(ln, ".exe")
	if !isExe && (isSystemName(ln) || isSystemName(lc)) {
		return false, true
	}
	if isExe {
		return true, false
	}
	if strings.Contains(lcmd, "steamapps/common/") {
		for _, m := range launcherMarkers {
			if strings.Contains(lcmd, m) {
				return false, true
			}
		}
		return true, false
	}
	return false, false
}

// isGamePID reports whether pid exists and is classified as a game process.
func isGamePID(pid int) bool {
	args := readArgs(pid)
	if len(args) == 0 {
		return false
	}
	comm := readTrim(fmt.Sprintf("/proc/%d/comm", pid))
	name := displayName(comm, args)
	isGame, _ := classify(name, comm, strings.Join(args, " "))
	return isGame
}

// listProcesses enumerates /proc and returns only likely game processes,
// sorted by resident memory descending (capped at 80).
func listProcesses() ([]ProcInfo, error) {
	entries, err := os.ReadDir("/proc")
	if err != nil {
		return nil, fmt.Errorf("read /proc: %w", err)
	}
	memTotalKB := readMemTotalKB()
	pageKB := uint64(os.Getpagesize() / 1024)
	self := os.Getpid()

	out := []ProcInfo{}
	for _, e := range entries {
		pid, err := strconv.Atoi(e.Name())
		if err != nil || pid == self {
			continue
		}
		args := readArgs(pid)
		if len(args) == 0 {
			continue // kernel thread or zombie
		}
		comm := readTrim(fmt.Sprintf("/proc/%d/comm", pid))
		name := displayName(comm, args)
		cmd := strings.Join(args, " ")
		isGame, hidden := classify(name, comm, cmd)
		if !isGame || hidden {
			continue
		}
		var rssKB uint64
		if f := strings.Fields(readTrim(fmt.Sprintf("/proc/%d/statm", pid))); len(f) >= 2 {
			pages, _ := strconv.ParseUint(f[1], 10, 64)
			rssKB = pages * pageKB
		}
		p := ProcInfo{PID: pid, Name: name, Cmd: cmd, IsGame: isGame, rssKB: rssKB, hidden: hidden}
		p.RSSMB = math.Round(float64(rssKB)/1024*10) / 10
		if memTotalKB > 0 {
			p.MemPercent = math.Round(float64(rssKB)*1000/float64(memTotalKB)) / 10
		}
		if len(p.Cmd) > 300 {
			p.Cmd = p.Cmd[:300] + "…"
		}
		out = append(out, p)
	}
	sort.SliceStable(out, func(i, j int) bool {
		return out[i].rssKB > out[j].rssKB
	})
	if len(out) > 80 {
		out = out[:80]
	}
	return out, nil
}
