package discover

import (
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"time"
)

type Service struct{ Name, Status, Path string }

func Installed(name string) string {
	for _, dir := range []string{"/usr/sbin", "/usr/bin", "/sbin", "/bin", "/usr/local/sbin", "/usr/local/bin"} {
		path := filepath.Join(dir, name)
		if fileInfo, err := os.Stat(path); err == nil && fileInfo.Mode().IsRegular() && fileInfo.Mode().Perm()&0111 != 0 {
			return path
		}
	}
	return ""
}

func Environment() []Service {
	pid, _ := os.ReadFile("/proc/1/comm")
	init := strings.TrimSpace(string(pid))
	if init == "" {
		init = "unknown"
	}
	osrel, _ := os.ReadFile("/proc/sys/kernel/osrelease")
	procver, _ := os.ReadFile("/proc/version")
	kind := "Linux. Hosting environment not identified."
	if strings.Contains(strings.ToLower(string(osrel)+string(procver)), "microsoft") || os.Getenv("WSL_DISTRO_NAME") != "" {
		kind = "WSL"
	} else if _, err := os.Stat("/.dockerenv"); err == nil {
		kind = "Docker-compatible container"
	} else if _, err := os.Stat("/run/.containerenv"); err == nil {
		kind = "Container"
	}
	manager := "systemd is not running as the system service manager."
	if init == "systemd" {
		manager = "systemd is the system service manager. Horatius could not check its connection."
		if systemctlPath := Installed("systemctl"); systemctlPath != "" {
			ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
			out, err := exec.CommandContext(ctx, systemctlPath, "show", "--property=SystemState", "--value").Output()
			cancel()
			if err == nil && strings.TrimSpace(string(out)) != "" {
				manager = "systemd is available. System state: " + strings.TrimSpace(string(out)) + "."
			}
		}
	}
	if kind == "Linux. Hosting environment not identified." {
		if detectPath := Installed("systemd-detect-virt"); detectPath != "" {
			ctx, cancel := context.WithTimeout(context.Background(), time.Second)
			out, err := exec.CommandContext(ctx, detectPath).Output()
			cancel()
			if err == nil && strings.TrimSpace(string(out)) != "" {
				kind = "Virtual environment: " + strings.TrimSpace(string(out)) + "."
			} else if strings.TrimSpace(string(out)) == "none" {
				kind = "Linux. No virtual environment was detected."
			}
		}
	}
	return []Service{{"OS", runtime.GOOS + "/" + runtime.GOARCH, ""}, {"Environment", kind, ""}, {"PID 1", init, ""}, {"Service manager", manager, ""}}
}

func Scan() []Service {
	out := Environment()
	for _, name := range []string{"nft", "iptables", "firewall-cmd", "nginx", "apache2", "httpd", "sshd", "fail2ban-client", "docker", "podman"} {
		path := Installed(name)
		status := "Not detected"
		if path != "" {
			status = "Installed. Horatius has not checked whether it is running."
			switch name {
			case "iptables", "firewall-cmd":
				status = "Installed. Horatius uses nftables instead."
			case "nft":
				status = "Installed. Firewall policy check pending."
			case "podman":
				status = "Installed. Container activity was not checked."
			default:
				if unit := map[string]string{"nginx": "nginx.service", "apache2": "apache2.service", "httpd": "httpd.service", "sshd": "ssh.service", "fail2ban-client": "fail2ban.service", "docker": "docker.service"}[name]; unit != "" && out[2].Status == "systemd" {
					status = unitState(unit)
				}
			}
		}
		label := name
		if name == "nft" {
			label = "nftables"
		}
		out = append(out, Service{label, status, path})
	}
	return out
}

func FirstLog(paths ...string) string {
	for _, path := range paths {
		if fileInfo, err := os.Stat(path); err == nil && fileInfo.Mode().IsRegular() {
			return path
		}
	}
	return ""
}

func unitState(unit string) string {
	systemctlPath := Installed("systemctl")
	if systemctlPath == "" {
		return "Installed. Service activity was not checked."
	}
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	raw, err := exec.CommandContext(ctx, systemctlPath, "show", "--property=LoadState,ActiveState", "--", unit).Output()
	if err != nil {
		return "Installed. Horatius could not check the service."
	}
	fields := map[string]string{}
	for _, line := range strings.Split(string(raw), "\n") {
		key, value, ok := strings.Cut(line, "=")
		if ok {
			fields[key] = value
		}
	}
	if fields["LoadState"] != "loaded" {
		return "Installed. The expected service was not found."
	}
	switch fields["ActiveState"] {
	case "active":
		return "Installed. The system service is active."
	case "inactive":
		return "Installed. The system service is inactive."
	case "failed":
		return "Installed. The system service failed."
	default:
		return "Installed. Service state: " + fields["ActiveState"] + "."
	}
}
