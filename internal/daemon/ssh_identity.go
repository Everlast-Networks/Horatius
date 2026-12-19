package daemon

import (
	"bufio"
	"context"
	"fmt"
	"os/exec"
	"time"

	"en-horatius/internal/config"
	"en-horatius/internal/detect"
)

func sshDeclarations(ctx context.Context, cfg config.Config, out chan<- detect.Observation, report func(string)) {
	for ctx.Err() == nil {
		cmd := exec.CommandContext(ctx, "/usr/bin/journalctl", "--system", "--boot", "--follow", "--lines=0", "--output=json", "--no-pager", "--output-fields=_PID,_UID,_EXE,_SYSTEMD_UNIT,MESSAGE", "_UID=0", "_EXE=/usr/sbin/sshd", "_EXE=/usr/lib/openssh/sshd-session")
		pipe, err := cmd.StdoutPipe()
		if err == nil {
			err = cmd.Start()
		}
		if err == nil {
			report("Waiting for paired OpenSSH peer and software records. Default SSH logs may omit software.")
			declarations := detect.NewSSHDeclarations(cfg.SSHPorts, cfg.Detection.Identity.Products)
			scan := bufio.NewScanner(pipe)
			scan.Buffer(make([]byte, 4096), 65536)
			for scan.Scan() {
				pairs, drop := declarations.Pairs, declarations.Dropped
				ob, ok := declarations.Observe(scan.Bytes(), time.Now())
				if declarations.Dropped != drop && declarations.Dropped == 1 {
					report("SSH peer capacity reached. Some declarations may be missed.")
				}
				if declarations.Pairs != pairs && (declarations.Pairs == 1 || declarations.Pairs%100 == 0) {
					report(fmt.Sprintf("OpenSSH client software observed. Paired connections %d or more. Dropped peers %d.", declarations.Pairs, declarations.Dropped))
				}
				if ok {
					select {
					case out <- ob:
					case <-ctx.Done():
						_ = cmd.Wait()
						return
					}
				}
			}
			if scan.Err() != nil {
				_ = cmd.Process.Kill()
			}
			_ = cmd.Wait()
		}
		if ctx.Err() != nil {
			return
		}
		report("The OpenSSH journal reader stopped. Check local journal access. Retrying in 10 seconds.")
		select {
		case <-ctx.Done():
			return
		case <-time.After(10 * time.Second):
		}
	}
}
