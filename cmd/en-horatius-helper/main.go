package main

import (
	"bufio"
	"context"
	"en-horatius/internal/config"
	"en-horatius/internal/firewall"
	"en-horatius/internal/helper"
	"encoding/json"
	"fmt"
	"io"
	"log"
	"net"
	"os"
	"os/user"
	"strconv"
	"syscall"
	"time"
)

const configPath = "/etc/en-horatius/en-horatius.conf"

func trustedConfig() (config.Config, error) {
	fd, openErr := syscall.Open(configPath, syscall.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK|syscall.O_CLOEXEC, 0)
	if openErr != nil {
		return config.Config{}, openErr
	}
	file := os.NewFile(uintptr(fd), configPath)
	defer file.Close()
	st, openErr := file.Stat()
	if openErr != nil {
		return config.Config{}, openErr
	}
	if !st.Mode().IsRegular() || st.Mode().Perm()&0022 != 0 || st.Sys().(*syscall.Stat_t).Uid != 0 {
		return config.Config{}, fmt.Errorf("firewall config must be root-owned, regular and not group/world writable")
	}
	cfg, err := config.Parse(bufio.NewScanner(io.LimitReader(file, 1024*1024)))
	if err == nil && cfg.TrustDatabase != "" {
		cfg.ApprovedAI, err = config.ReadTrust(cfg.TrustDatabase)
	}
	return cfg, err
}

func main() {
	syscall.Umask(0077)
	if os.Getenv("LISTEN_PID") != strconv.Itoa(os.Getpid()) || os.Getenv("LISTEN_FDS") != "1" {
		log.Fatal("systemd socket activation required")
	}
	account, err := user.Lookup("en-horatius")
	if err != nil {
		log.Fatal(err)
	}
	uid, err := strconv.ParseUint(account.Uid, 10, 32)
	if err != nil {
		log.Fatal(err)
	}
	path, err := firewall.NativePath()
	if err != nil {
		log.Fatal(err)
	}
	backend := firewall.Backend{Path: path}
	file := os.NewFile(3, "systemd-socket")
	listener, err := net.FileListener(file)
	file.Close()
	if err != nil {
		log.Fatal(err)
	}
	defer listener.Close()
	ul, ok := listener.(*net.UnixListener)
	if !ok {
		log.Fatal("expected Unix socket")
	}
	for {
		connection, err := ul.AcceptUnix()
		if err != nil {
			log.Fatal(err)
		}
		func() {
			defer connection.Close()
			_ = connection.SetDeadline(time.Now().Add(45 * time.Second))
			peer, requestErr := helper.PeerUID(connection)
			if requestErr != nil || peer != uint32(uid) && peer != 0 {
				return
			}
			var request helper.Request
			decoder := json.NewDecoder(io.LimitReader(connection, helper.MaxRequest))
			decoder.DisallowUnknownFields()
			if requestErr = decoder.Decode(&request); requestErr != nil {
				return
			}
			ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
			defer cancel()
			response := helper.Response{}
			switch request.Operation {
			case "owned":
				response.Exists, requestErr = backend.Owned(ctx)
			case "digest":
				response.Digest, requestErr = backend.Digest(ctx)
			case "apply", "observe":
				var cfg config.Config
				cfg, requestErr = trustedConfig()
				if requestErr == nil {
					if (request.Operation == "apply") != cfg.Enforce {
						requestErr = fmt.Errorf("Profile mismatch. Restart after the configuration change.")
					} else if cfg.Enforce {
						if len(cfg.Protected) == 0 {
							requestErr = fmt.Errorf("explicit management exceptions required for development alpha")
						} else if requestErr = backend.CheckExisting(ctx, cfg.ApproveFirewall); requestErr == nil {
							if _, err := os.Stat("/usr/bin/firewall-cmd"); err == nil {
								requestErr = fmt.Errorf("firewalld compatibility not implemented")
							} else if requestErr = helper.Baseline(ctx, "/var/lib/en-horatius-firewall", path); requestErr == nil {
								var policy firewall.Policy
								policy, requestErr = helper.Validate(request.Policy, cfg, time.Now())
								if requestErr == nil {
									requestErr = backend.Apply(ctx, policy, true)
								}
							}
						}
					} else {
						requestErr = backend.Apply(ctx, firewall.Policy{}, false)
					}
				}
			default:
				requestErr = fmt.Errorf("unsupported operation")
			}
			if requestErr != nil {
				response.Error = requestErr.Error()
				if len(response.Error) > 4096 {
					response.Error = response.Error[:4096]
				}
			}
			_ = json.NewEncoder(connection).Encode(response)
		}()
	}
}
