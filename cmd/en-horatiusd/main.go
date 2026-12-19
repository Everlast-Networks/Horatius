package main

import (
	"context"
	"en-horatius/internal/config"
	"en-horatius/internal/daemon"
	"flag"
	"log"
	"os"
	"os/signal"
	"syscall"
)

func main() {
	path := flag.String("config", "/etc/en-horatius/en-horatius.conf", "configuration file")
	dry := flag.Bool("dry-run", false, "never modify firewall (still writes configured databases)")
	flag.Parse()
	syscall.Umask(0077)
	if os.Geteuid() == 0 && !*dry {
		log.Fatal("Run the daemon under its dedicated unprivileged account. Root is permitted only for dry-run.")
	}
	cfg, err := config.Load(*path)
	if err != nil {
		log.Fatal(err)
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	if err = daemon.Run(ctx, cfg, *dry); err != nil {
		log.Fatal(err)
	}
}
