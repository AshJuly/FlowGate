package main

import (
	_ "embed"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"os"
	"strings"

	"flowgate/internal/api"
	"flowgate/internal/apps"
	"flowgate/internal/config"
	"flowgate/internal/daemon"
	"flowgate/internal/logx"
	"flowgate/internal/mihomo"
	"flowgate/internal/netrules"
)

//go:embed webroot/index.html
var embeddedIndexHTML []byte

func main() {
	if len(os.Args) < 2 {
		printUsage()
		os.Exit(1)
	}

	cmd := os.Args[1]
	switch cmd {
	case "init":
		if _, err := config.Load(); err != nil {
			fmt.Fprintf(os.Stderr, "init failed: %v\n", err)
			os.Exit(1)
		}
		fmt.Println("ok")

	case "service":
		if err := daemon.Run(embeddedIndexHTML); err != nil {
			fmt.Fprintf(os.Stderr, "service error: %v\n", err)
			os.Exit(1)
		}

	case "api":
		if len(os.Args) < 3 {
			writeEnvelope(api.Envelope{OK: false, Error: "missing action"})
			return
		}
		action := os.Args[2]
		var payload []byte
		if len(os.Args) >= 4 && strings.TrimSpace(os.Args[3]) != "" {
			decoded, err := base64.StdEncoding.DecodeString(os.Args[3])
			if err != nil {
				// Fallback to raw JSON if caller passed unencoded JSON
				decoded = []byte(os.Args[3])
			}
			payload = decoded
		}
		data, err := api.Dispatch(action, payload)
		if err != nil {
			writeEnvelope(api.Envelope{OK: false, Error: err.Error()})
			return
		}
		writeEnvelope(api.Envelope{OK: true, Data: data})

	case "_job":
		if len(os.Args) >= 3 {
			api.RunJobByID(os.Args[2])
		}

	case "status":
		cfg, err := config.Load()
		if err != nil {
			fmt.Fprintf(os.Stderr, "status error: %v\n", err)
			os.Exit(1)
		}
		enc := json.NewEncoder(os.Stdout)
		enc.SetIndent("", "  ")
		_ = enc.Encode(api.BuildStatus(cfg))

	case "toggle":
		cfg, err := config.Load()
		if err != nil {
			fmt.Fprintf(os.Stderr, "toggle error: %v\n", err)
			os.Exit(1)
		}
		action := "enable"
		if cfg.Enabled {
			action = "disable"
		}
		data, err := api.Dispatch(action, nil)
		if err != nil {
			fmt.Fprintf(os.Stderr, "toggle failed: %v\n", err)
			os.Exit(1)
		}
		_ = json.NewEncoder(os.Stdout).Encode(data)

	case "enable", "disable", "reload":
		data, err := api.Dispatch(cmd, nil)
		if err != nil {
			fmt.Fprintf(os.Stderr, "%s failed: %v\n", cmd, err)
			os.Exit(1)
		}
		_ = json.NewEncoder(os.Stdout).Encode(data)

	case "unblock-oem":
		cfg, err := config.Load()
		if err != nil {
			fmt.Fprintf(os.Stderr, "unblock-oem error: %v\n", err)
			os.Exit(1)
		}
		uids, _ := apps.ResolveUIDs(cfg.SelectedPackages)
		n := netrules.ClearOEMNetBlocks(cfg, uids)
		fmt.Printf("{\"cleared\":%d}\n", n)

	case "soft-reboot-stop":
		daemon.StopExistingDaemon()
		netrules.Clear()
		killed := mihomo.KillAllResidual()
		logx.Info("daemon", "emulated-soft-reboot 阶段已完成 fail-open 清理与内核停止", "killed_mihomo", fmt.Sprint(killed))

	case "uninstall":
		daemon.StopExistingDaemon()
		netrules.Clear()
		_ = mihomo.KillAllResidual()
		fmt.Println("uninstalled")

	default:
		printUsage()
		os.Exit(1)
	}
}

func writeEnvelope(env api.Envelope) {
	_ = json.NewEncoder(os.Stdout).Encode(env)
}

func printUsage() {
	fmt.Println("Usage: flowgate <init|service|api|status|toggle|enable|disable|reload|soft-reboot-stop|uninstall>")
}
