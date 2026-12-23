// An example program: sign in with a license key, show notices, look for an update and download it.
//
//	go run ./example sdk-config.json
//
// sdk-config.json is the file from your product's page in the dashboard.
package main

import (
	"bufio"
	"errors"
	"fmt"
	"os"
	"strings"

	"github.com/imlittledoo/wardfix-sdks/sdk/go"
)

func main() {
	path := "sdk-config.json"
	if len(os.Args) > 1 {
		path = os.Args[1]
	}
	config, err := wardfix.LoadConfig(path)
	if err != nil {
		fmt.Println(err)
		os.Exit(1)
	}
	client, err := wardfix.New(config, wardfix.Options{
		Version: "1.0.0",
		OnInvalid: func(reason string) {
			fmt.Println("\nAccess ended:", reason)
			os.Exit(1)
		},
	})
	if err != nil {
		fmt.Println(err)
		os.Exit(1)
	}
	defer client.Close() // signs out; Go has no hook at the end of a process

	fmt.Print("License key: ")
	key, _ := bufio.NewReader(os.Stdin).ReadString('\n')
	user, err := client.License(strings.TrimSpace(key))
	if err != nil {
		var network *wardfix.NetworkError
		if a, ok := wardfix.AsAuthError(err); ok {
			fmt.Println("Refused:", a.Code, a.Message) // the company's text; never contains the key
		} else if errors.As(err, &network) {
			fmt.Println("No connection, and the offline pass does not help:", network.Offline)
		} else {
			fmt.Println(err)
		}
		return
	}
	if user.Offline {
		status := client.OfflineStatus()
		fmt.Printf("Signed in offline as %s, for %d more seconds.\n", user.Username, status.SecondsLeft)
	} else {
		fmt.Printf("Signed in as %s, level %d.\n", user.Username, user.Level)
	}

	if notices, err := client.Notices("en"); err == nil {
		for _, n := range notices {
			fmt.Printf("\n[%s] %s\n%s\n", n.Severity, n.Subject, n.Body) // plain text, never HTML
			_ = client.NoticeShown(n)
		}
	}

	update, err := client.CheckUpdate("")
	var refused *wardfix.UpdateError
	switch {
	case errors.As(err, &refused):
		// Not "no update": somebody may be holding a fix back. Say so.
		fmt.Println("An update was offered but cannot be trusted:", refused.Message)
	case err != nil:
		fmt.Println("Could not look for updates:", err)
	case update == nil:
		fmt.Println("This is the newest version.")
	case !update.CanDownload():
		fmt.Println("Version", update.Version, "is out:", update.DownloadRefused)
	default:
		fmt.Println("Downloading version", update.Version, "...")
		file, err := client.DownloadUpdate(update, "", func(done, total int64) error {
			fmt.Printf("\r%d of %d bytes", done, total)
			return nil
		})
		if err != nil {
			fmt.Println("\nDownload failed:", err)
			return
		}
		// Check once more right before starting it. The SDK never starts anything by itself.
		if err := client.VerifyFile(file, update); err != nil {
			fmt.Println("\nThe file changed:", err)
			return
		}
		fmt.Println("\nThe signed installer is at", file)
	}
}
