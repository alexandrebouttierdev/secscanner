package main

import (
	"fmt"
	"os"

	"github.com/alexandrebouttierdev/secscanner/internal/app"
	"github.com/alexandrebouttierdev/secscanner/tui"
)

func main() {
	if len(os.Args) > 1 && (os.Args[1] == "version" || os.Args[1] == "--version" || os.Args[1] == "-v") {
		fmt.Println("secscanner 0.1.0")
		return
	}
	svc, err := app.Open()
	if err != nil {
		fmt.Fprintf(os.Stderr, "secscanner: %s\n", err)
		os.Exit(1)
	}
	defer svc.Close()
	if err := tui.Run(svc); err != nil {
		fmt.Fprintf(os.Stderr, "secscanner: %s\n", err)
		os.Exit(1)
	}
}
