package main

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"strings"

	"github.com/alexandrebouttierdev/secscanner/internal/app"
	"github.com/alexandrebouttierdev/secscanner/internal/model"
	"github.com/alexandrebouttierdev/secscanner/internal/webui"
	"github.com/alexandrebouttierdev/secscanner/tui"
)

func main() {
	if len(os.Args) > 1 {
		switch os.Args[1] {
		case "version", "--version", "-v":
			fmt.Println("secscanner " + model.AppVersion)
			return
		case "web":
			runWeb()
			return
		case "install":
			runInstall()
			return
		case "vault":
			runVault()
			return
		}
	}
	svc, err := app.Open()
	if err != nil {
		fail(err)
	}
	defer svc.Close()
	if err := tui.Run(svc); err != nil {
		fail(err)
	}
}

func runWeb() {
	svc, err := app.Open()
	if err != nil {
		fail(err)
	}
	defer svc.Close()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		fail(err)
	}
	token, err := newToken()
	if err != nil {
		fail(err)
	}
	fmt.Fprintf(os.Stdout, "Interface locale : http://%s/?token=%s\n", ln.Addr().String(), token)
	fmt.Fprintln(os.Stdout, "Lecture seule, réservée à cette machine. Arrêt avec Ctrl+C.")
	if err := http.Serve(ln, webui.Handler(svc, token)); err != nil {
		fail(err)
	}
}

func runInstall() {
	if len(os.Args) > 3 {
		fmt.Fprintln(os.Stderr, "usage: secscanner install [gitleaks|trivy|semgrep|checkov]")
		os.Exit(2)
	}
	svc, err := app.Open()
	if err != nil {
		fail(err)
	}
	defer svc.Close()
	if len(os.Args) == 2 || os.Args[2] == "all" {
		if err := svc.InstallAll(context.Background()); err != nil {
			fail(err)
		}
		fmt.Println("Gitleaks, Trivy, Semgrep et Checkov sont installés.")
		return
	}
	path, err := svc.InstallEngine(context.Background(), os.Args[2])
	if err != nil {
		fail(err)
	}
	fmt.Println(path)
}

func runVault() {
	if len(os.Args) != 4 || (os.Args[2] != "put" && os.Args[2] != "get") {
		fmt.Fprintln(os.Stderr, "usage: secscanner vault put|get NOM")
		os.Exit(2)
	}
	svc, err := app.Open()
	if err != nil {
		fail(err)
	}
	defer svc.Close()
	account := os.Args[3]
	if os.Args[2] == "get" {
		value, err := svc.LoadSecret(account)
		if err != nil {
			fail(err)
		}
		fmt.Println(value)
		return
	}
	body, err := io.ReadAll(os.Stdin)
	if err != nil {
		fail(err)
	}
	secret := strings.TrimRight(string(body), "\r\n")
	if err := svc.SaveSecret(account, secret); err != nil {
		fail(err)
	}
}

func newToken() (string, error) {
	buf := make([]byte, 16)
	if _, err := rand.Read(buf); err != nil {
		return "", err
	}
	return hex.EncodeToString(buf), nil
}

func fail(err error) {
	fmt.Fprintf(os.Stderr, "secscanner: %s\n", err)
	os.Exit(1)
}
