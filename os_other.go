//go:build !windows

package main

import (
	"errors"
	"fmt"
	"os"
	"os/exec"
)

func alert(s string)              { fmt.Fprintln(os.Stderr, s) }
func openBrowser(u string)        { exec.Command("xdg-open", u).Start() }
func openWindow(u string) error   { fmt.Println(u); openBrowser(u); return nil }
func pickFolder() (string, error) { return "", errors.New("Type or paste the folder's path.") }
