//go:build !windows

package desktop

import (
	"errors"
	"fmt"
)

func launch(url string) error { fmt.Println(url); return nil }
func lockChildren() error     { return nil }
func admin() bool             { return false }
func seal(data []byte, protect bool) ([]byte, error) {
	return nil, errors.New("Saving profiles requires Windows")
}
func ShowError(s string) { fmt.Println(s) }

func openVPN(bool) error { return errors.New("OpenVPN Connect requires Windows or Android") }
