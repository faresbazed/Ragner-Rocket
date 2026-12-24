package desktop

import (
	"bytes"
	"os"
	"path/filepath"
	"testing"
)

func TestWindowsProfileStorage(t *testing.T) {
	v := vault{path: filepath.Join(t.TempDir(), "profiles.dat")}
	var p profile
	p.Name = "Example"
	p.Mode = "ssh"
	p.Password = "test profile value that must not appear on disk"
	if _, err := v.update("save", p); err != nil {
		t.Fatal(err)
	}
	data, err := os.ReadFile(v.path)
	if err != nil || bytes.Contains(data, []byte(p.Password)) {
		t.Fatal("expected an encrypted vault file")
	}
	p.Name = "example"
	p.Sessions = 32
	if _, err := v.update("save", p); err != nil {
		t.Fatal(err)
	}
	reopened := vault{path: v.path}
	list, err := reopened.update("profiles", profile{})
	if err != nil || len(list) != 1 || list[0].Sessions != 32 || list[0].Password != p.Password {
		t.Fatal("updating and reopening the profile failed")
	}
	if _, err := reopened.update("delete", p); err != nil {
		t.Fatal(err)
	}
	if list, err = v.update("profiles", profile{}); err != nil || len(list) != 0 {
		t.Fatal("profile still present after deletion")
	}
}
