//go:build bundled

package desktop

import (
	"archive/zip"
	"bytes"
	_ "embed"
	"errors"
	"io"
	"os"
	"path/filepath"
)

//go:embed bundle/engines.zip
var archive []byte

// Each launch uses only the verified binaries shipped in this executable.
func binaries() (string, func(), error) {
	z, err := zip.NewReader(bytes.NewReader(archive), int64(len(archive)))
	if err != nil {
		return "", nil, err
	}
	cache, err := os.UserCacheDir()
	if err != nil {
		return "", nil, err
	}
	dir, err := os.MkdirTemp(cache, "Ragnar-Rocket-")
	if err != nil {
		return "", nil, err
	}
	clean := func() { os.RemoveAll(dir) }
	for _, f := range z.File {
		if err := extract(dir, f); err != nil {
			clean()
			return "", nil, err
		}
	}
	return dir, clean, nil
}
func extract(dir string, f *zip.File) error {
	if !filepath.IsLocal(f.Name) || !f.Mode().IsRegular() {
		return errors.New("Invalid engine archive entry")
	}
	dest := filepath.Join(dir, f.Name)
	if err := os.MkdirAll(filepath.Dir(dest), 0700); err != nil {
		return err
	}
	in, err := f.Open()
	if err != nil {
		return err
	}
	defer in.Close()
	out, err := os.OpenFile(dest, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0700)
	if err != nil {
		return err
	}
	_, err = io.Copy(out, in)
	e := out.Close()
	if err != nil {
		return err
	}
	return e
}
