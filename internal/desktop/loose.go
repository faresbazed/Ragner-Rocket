//go:build !bundled

package desktop

import (
	"os"
	"path/filepath"
)

func binaries() (string, func(), error) {
	d := os.Getenv("RAGNAR_ENGINE_DIR")
	if d == "" {
		p, e := os.Executable()
		if e != nil {
			return "", nil, e
		}
		d = filepath.Dir(p)
	}
	d, e := filepath.Abs(d)
	return d, func() {}, e
}
