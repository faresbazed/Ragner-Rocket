package config

import (
	"encoding/json"
	"fmt"
	"net"
	"os"
)

type Session struct {
	Name  string `json:"name"`
	SOCKS string `json:"socks"`
}
type Config struct {
	Sessions []Session `json:"sessions"`
}

func Load(path string) (Config, error) {
	var c Config
	b, err := os.ReadFile(path)
	if err != nil {
		return c, err
	}
	if err = json.Unmarshal(b, &c); err != nil {
		return c, err
	}
	for i, s := range c.Sessions {
		if s.Name == "" {
			return c, fmt.Errorf("session %d has no name", i+1)
		}
		if _, _, err := net.SplitHostPort(s.SOCKS); err != nil {
			return c, fmt.Errorf("session %q needs host:port SOCKS endpoint: %w", s.Name, err)
		}
	}
	return c, nil
}
func WriteExample(path string) error {
	c := Config{Sessions: []Session{{Name: "session-1", SOCKS: "127.0.0.1:1081"}, {Name: "session-2", SOCKS: "127.0.0.1:1082"}}}
	b, err := json.MarshalIndent(c, "", "  ")
	if err != nil {
		return err
	}
	return os.WriteFile(path, append(b, '\n'), 0600)
}
