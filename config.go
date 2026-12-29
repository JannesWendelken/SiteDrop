package main

import (
	"encoding/json"
	"os"
	"path/filepath"
	"sync"
)

// Config remembers the form and server identities. Passwords are never stored.
type Config struct {
	mu       sync.Mutex
	path     string
	Host     string            `json:"host"`
	Folder   string            `json:"folder"`
	Domain   string            `json:"domain"`
	HostKeys map[string]string `json:"hostKeys"`
}

func dataDir() string {
	d, err := os.UserConfigDir()
	if err != nil {
		d = os.TempDir()
	}
	d = filepath.Join(d, "SiteDrop")
	os.MkdirAll(d, 0700)
	return d
}

func loadConfig() *Config {
	c := &Config{path: filepath.Join(dataDir(), "settings.json")}
	if b, err := os.ReadFile(c.path); err == nil {
		json.Unmarshal(b, c)
	}
	if c.HostKeys == nil {
		c.HostKeys = map[string]string{}
	}
	return c
}

func (c *Config) save() {
	if b, err := json.MarshalIndent(c, "", "  "); err == nil {
		if os.WriteFile(c.path+".tmp", b, 0600) == nil {
			os.Rename(c.path+".tmp", c.path)
		}
	}
}

func (c *Config) remember(h, f, d string) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.Host, c.Folder, c.Domain = h, f, d
	c.save()
}

func (c *Config) hostKey(h string) string {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.HostKeys[h]
}

func (c *Config) setHostKey(h, k string) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.HostKeys[h] = k
	c.save()
}
