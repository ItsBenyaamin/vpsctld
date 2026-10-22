package client

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"

	"vpscontroller/internal/vault"
)

// userConfigDir is swappable in tests (plan T18).
var userConfigDir = os.UserConfigDir

// VaultPath is the canonical vault location: <UserConfigDir>/vpsctl/vault.vpv
// (spec §6.1).
func VaultPath() (string, error) {
	d, err := userConfigDir()
	if err != nil {
		return "", err
	}
	return filepath.Join(d, "vpsctl", "vault.vpv"), nil
}

// OpenVault prompts for the vault password and unlocks the vault at
// VaultPath (perms → version → lock → bcrypt, spec §6.1).
func OpenVault(p *Prompter) (*vault.Store, error) {
	path, err := VaultPath()
	if err != nil {
		return nil, err
	}
	if _, err := os.Stat(path); err != nil {
		if os.IsNotExist(err) {
			return nil, errors.New("no vault — run vpsctl setup first")
		}
		return nil, err
	}
	pw, err := p.Secret("vault password: ")
	if err != nil {
		return nil, err
	}
	return vault.Open(path, pw)
}

// FindProfile returns the profile named name and its index.
func FindProfile(d *vault.Data, name string) (vault.Profile, int, error) {
	if name == "" {
		return vault.Profile{}, -1, errors.New("requires --profile")
	}
	for i, p := range d.Profiles {
		if p.Name == name || p.ID == name {
			return p, i, nil
		}
	}
	return vault.Profile{}, -1, fmt.Errorf("profile not found: %q", name)
}
