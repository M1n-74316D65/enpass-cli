package config

import (
	"encoding/json"
	"os"
	"path/filepath"
	"runtime"
	"sort"
)

// DiscoveredVault represents an Enpass 6 vault detected on the local filesystem.
type DiscoveredVault struct {
	Name       string
	Path       string
	ItemsCount int
	HasKeyfile bool
}

type rawVaultJSON struct {
	VaultName  string `json:"vault_name"`
	ItemsCount int    `json:"vault_items_count"`
	HasKeyfile int    `json:"have_keyfile"`
}

// DiscoverVaults scans OS-standard Enpass 6 vault directories and returns any
// valid vaults found (primary vault sorted first).
func DiscoverVaults() []DiscoveredVault {
	home, err := os.UserHomeDir()
	if err != nil {
		return nil
	}

	var roots []string
	switch runtime.GOOS {
	case "darwin":
		roots = []string{
			filepath.Join(home, "Documents", "Enpass", "Vaults"),
			filepath.Join(home, "Library", "Containers", "in.sinew.Enpass-Desktop", "Data", "Documents", "Vaults"),
			filepath.Join(home, "Library", "Group Containers", "7ADB8cc666.in.sinew.Enpass-Desktop", "Vaults"),
		}
	case "windows":
		roots = []string{
			filepath.Join(home, "Documents", "Enpass", "Vaults"),
		}
		if localAppData := os.Getenv("LOCALAPPDATA"); localAppData != "" {
			roots = append(roots, filepath.Join(localAppData, "Enpass", "Vaults"))
			matches, _ := filepath.Glob(filepath.Join(localAppData, "Packages", "SinewSoftwareSystems.EnpassPasswordManager_*", "LocalState", "Vaults"))
			roots = append(roots, matches...)
		}
	default: // linux, bsd
		roots = []string{
			filepath.Join(home, "Documents", "Enpass", "Vaults"),
			filepath.Join(home, ".local", "share", "Enpass", "Vaults"),
		}
	}

	return DiscoverVaultsInDirs(roots)
}

// DiscoverVaultsInDirs scans each root directory (and its immediate subdirectories)
// for Enpass vaults containing both vault.enpassdb and vault.json.
func DiscoverVaultsInDirs(roots []string) []DiscoveredVault {
	seen := make(map[string]struct{})
	var found []DiscoveredVault

	checkDir := func(dir string) {
		abs, err := filepath.Abs(dir)
		if err != nil {
			return
		}
		if _, dup := seen[abs]; dup {
			return
		}
		dbPath := filepath.Join(abs, "vault.enpassdb")
		infoPath := filepath.Join(abs, "vault.json")
		if _, err := os.Stat(dbPath); err != nil {
			return
		}
		infoBytes, err := os.ReadFile(infoPath)
		if err != nil {
			return
		}
		var meta rawVaultJSON
		_ = json.Unmarshal(infoBytes, &meta)
		name := meta.VaultName
		if name == "" {
			name = filepath.Base(abs)
		}
		seen[abs] = struct{}{}
		found = append(found, DiscoveredVault{
			Name:       name,
			Path:       abs,
			ItemsCount: meta.ItemsCount,
			HasKeyfile: meta.HasKeyfile == 1,
		})
	}

	for _, root := range roots {
		checkDir(root)
		entries, err := os.ReadDir(root)
		if err != nil {
			continue
		}
		for _, e := range entries {
			if e.IsDir() {
				checkDir(filepath.Join(root, e.Name()))
			}
		}
	}

	sort.SliceStable(found, func(i, j int) bool {
		iPrimary := filepath.Base(found[i].Path) == "primary"
		jPrimary := filepath.Base(found[j].Path) == "primary"
		if iPrimary != jPrimary {
			return iPrimary
		}
		return found[i].Name < found[j].Name
	})

	return found
}
