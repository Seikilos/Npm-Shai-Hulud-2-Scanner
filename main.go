package main

import (
	"encoding/csv"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
)

const csvURL = "https://raw.githubusercontent.com/wiz-sec-public/wiz-research-iocs/refs/heads/main/reports/shai-hulud-2-packages.csv"

// PackageLock represents the structure of package-lock.json
type PackageLock struct {
	Packages map[string]PackageInfo `json:"packages"`
}

// PackageInfo represents a package entry
type PackageInfo struct {
	Name         string            `json:"name"`
	Version      string            `json:"version"`
	Dependencies map[string]string `json:"dependencies"`
}

// MaliciousPackage represents a package from the CSV
type MaliciousPackage struct {
	Name    string
	Version string
}

func main() {
	if len(os.Args) < 2 {
		fmt.Println("Usage: go run main.go <directory>")
		os.Exit(1)
	}

	directory := os.Args[1]

	// Download and parse CSV
	fmt.Println("Downloading malicious packages CSV...")
	maliciousPackages, err := downloadAndParseCSV()
	if err != nil {
		fmt.Printf("Error downloading CSV: %v\n", err)
		os.Exit(1)
	}
	fmt.Printf("Loaded %d malicious packages from CSV\n", len(maliciousPackages))

	// Find all package-lock.json files
	fmt.Printf("Scanning directory: %s\n", directory)
	packageLockFiles, err := findPackageLockFiles(directory)
	if err != nil {
		fmt.Printf("Error scanning directory: %v\n", err)
		os.Exit(1)
	}
	fmt.Printf("Found %d package-lock.json files\n", len(packageLockFiles))

	// Process each package-lock.json file
	allPackages := make(map[string]string) // name -> version
	for _, lockFile := range packageLockFiles {
		fmt.Printf("\nProcessing: %s\n", lockFile)
		packages, err := parsePackageLock(lockFile)
		if err != nil {
			fmt.Printf("  Error parsing %s: %v\n", lockFile, err)
			continue
		}

		// Merge packages (deduplicate)
		for name, version := range packages {
			allPackages[name] = version
		}
	}

	fmt.Printf("\nTotal unique packages found: %d\n", len(allPackages))

	// Check for malicious packages
	fmt.Println("\n=== Checking for malicious packages ===")
	foundCount := 0
	for packageName := range allPackages {
		if _, exists := maliciousPackages[packageName]; exists {
			validate(packageName, allPackages[packageName])
			foundCount++
		}
	}

	if foundCount == 0 {
		fmt.Println("No malicious packages found!")
	} else {
		fmt.Printf("\nTotal malicious packages found: %d\n", foundCount)
	}
}

// downloadAndParseCSV downloads the CSV file and parses it
func downloadAndParseCSV() (map[string]MaliciousPackage, error) {
	resp, err := http.Get(csvURL)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("failed to download CSV: status code %d", resp.StatusCode)
	}

	reader := csv.NewReader(resp.Body)
	records, err := reader.ReadAll()
	if err != nil {
		return nil, err
	}

	maliciousPackages := make(map[string]MaliciousPackage)

	// Skip header row
	for i, record := range records {
		if i == 0 {
			continue
		}
		if len(record) >= 2 {
			packageName := strings.TrimSpace(record[0])
			version := strings.TrimSpace(record[1])
			maliciousPackages[packageName] = MaliciousPackage{
				Name:    packageName,
				Version: version,
			}
		}
	}

	return maliciousPackages, nil
}

// findPackageLockFiles recursively finds all package-lock.json files
func findPackageLockFiles(root string) ([]string, error) {
	var files []string

	err := filepath.Walk(root, func(path string, info os.FileInfo, err error) error {
		if err != nil {
			return err
		}

		if !info.IsDir() && info.Name() == "package-lock.json" {
			files = append(files, path)
		}

		return nil
	})

	return files, err
}

// parsePackageLock parses a package-lock.json file and extracts packages
func parsePackageLock(filePath string) (map[string]string, error) {
	file, err := os.Open(filePath)
	if err != nil {
		return nil, err
	}
	defer file.Close()

	data, err := io.ReadAll(file)
	if err != nil {
		return nil, err
	}

	var lockFile PackageLock
	if err := json.Unmarshal(data, &lockFile); err != nil {
		return nil, err
	}

	packages := make(map[string]string)

	// Extract packages from the "packages" field
	for pkgPath, pkgInfo := range lockFile.Packages {
		// Clean the package name (remove "node_modules/" prefix)
		cleanName := strings.TrimPrefix(pkgPath, "node_modules/")

		// Skip empty package names (root package)
		if cleanName == "" {
			// For root package, extract dependencies
			for depName, depVersion := range pkgInfo.Dependencies {
				// Clean version specifiers (^, ~, etc.)
				cleanVersion := strings.TrimPrefix(depVersion, "^")
				cleanVersion = strings.TrimPrefix(cleanVersion, "~")
				cleanVersion = strings.TrimPrefix(cleanVersion, ">=")
				cleanVersion = strings.TrimPrefix(cleanVersion, "<=")
				cleanVersion = strings.TrimPrefix(cleanVersion, ">")
				cleanVersion = strings.TrimPrefix(cleanVersion, "<")
				packages[depName] = cleanVersion
			}
			continue
		}

		// Add the package itself
		if pkgInfo.Version != "" {
			packages[cleanName] = pkgInfo.Version
		}

		// Extract dependencies
		for depName, depVersion := range pkgInfo.Dependencies {
			// Clean version specifiers
			cleanVersion := strings.TrimPrefix(depVersion, "^")
			cleanVersion = strings.TrimPrefix(cleanVersion, "~")
			cleanVersion = strings.TrimPrefix(cleanVersion, ">=")
			cleanVersion = strings.TrimPrefix(cleanVersion, "<=")
			cleanVersion = strings.TrimPrefix(cleanVersion, ">")
			cleanVersion = strings.TrimPrefix(cleanVersion, "<")
			packages[depName] = cleanVersion
		}
	}

	return packages, nil
}

// validate checks if a package is malicious (placeholder implementation)
func validate(packageName, version string) {
	fmt.Printf("⚠️  FOUND MALICIOUS PACKAGE: %s@%s\n", packageName, version)
}
