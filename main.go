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

// PackageVersion represents a detected package with its version
type PackageVersion struct {
	Name    string
	Version string
}

// VersionCheck represents a parsed version constraint
type VersionCheck struct {
	Operator string // "=" (only supported operator for now)
	Version  string // "1.0.3"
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
	// Use map with "name@version" as key to deduplicate while preserving different versions
	allPackages := make(map[string]PackageVersion) // key: "name@version" -> PackageVersion
	for _, lockFile := range packageLockFiles {
		fmt.Printf("\nProcessing: %s\n", lockFile)
		packages, err := parsePackageLock(lockFile)
		if err != nil {
			fmt.Printf("  Error parsing %s: %v\n", lockFile, err)
			continue
		}

		// Merge packages (deduplicate by name@version key)
		for _, pkg := range packages {
			key := pkg.Name + "@" + pkg.Version
			allPackages[key] = pkg
		}
	}

	fmt.Printf("\nTotal unique package@version combinations found: %d\n", len(allPackages))

	// Check for malicious packages
	fmt.Println("\n=== Checking for malicious packages ===")
	foundCount := 0
	errorCount := 0
	for _, pkg := range allPackages {
		if versionPatterns, exists := maliciousPackages[pkg.Name]; exists {
			matched, err := validate(pkg.Name, pkg.Version, versionPatterns)
			if err != nil {
				fmt.Fprintf(os.Stderr, "Error validating %s@%s: %v\n", pkg.Name, pkg.Version, err)
				errorCount++
				continue
			}
			if matched {
				foundCount++
			}
		}
	}

	if foundCount == 0 {
		fmt.Println("No malicious packages found!")
	} else {
		fmt.Printf("\nTotal malicious packages found: %d\n", foundCount)
	}

	if errorCount > 0 {
		fmt.Fprintf(os.Stderr, "\nWarning: %d validation errors occurred\n", errorCount)
	}
}

// downloadAndParseCSV downloads the CSV file and parses it
// Returns a map of package name to array of malicious version patterns
func downloadAndParseCSV() (map[string][]string, error) {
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

	maliciousPackages := make(map[string][]string)

	// Skip header row
	for i, record := range records {
		if i == 0 {
			continue
		}
		if len(record) >= 2 {
			packageName := strings.TrimSpace(record[0])
			versionPattern := strings.TrimSpace(record[1])

			// Append version pattern to the array for this package
			maliciousPackages[packageName] = append(maliciousPackages[packageName], versionPattern)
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
func parsePackageLock(filePath string) ([]PackageVersion, error) {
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

	// Use a map temporarily to avoid duplicates within the same file
	packageMap := make(map[string]PackageVersion)

	// Extract packages from the "packages" field
	for pkgPath, pkgInfo := range lockFile.Packages {
		// Clean the package name (remove "node_modules/" prefix)
		cleanName := strings.TrimPrefix(pkgPath, "node_modules/")

		// Skip empty package names (root package)
		if cleanName == "" {
			// For root package, extract dependencies
			for depName, depVersion := range pkgInfo.Dependencies {
				// Clean version specifiers (^, ~, etc.)
				cleanVersion := cleanVersionSpecifier(depVersion)
				key := depName + "@" + cleanVersion
				packageMap[key] = PackageVersion{
					Name:    depName,
					Version: cleanVersion,
				}
			}
			continue
		}

		// Add the package itself
		if pkgInfo.Version != "" {
			key := cleanName + "@" + pkgInfo.Version
			packageMap[key] = PackageVersion{
				Name:    cleanName,
				Version: pkgInfo.Version,
			}
		}

		// Extract dependencies
		for depName, depVersion := range pkgInfo.Dependencies {
			// Clean version specifiers
			cleanVersion := cleanVersionSpecifier(depVersion)
			key := depName + "@" + cleanVersion
			packageMap[key] = PackageVersion{
				Name:    depName,
				Version: cleanVersion,
			}
		}
	}

	// Convert map to slice
	packages := make([]PackageVersion, 0, len(packageMap))
	for _, pkg := range packageMap {
		packages = append(packages, pkg)
	}

	return packages, nil
}

// cleanVersionSpecifier removes version range operators from version strings
func cleanVersionSpecifier(version string) string {
	// Remove common version specifiers
	prefixes := []string{"^", "~", ">=", "<=", ">", "<", "="}
	for _, prefix := range prefixes {
		version = strings.TrimPrefix(version, prefix)
	}
	return strings.TrimSpace(version)
}

// parseVersionCheck parses a single version check like "= 1.0.6"
func parseVersionCheck(checkStr string) (VersionCheck, error) {
	checkStr = strings.TrimSpace(checkStr)

	if checkStr == "" {
		return VersionCheck{}, fmt.Errorf("empty version check string")
	}

	// Try to find operator
	if strings.HasPrefix(checkStr, "==") {
		version := strings.TrimSpace(checkStr[2:])
		return VersionCheck{Operator: "=", Version: version}, nil
	} else if strings.HasPrefix(checkStr, "=") {
		version := strings.TrimSpace(checkStr[1:])
		return VersionCheck{Operator: "=", Version: version}, nil
	}

	// Check for unsupported operators
	unsupported := []string{">=", "<=", ">", "<", "~", "^"}
	for _, op := range unsupported {
		if strings.HasPrefix(checkStr, op) {
			return VersionCheck{}, fmt.Errorf("unsupported operator '%s' found. Please update codebase to support this operator", op)
		}
	}

	return VersionCheck{}, fmt.Errorf("unable to parse version check: %s", checkStr)
}

// parseVersionPattern parses a version pattern like "= 1.0.6 || = 1.0.5"
func parseVersionPattern(pattern string) ([]VersionCheck, error) {
	// Split by || to get individual version checks
	parts := strings.Split(pattern, "||")

	var checks []VersionCheck
	for _, part := range parts {
		check, err := parseVersionCheck(part)
		if err != nil {
			return nil, err
		}
		checks = append(checks, check)
	}

	return checks, nil
}

// matchesVersionPattern checks if an installed version matches a version pattern
func matchesVersionPattern(installedVersion string, pattern string) (bool, error) {
	checks, err := parseVersionPattern(pattern)
	if err != nil {
		return false, err
	}

	// OR logic: return true if ANY check matches
	for _, check := range checks {
		if check.Operator == "=" && check.Version == installedVersion {
			return true, nil
		}
	}

	return false, nil
}

// validate checks if a package version matches any malicious version patterns
func validate(packageName, version string, maliciousVersions []string) (bool, error) {
	// Check each pattern in the array
	for _, pattern := range maliciousVersions {
		if pattern == "" {
			continue
		}

		matched, err := matchesVersionPattern(version, pattern)
		if err != nil {
			return false, fmt.Errorf("error matching pattern '%s': %w", pattern, err)
		}

		if matched {
			fmt.Printf("⚠️  FOUND MALICIOUS PACKAGE: %s@%s (matched pattern: %s)\n", packageName, version, pattern)
			return true, nil
		}
	}

	return false, nil
}
