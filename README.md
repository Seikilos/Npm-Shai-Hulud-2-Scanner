# NPM Shai-Hulud-2 Scanner

A Go program to scan for malicious npm packages from the Shai-Hulud-2 campaign.

## Features

- Downloads the latest malicious package list from Wiz Security Research
- Recursively scans directories for `package-lock.json` files
- Extracts all packages and dependencies
- Checks against known malicious packages

## Usage

```bash
# Build the program
go build -o scanner main.go

# Run the scanner on a directory
./scanner /path/to/your/project

# On Windows
scanner.exe C:\path\to\your\project
```

## How it Works

1. Downloads the CSV file from Wiz Security's public IOC repository
2. Recursively searches the specified directory for all `package-lock.json` files
3. Parses each file and extracts package names and versions
4. Deduplicates packages across all lock files
5. Checks each package against the malicious package database
6. Reports any matches found

## Output

The program will print:
- Progress information as it scans
- Any malicious packages found with their versions
- A summary of total packages scanned

## Example

```bash
$ ./scanner ./my-project
Downloading malicious packages CSV...
Loaded 155 malicious packages from CSV
Scanning directory: ./my-project
Found 3 package-lock.json files

Processing: ./my-project/package-lock.json
Processing: ./my-project/backend/package-lock.json
Processing: ./my-project/frontend/package-lock.json

Total unique packages found: 487

=== Checking for malicious packages ===
⚠️  FOUND MALICIOUS PACKAGE: malicious-package@1.0.5

Total malicious packages found: 1
```

## Data Source

This scanner uses the malicious package list maintained by Wiz Security Research:
https://github.com/wiz-sec-public/wiz-research-iocs
