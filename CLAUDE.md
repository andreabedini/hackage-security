# CLAUDE.md

This file provides guidance to Claude Code (claude.ai/code) when working with code in this repository.

## Project Overview

This is the hackage-security library implementation, providing both server and client utilities for securing the Hackage package server. It implements The Update Framework (TUF) for Haskell package security, specifically supporting index signing to enable untrusted mirrors.

## Repository Structure

This is a multi-package Cabal project with several components:

- `hackage-security/` - Core security library
- `hackage-security-http-client/` - HTTP client backend
- `hackage-security-HTTP/` - Alternative HTTP backend
- `hackage-security-curl/` - cURL backend
- `hackage-repo-tool/` - Repository management tool
- `hackage-root-tool/` - Minimal cryptographic tool for offline key operations
- `example-client/` - Example client implementation
- `precompute-fileinfo/` - Utility for precomputing file information

## Build Commands

### Using Cabal

```bash
# Build all packages
cabal build all

# Build specific package
cabal build hackage-security

# Run tests
cabal test hackage-security

# Run all tests
cabal test all

# Build documentation
cabal haddock all
```

### Using Stack

Multiple Stack configurations are provided for different GHC versions:

```bash
# Build with default GHC version (9.6)
stack build

# Build with specific GHC version
stack --stack-yaml=stack-9.12.yaml build

# Run tests
stack test
```

### Available Stack configurations:
- `stack-8.4.yaml` through `stack-9.12.yaml` for different GHC versions
- `stack.yaml` symlinks to `stack-9.6.yaml` (default)

## Testing

### Unit Tests
```bash
# Run main test suite
cabal test hackage-security

# With Stack
stack test hackage-security
```

### Integration Tests
The `testscripts/` directory contains integration test scripts:
```bash
# Run specific integration tests
./testscripts/test-range-request.sh
./testscripts/test-outdated-timestamp.sh
./testscripts/test-outdated-index.sh
```

## Architecture

### Core Components

**Client Side (`Hackage.Security.Client`)**:
- Main entry point for clients like cabal-install
- Handles package verification, index updates, and downloads
- Key functions: `checkForUpdates`, `downloadPackage`, `withIndex`

**Server Side (`Hackage.Security.Server`)**:
- Main entry point for servers like hackage-server
- Provides JSON serialization, key management, and TUF implementation

**TUF Implementation (`Hackage.Security.TUF.*`)**:
- Core TUF protocol implementation
- Handles root keys, signatures, snapshots, timestamps, and targets
- Layout management for repositories and caches

**Security Model**:
- Index signing with snapshot and timestamp keys
- Root key delegation to operational keys
- Support for multiple signature thresholds
- Mirror list validation

### Key Modules

- `Hackage.Security.Client.*` - Client-side operations and repository handling
- `Hackage.Security.TUF.*` - TUF protocol implementation
- `Hackage.Security.Util.*` - Utility functions for paths, JSON, and IO
- `Text.JSON.Canonical` - Canonical JSON implementation for signatures

## Development Workflow

1. **Making Changes**: Focus on the core `hackage-security/` package unless working on specific backends
2. **Testing**: Always run both unit tests and relevant integration tests
3. **Multi-GHC Support**: Test against multiple GHC versions using different Stack configurations
4. **Documentation**: Update Haddock documentation for public API changes

## Tools

### hackage-repo-tool
Repository management with signing capabilities:
```bash
cabal run hackage-repo-tool -- [command]
```

### hackage-root-tool
Minimal offline signing tool:
```bash
cabal run hackage-root-tool -- [command]
```

## Cabal Configuration

The project uses:
- `cabal.project` for multi-package configuration
- Tests enabled for hackage-security package
- Support for both Cabal-syntax and legacy Cabal builds
- Optional lukko dependency for file locking