# go-tuf API Overview

## Architecture

go-tuf v2 is a Go implementation of The Update Framework (TUF) that provides a clean, layered API design inspired by python-tuf. The library is structured into several packages that work together to provide both low-level metadata handling and high-level client workflow.

## Core Packages

### 1. `metadata` Package
**Purpose**: Low-level TUF metadata manipulation

**Key Types**:
- `Metadata[T]` - Generic container for signed metadata (Root, Snapshot, Timestamp, Targets)
- `RootType`, `SnapshotType`, `TimestampType`, `TargetsType` - Concrete metadata types
- `Signature` - Represents a cryptographic signature
- `Key` - TUF key representation
- `TargetFiles` - Information about a target file (length, hashes)
- `MetaFiles` - Metadata file information in snapshot/timestamp

**Key Functions**:
- Constructor functions: `Root()`, `Snapshot()`, `Timestamp()`, `Targets()`, `TargetFile()`, `MetaFile()`
- `FromFile(name)`, `FromBytes(data)` - Load metadata from disk/bytes
- `ToFile(name, pretty)`, `ToBytes(pretty)` - Serialize metadata
- `Sign(signer)` - Sign metadata with a key
- `VerifyDelegate(role, metadata)` - Verify delegated metadata signatures
- `IsExpired(time)` - Check if metadata is expired
- `VerifyLengthHashes(data)` - Verify file integrity

**Target File Operations**:
- `FromFile(path, hashes...)` - Generate TargetFiles from a file
- `FromBytes(path, data, hashes...)` - Generate TargetFiles from bytes
- `VerifyLengthHashes(data)` - Verify target integrity

**Root Operations**:
- `AddKey(key, role)` - Add a signing key for a role
- `RevokeKey(keyID, role)` - Remove a signing key

**Delegation Support**:
- `IsDelegatedPath(filepath)` - Check if target is in delegation paths
- `GetRolesForTarget(filepath)` - Find roles responsible for a target
- `SuccinctRoles` - Support for TAP 15 succinct hash bin delegations

### 2. `trustedmetadata` Package
**Purpose**: Maintain trusted metadata collection throughout client workflow

**Key Type**:
- `TrustedMetadata` - Holds validated and trusted metadata set
  - `Root` - Trusted root metadata
  - `Timestamp` - Trusted timestamp metadata
  - `Snapshot` - Trusted snapshot metadata
  - `Targets` - Map of trusted targets metadata (by role name)
  - `RefTime` - Reference time for expiration checks

**Key Functions**:
- `New(rootData)` - Initialize with trusted root
- `UpdateRoot(rootData)` - Update root metadata with verification
- `UpdateTimestamp(timestampData)` - Update timestamp with rollback protection
- `UpdateSnapshot(snapshotData, trusted)` - Update snapshot with verification
- `UpdateDelegatedTargets(data, role, delegator)` - Update targets metadata
- Internal validation methods ensure metadata consistency

### 3. `updater` Package
**Purpose**: High-level TUF client workflow implementation

**Key Type**:
- `Updater` - Main client interface
  - `trusted` - TrustedMetadata instance
  - `cfg` - Configuration (URLs, paths, limits)

**Key Functions**:
- `New(config)` - Create updater with initial root and URLs
- `Refresh()` - Update all top-level metadata (root→timestamp→snapshot→targets)
- `GetTargetInfo(targetPath)` - Find target metadata (with delegation traversal)
- `DownloadTarget(targetFile, path, baseURL)` - Download and verify target
- `FindCachedTarget(targetFile, path)` - Check for cached target
- `GetTopLevelTargets()` - Access targets map
- `GetTrustedMetadataSet()` - Access trusted metadata

**Internal Methods**:
- `loadRoot()` - Handle root key rotation
- `loadTimestamp()` - Download and verify timestamp
- `loadSnapshot()` - Download and verify snapshot
- `loadTargets()` - Download and verify targets
- `preOrderDepthFirstWalk()` - Traverse delegation tree to find targets

### 4. `config` Package
**Purpose**: Configuration for Updater

**Key Type**:
- `UpdaterConfig` - Configuration structure
  - `LocalTrustedRoot` - Initial trusted root bytes
  - `RemoteMetadataURL` - Base URL for metadata
  - `RemoteTargetsURL` - Base URL for targets
  - `LocalMetadataDir` - Local cache directory for metadata
  - `LocalTargetsDir` - Local cache directory for targets
  - `Fetcher` - Network download interface
  - Various limits (max file sizes, max delegations, max root rotations)
  - Flags for caching, consistent snapshots, local mode

**Key Functions**:
- `New(metadataURL, rootBytes)` - Create with defaults
- `EnsurePathsExist()` - Setup cache directories

### 5. `fetcher` Package
**Purpose**: Abstract network operations

**Key Interface**:
- `Fetcher` - Defines `DownloadFile(url, maxLength, timeout)` method

### 6. `multirepo` Package
**Purpose**: TAP 4 - Multiple repository consensus implementation

Provides secure search across multiple TUF repositories requiring consensus.

## Typical Usage Patterns

### Client Usage (High-level)
```go
// 1. Create configuration
cfg, _ := config.New(metadataURL, rootBytes)
cfg.LocalMetadataDir = "/path/to/cache/metadata"
cfg.LocalTargetsDir = "/path/to/cache/targets"
cfg.RemoteTargetsURL = targetsURL

// 2. Create updater
updater, _ := updater.New(cfg)

// 3. Refresh metadata
updater.Refresh()

// 4. Get target info
targetInfo, _ := updater.GetTargetInfo("myfile.txt")

// 5. Download target
path, data, _ := updater.DownloadTarget(targetInfo, "", "")
```

### Metadata Creation (Low-level)
```go
// Create root metadata
root := metadata.Root(expirationTime)
root.Signed.Keys["keyid"] = key
root.Signed.Roles["root"].KeyIDs = []string{"keyid"}

// Sign it
root.Sign(signer)

// Serialize
root.ToFile("root.json", true)
```

## Key Design Decisions

1. **Generic Types**: Uses Go generics for `Metadata[T]` to provide type safety
2. **Layered Architecture**: Clear separation between metadata manipulation, trusted state, and client workflow
3. **Canonical JSON**: Uses cjson for consistent signature verification
4. **Explicit Verification**: All signature and hash checks are explicit method calls
5. **Configuration-based**: Updater driven by configuration object with sensible defaults
6. **Delegation Support**: Full support for delegated roles and succinct roles (TAP 15)
7. **Multi-repo Support**: TAP 4 implementation for repository consensus

## Key Differences from hackage-security

1. **Structured Layers**: Clearer separation between metadata API, trusted state, and client
2. **Generic Programming**: Type-safe metadata handling via generics
3. **Configuration Object**: Centralized configuration vs scattered parameters
4. **Explicit Metadata Updates**: Separate update methods for each role
5. **Delegation Tree Walk**: Pre-order depth-first search built into client
6. **No Monad**: Imperative error handling with explicit error returns
