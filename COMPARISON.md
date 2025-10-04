# Comparison: go-tuf vs tough

This document compares the API designs of go-tuf (Go) and tough (Rust), two modern TUF client libraries that could inform a refactoring of hackage-security.

## High-Level Architecture

### go-tuf
- **Layered design**: Clear separation into `metadata` → `trustedmetadata` → `updater` packages
- **Bottom-up**: Low-level metadata operations are exposed and composable
- **Configuration-driven**: Central `UpdaterConfig` object
- **Multi-package**: Different concerns in different packages

### tough
- **Unified design**: Single `Repository` type as main interface
- **Top-down**: High-level operations primary, low-level in `schema` module
- **Builder pattern**: `RepositoryLoader` for configuration
- **Single crate**: Most functionality in one library

## Client API Comparison

### Repository Loading

**go-tuf**:
```go
cfg, _ := config.New(metadataURL, rootBytes)
cfg.LocalMetadataDir = "/cache/metadata"
cfg.LocalTargetsDir = "/cache/targets"
updater, _ := updater.New(cfg)
updater.Refresh()
```

**tough**:
```rust
let repo = RepositoryLoader::new(root_bytes, metadata_url, targets_url)
    .datastore("/cache")
    .load()
    .await?;
```

**Key Differences**:
- tough uses builder pattern; go-tuf uses configuration struct
- tough combines cache directories; go-tuf separates metadata/targets
- tough loads immediately; go-tuf has separate `Refresh()` call
- tough is async; go-tuf is synchronous

### Target Discovery

**go-tuf**:
```go
targetInfo, _ := updater.GetTargetInfo("file.txt")
```

**tough**:
```rust
let target_name = TargetName::new("file.txt")?;
if let Some(target) = repo.targets().signed.targets.get(&target_name) {
    // Use target
}
// Or search with delegation:
repo.targets().signed.find_target(&target_name, false)
```

**Key Differences**:
- go-tuf: Single method handles delegation traversal automatically
- tough: Direct map access for simple cases, `find_target()` for delegations
- tough: Requires TargetName type construction for safety

### Target Download

**go-tuf**:
```go
// Check cache
path, data, _ := updater.FindCachedTarget(targetInfo, "")
if path == "" {
    // Download
    path, data, _ = updater.DownloadTarget(targetInfo, "", "")
}
```

**tough**:
```rust
// Streaming
let stream = repo.read_target(&name).await?.unwrap();
// Process stream...

// Or save to disk
repo.save_target(&name, "/output", Prefix::None).await?;
```

**Key Differences**:
- tough: Streaming API for efficient memory use
- tough: Built-in save-to-disk convenience
- go-tuf: Explicit cache check separate from download
- go-tuf: Returns full data in memory

## Metadata API Comparison

### Metadata Structure

**go-tuf**:
```go
// Generic container
type Metadata[T] struct {
    Signed T
    Signatures []Signature
}
// Create and manipulate
root := metadata.Root(expires)
root.Signed.Keys["keyid"] = key
root.Sign(signer)
root.ToFile("root.json", true)
```

**tough**:
```rust
// Signed wrapper
pub struct Signed<T> {
    pub signed: T,
    pub signatures: Vec<Signature>,
}
// Schema types
pub struct Root { /* fields */ }
pub struct Targets { /* fields */ }
```

**Key Differences**:
- go-tuf: Uses generics for type-safe role types
- tough: Simple wrapper, relies on concrete types
- go-tuf: Constructors return pre-initialized metadata
- Both: Direct field access to signed portion

### Metadata Verification

**go-tuf**:
```go
// Verify delegation
root.VerifyDelegate("targets", targetsMetadata)

// TrustedMetadata maintains trust
trusted.UpdateRoot(rootData)
trusted.UpdateTimestamp(timestampData)
trusted.UpdateSnapshot(snapshotData, false)
trusted.UpdateDelegatedTargets(data, "role", "parent")
```

**tough**:
```rust
// Verification is internal to Repository::load()
// Schema provides verify_role method:
root.signed.verify_role(&targets)?;

// Delegations verify via parent:
delegation.verify_role(&role_metadata, role_name)?;
```

**Key Differences**:
- go-tuf: Explicit `TrustedMetadata` tracks verification state
- go-tuf: Separate update methods for each role type
- tough: Verification mostly internal to Repository
- tough: Verification methods on schema types themselves

## Repository Editing Comparison

### Adding Targets

**go-tuf** (via repository creation):
```go
// Low-level metadata manipulation
targets := metadata.Targets(expires)
targetFile := metadata.TargetFile()
targetFile.FromFile("file.txt")
targets.Signed.Targets["file.txt"] = targetFile
targets.Sign(signer)
```

**tough**:
```rust
let mut editor = RepositoryEditor::new("root.json").await?;
editor.add_target_path("file.txt").await?;
editor.targets_version(1)?.targets_expires(expires)?;
let signed = editor.sign(&keys).await?;
```

**Key Differences**:
- tough: High-level `RepositoryEditor` with convenience methods
- tough: Automatic target metadata generation from file
- go-tuf: More manual, lower-level operations
- tough: Builder-style chaining for versions/expiration

### Delegation Management

**go-tuf**:
```go
// Manual delegation setup in Targets metadata
targets.Signed.Delegations = &Delegations{
    Keys: map[string]*Key{},
    Roles: []*DelegatedRole{{
        Name: "role1",
        Paths: []string{"path/*"},
        // ...
    }},
}
```

**tough**:
```rust
// Via RepositoryEditor
editor.delegate_role(
    "role1",
    &keys,
    PathSet::Paths(vec![PathPattern::new("path/*")?]),
    false, // terminating
    threshold,
    expires,
    version,
).await?;

// Switch editing context
editor.sign_targets_editor(&keys).await?;
editor.change_delegated_targets("role1")?;
editor.add_target(name, target)?;
```

**Key Differences**:
- tough: Modal editing with context switching
- tough: High-level delegation setup
- go-tuf: Direct struct manipulation
- tough: Explicit signing of each role being edited

## Advanced Features Comparison

### Delegation Tree Traversal

**go-tuf**:
```go
// Built into GetTargetInfo via preOrderDepthFirstWalk
targetInfo, _ := updater.GetTargetInfo("file.txt")
// Automatically searches through delegations
```

**tough**:
```rust
// Built into Targets::find_target
targets.signed.find_target(&target_name, permissive)?
// Recursively searches delegations
```

**Similar**: Both implement pre-order depth-first search internally

### Succinct Delegations (TAP 15)

**go-tuf**:
```go
// SuccinctRoles type with BitLength, NamePrefix
type SuccinctRoles struct {
    KeyIDs []string
    Threshold int
    BitLength int
    NamePrefix string
}
// GetRolesForTarget calculates hash bins
roles.SuccinctRoles.GetRolesForTarget(filepath)
```

**tough**:
- Not explicitly mentioned in examined code
- PathHashPrefixes in PathSet may provide similar functionality

### Multi-Repository Support

**go-tuf**:
- Dedicated `multirepo` package for TAP 4
- Implements consensus across multiple repositories

**tough**:
- Not observed in examined code

## Configuration & Limits

**go-tuf**:
```go
type UpdaterConfig struct {
    RemoteMetadataURL string
    RemoteTargetsURL string
    LocalMetadataDir string
    LocalTargetsDir string
    Fetcher Fetcher
    MaxRootRotations uint64
    MaxDelegations uint64
    RootMaxLength int64
    TimestampMaxLength int64
    SnapshotMaxLength int64
    TargetsMaxLength int64
    PrefixTargetsWithHash bool
    DisableLocalCache bool
    UnsafeLocalMode bool
}
```

**tough**:
```rust
pub struct Limits {
    pub max_root_size: u64,
    pub max_targets_size: u64,
    pub max_timestamp_size: u64,
    pub max_snapshot_size: u64,
    pub max_root_updates: u64,
}

// Repository configuration via builder
RepositoryLoader::new(...)
    .transport(transport)
    .datastore(path)
    .limits(limits)
    .expiration_enforcement(mode)
```

**Key Differences**:
- go-tuf: All-in-one config struct
- tough: Separate Limits struct, builder for other options
- go-tuf: More granular control (separate dirs, prefix option)
- tough: Simpler, fewer knobs

## Error Handling

**go-tuf**:
- Standard Go error returns
- Custom error types in `metadata/errors.go`
- Error wrapping with context

**tough**:
- Rust Result types throughout
- snafu for structured errors
- Context-rich error types

## Concurrency Model

**go-tuf**:
- Synchronous API
- Caller responsible for concurrency
- goroutine-friendly

**tough**:
- Async/await throughout
- Based on Tokio runtime
- Streaming for I/O efficiency

## Summary: Common Patterns

Both libraries share these modern design patterns:

1. **Layered Architecture**: Separation of schema, verification logic, and client workflow
2. **Configuration Objects**: Centralized configuration rather than scattered parameters
3. **Type Safety**: Strong typing for metadata roles
4. **Explicit Verification**: Clear verification steps in the API
5. **Delegation Support**: Built-in delegation tree traversal
6. **Limits & Safety**: Configurable size limits and download protections
7. **Local Caching**: First-class support for caching with rollback protection

## Summary: Key Differences

| Aspect | go-tuf | tough |
|--------|--------|-------|
| **Configuration** | Struct-based | Builder pattern |
| **Metadata Access** | Layered packages | Schema module |
| **Target Download** | In-memory | Streaming |
| **Repository Editing** | Manual/low-level | High-level Editor |
| **Concurrency** | Synchronous | Async/await |
| **Error Handling** | Go errors | Rust Results |
| **Type Safety** | Generics | Newtypes |
| **Delegation Editing** | Manual | Modal with context |

## Recommendations for hackage-security

Based on these comparisons:

1. **Adopt Layered Architecture**: Separate schema, trusted metadata, and client workflow like go-tuf
2. **Builder or Config Pattern**: Make repository configuration more explicit and centralized
3. **Stronger Types**: Consider newtypes for target names, role names, etc. (like tough)
4. **Explicit Verification Layer**: Make verification state tracking explicit (like go-tuf's TrustedMetadata)
5. **High-level Editor**: Provide convenient editing API while keeping low-level access (tough's approach)
6. **Streaming Considerations**: For large repositories, consider lazy/streaming approaches
7. **Comprehensive Limits**: Make download limits first-class configuration
8. **Modern Delegation Support**: Built-in delegation tree traversal
