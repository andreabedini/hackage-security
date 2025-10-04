# tough API Overview

## Architecture

tough is a Rust client library for TUF repositories with an emphasis on simplicity and async operations. It provides a builder-based API for repository loading and strongly-typed schema definitions. The library is organized around a central `Repository` type with supporting editor functionality.

## Core Types and Modules

### 1. `Repository` Type
**Purpose**: Main client interface representing a loaded and verified TUF repository

**Key Fields**:
- `root`, `snapshot`, `timestamp`, `targets` - Signed metadata
- `transport` - Network/file transport implementation
- `datastore` - Local cache for rollback protection
- `consistent_snapshot` - Repository configuration
- `limits` - Download size limits
- `expiration_enforcement` - Safety mode for metadata expiration
- Base URLs for metadata and targets

**Key Methods**:
- `targets()` - Get signed targets metadata
- `root()`, `snapshot()`, `timestamp()` - Access signed metadata
- `all_targets()` - Iterator over all targets including delegations
- `read_target(name)` - Stream target with verification (returns `Stream<Bytes>`)
- `save_target(name, outdir, prefix)` - Download and save target to disk
- `delegated_role(name)` - Access delegated role information

**Note**: Repository is created via `RepositoryLoader`, not directly constructed.

### 2. `RepositoryLoader` Type
**Purpose**: Builder pattern for loading repositories

**Construction**:
```rust
RepositoryLoader::new(root_bytes, metadata_url, targets_url)
    .transport(transport)           // Optional: custom transport
    .datastore(path)                // Optional: persistent cache directory
    .limits(limits)                 // Optional: download limits
    .expiration_enforcement(mode)   // Optional: Safe/Unsafe
    .load().await
```

**Key Methods**:
- `new(root, metadata_url, targets_url)` - Create loader with required parameters
- `transport(t)` - Set custom transport (default: DefaultTransport)
- `datastore(path)` - Set persistent cache directory
- `limits(limits)` - Set download limits
- `expiration_enforcement(mode)` - Set Safe (default) or Unsafe mode
- `load()` - Async load and verify repository

**Internal Loading Process** (in `Repository::load`):
1. Load and update root metadata (with key rotation)
2. Download timestamp
3. Download snapshot
4. Download top-level targets
5. Load delegated targets recursively
6. Validate all target delegations

### 3. `schema` Module
**Purpose**: TUF metadata schema definitions

**Key Types**:

**`Signed<T>`**:
- Generic wrapper for signed metadata
- Fields: `signed: T`, `signatures: Vec<Signature>`

**`Root`**:
- `spec_version`, `version`, `expires`, `consistent_snapshot`
- `keys: HashMap<Decoded<Hex>, Key>` - All keys
- `roles: HashMap<RoleType, RoleKeys>` - Role definitions
- Methods: `keys(role)`, `key_id(keypair)`, `verify_role()`

**`Snapshot`**:
- `meta: HashMap<String, Metafile>` - Metadata file info (versions, hashes)
- Methods: `new()`

**`Timestamp`**:
- `meta: HashMap<String, Metafile>` - Contains snapshot.json info only
- Methods: `new()`

**`Targets`**:
- `targets: HashMap<TargetName, Target>` - Target files
- `delegations: Option<Delegations>` - Delegated roles
- Methods:
  - `new()`, `find_target()`, `targets_iter()`, `targets_map()`
  - `add_target()`, `remove_target()`, `clear_targets()`
  - `delegated_targets()`, `delegated_role()`, `parent_of()`
  - `update_targets()` - Link updated metadata to existing hierarchy
  - `validate()` - Verify delegation ownership

**`Target`**:
- `length: u64`, `hashes: Hashes`, `custom: HashMap<String, Value>`
- Method: `from_path(path)` - Generate target from file

**`Delegations`**:
- `keys: HashMap<Decoded<Hex>, Key>`
- `roles: Vec<DelegatedRole>`
- Methods: `target_is_delegated()`, `key_id()`

**`DelegatedRole`**:
- `name`, `keyids`, `threshold`
- `paths: PathSet` - Either `Paths` or `PathHashPrefixes`
- `terminating: bool`
- `targets: Option<Signed<Targets>>` - Loaded targets metadata

**`PathSet`** (enum):
- `Paths(Vec<PathPattern>)` - Glob patterns
- `PathHashPrefixes(Vec<PathHashPrefix>)` - Hash-based sharding

**Common Trait**:
- `Role` - Implemented by Root, Snapshot, Timestamp, Targets
  - `TYPE: RoleType`, `expires()`, `version()`, `filename()`, `canonical_form()`

### 4. `editor` Module
**Purpose**: Repository creation and editing

**`RepositoryEditor`**:
- Used for building/editing TUF repositories
- Modal design: uses `TargetsEditor` for modifying specific targets roles

**Key Methods**:
- `new(root_path)` - Create new editor from root.json
- `from_repo(root_path, repo)` - Load existing repository for editing
- `sign(keys)` - Build and sign all roles, returns `SignedRepository`

**Target Management**:
- `add_target(name, target)`, `remove_target(name)`, `clear_targets()`
- `add_target_path(path)`, `add_target_paths(paths)` - Build from files
- `build_target(path)` - Helper to create (name, target) pair

**Delegation Management**:
- `delegate_role(name, keys, paths, terminating, threshold, expires, version)`
- `change_delegated_targets(role)` - Switch editing context to delegated role
- `sign_targets_editor(keys)` - Sign current targets being edited
- `update_delegated_targets(name, url)` - Update from remote metadata
- `add_role(name, url, paths, ...)` - Add role from metadata file

**Version/Expiration Setters**:
- `targets_version()`, `targets_expires()`
- `snapshot_version()`, `snapshot_expires()`
- `timestamp_version()`, `timestamp_expires()`

**`TargetsEditor`** (internal):
- Handles editing of a specific targets role
- Created via `change_delegated_targets()`

**`SignedRepository`**:
- Result of `RepositoryEditor::sign()`
- Contains all signed metadata ready to write

### 5. Supporting Types

**`Limits`**:
- `max_root_size`, `max_targets_size`, `max_timestamp_size`, `max_snapshot_size`
- `max_root_updates` - Maximum root rotations
- Default implementation with reasonable limits

**`ExpirationEnforcement`** (enum):
- `Safe` - Enforce expirations (default, required for TUF security)
- `Unsafe` - Ignore expirations (offline use cases only)

**`Prefix`** (enum):
- `None` - Save target without prefix
- `Digest` - Prepend sha256 digest to filename

**`TargetName`**:
- Type-safe target name with path validation
- Methods: `new()`, `raw()`, `resolved()` - handles path normalization

**`Transport`** trait:
- Abstract interface for fetching files
- Implementations: `FilesystemTransport`, `HttpTransport`, `DefaultTransport`

**`KeySource`** trait:
- Abstract key management for signing
- Used by editor for signing operations

### 6. `sign` Module
**Purpose**: Signing operations

**`Sign`** trait:
- Key types implement this for signing metadata
- Used by `SignedRole::new()` during signing

## Typical Usage Patterns

### Client Usage
```rust
// Load repository
let repository = RepositoryLoader::new(
    &root_bytes,
    metadata_url,
    targets_url,
)
.datastore("/path/to/cache")
.load()
.await?;

// Access targets
for (name, target) in repository.all_targets() {
    println!("{}: {} bytes", name, target.length);
}

// Download a target
let target_name = TargetName::new("myfile.txt")?;
repository.save_target(&target_name, "/output/dir", Prefix::None).await?;

// Or stream it
if let Some(stream) = repository.read_target(&target_name).await? {
    // Process stream
}
```

### Repository Creation/Editing
```rust
// Create new repository
let mut editor = RepositoryEditor::new("root.json").await?;

// Add targets
editor.add_target_path("file1.txt").await?;
editor.add_target_path("file2.txt").await?;

// Set metadata
editor.targets_version(1)?
      .targets_expires(expires)?;
editor.snapshot_version(1)
      .snapshot_expires(expires);
editor.timestamp_version(1)
      .timestamp_expires(expires);

// Sign and write
let signed_repo = editor.sign(&keys).await?;
signed_repo.write("/repo/metadata").await?;
```

## Key Design Decisions

1. **Builder Pattern**: RepositoryLoader uses builder pattern for configuration
2. **Async/Await**: Fully async API using Tokio
3. **Streaming**: `read_target()` returns a Stream for efficient handling
4. **Type Safety**: Strong typing with custom types like TargetName, PathPattern
5. **Validation**: Built-in validation via `validate()` methods
6. **Modal Editing**: TargetsEditor allows focused editing of specific roles
7. **Memory Efficiency**: Streaming and lazy loading where possible
8. **Error Handling**: snafu for structured error types

## Key Differences from hackage-security

1. **Async Operations**: All I/O is asynchronous
2. **Builder Pattern**: Repository configuration via builder
3. **Streaming**: Target download returns streams instead of loading fully
4. **Strong Typing**: Heavy use of newtypes (TargetName, PathPattern, etc.)
5. **Modal Editing**: Switch between editing different target roles explicitly
6. **Validation Methods**: Explicit validation steps
7. **Datastore**: Persistent cache for rollback protection is first-class
