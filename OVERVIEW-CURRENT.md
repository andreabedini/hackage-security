# hackage-security API Overview

## Architecture

hackage-security is a Haskell implementation of TUF designed specifically for securing the Hackage package repository. It uses a monadic, type-safe design with heavy use of GADTs, phantom types, and the `Trusted` type wrapper to track verification status at the type level.

## Core Modules

### 1. `Hackage.Security.Client`
**Purpose**: Main client entry point

**Key Functions**:

```haskell
checkForUpdates :: Repository down
                -> Maybe UTCTime
                -> IO HasUpdates
```
Implements TUF spec Section 5.1 - downloads and verifies all metadata, handling root rotation

```haskell
downloadPackage :: Repository down
                -> PackageIdentifier
                -> Path Absolute
                -> IO ()
```
Downloads and verifies a package

```haskell
withIndex :: Repository down
          -> (IndexCallbacks -> IO a)
          -> IO a
```
Provides callback-based access to the package index

```haskell
bootstrap :: Repository down
          -> [KeyId]
          -> KeyThreshold
          -> IO ()
```
Initial trust establishment with out-of-band root keys

**Index Access**:
- `Directory` - Efficient index directory with tar offsets
- `DirectoryEntry` - Position in tar file
- `IndexCallbacks` - Callbacks for looking up entries, packages, metadata
- `IndexEntry` - Raw and parsed content from index

**Key Design**:
- Single monolithic update function (`checkForUpdates`)
- Callback-based API for index access
- Heavy use of phantom types for file formats
- Checked exceptions via `Throws` constraint

### 2. `Hackage.Security.TUF.*`
**Purpose**: TUF metadata types

**Core Types**:

```haskell
data Root = Root {
    rootVersion :: FileVersion
  , rootExpires :: FileExpires
  , rootKeys    :: KeyEnv
  , rootRoles   :: RootRoles
  }

data Signed a = Signed {
    signed     :: a
  , signatures :: Signatures
  }

data Snapshot = Snapshot {
    snapshotVersion :: FileVersion
  , snapshotExpires :: FileExpires
  , snapshotInfoRoot :: FileInfo
  , snapshotInfoMirrors :: FileInfo
  , snapshotInfoTar :: Maybe FileInfo
  , snapshotInfoTarGz :: FileInfo
  }

data Targets = Targets {
    targetsVersion :: FileVersion
  , targetsExpires :: FileExpires
  , targetsTargets :: Targets
  , targetsDelegations :: Maybe Delegations
  }

data Timestamp = Timestamp {
    timestampVersion :: FileVersion
  , timestampExpires :: FileExpires
  , timestampInfoSnapshot :: FileInfo
  }
```

**Key Features**:
- `Signed` wrapper for all metadata
- `FileInfo` contains length and hash information
- Layout types (`RepoLayout`, `CacheLayout`, `IndexLayout`) define file paths
- No delegation support in main API (commented out in exports)

### 3. `Hackage.Security.Client.Repository`
**Purpose**: Abstract repository interface

```haskell
data Repository down = Repository {
    repGetRemote :: AttemptNr
                 -> RemoteFile fs typ
                 -> Verify (Some (HasFormat fs), down typ)
  , repGetCached :: CachedFile -> IO (Maybe (Path Absolute))
  , repGetCachedRoot :: IO (Path Absolute)
  , repWithIndex :: (Handle -> IO a) -> IO a
  , repGetIndexIdx :: IO Tar.TarIndex
  , repClearCache :: IO ()
  , repWithMirror :: Maybe [Mirror] -> IO a -> IO a
  , repLog :: LogMessage -> IO ()
  , repLayout :: RepoLayout
  , repIndexLayout :: IndexLayout
  , repDescription :: String
  , repLockCache :: Finaliser -> Finaliser
  }
```

**Remote Files** (GADT):
```haskell
RemoteTimestamp :: RemoteFile (FormatUn :- ()) Metadata
RemoteRoot :: Maybe (Trusted FileInfo)
           -> RemoteFile (FormatUn :- ()) Metadata
RemoteSnapshot :: Trusted FileInfo
               -> RemoteFile (FormatUn :- ()) Metadata
RemoteMirrors :: Trusted FileInfo
              -> RemoteFile (FormatUn :- ()) Metadata
RemoteIndex :: HasFormat fs FormatGz
            -> Formats fs (Trusted FileInfo)
            -> RemoteFile fs Binary
RemotePkgTarGz :: PackageIdentifier
               -> Trusted FileInfo
               -> RemoteFile (FormatGz :- ()) Binary
```

**Cached Files**:
```haskell
data CachedFile =
    CachedTimestamp
  | CachedRoot
  | CachedSnapshot
  | CachedMirrors
```

### 4. `Hackage.Security.Client.Verify`
**Purpose**: Resource-safe verification monad

```haskell
newtype Verify a
```

**Key Functions**:
```haskell
runVerify :: (Finaliser -> Finaliser) -> Verify a -> IO a
acquire :: IO a -> (a -> IO ()) -> Verify a
ifVerified :: IO () -> Verify ()
```

**Design**:
- Dual handlers: cleanup (always runs) and finalizer (on success only)
- Resource management with exception safety
- Finalizer updates cache only on successful verification

### 5. `Hackage.Security.Trusted`
**Purpose**: Type-level tracking of verified data

```haskell
newtype Trusted a = DeclareTrusted { trusted :: a }
```

**Key Operations**:
```haskell
trustVerified :: Verified a -> Trusted a
trustLocalFile :: Signed a -> Trusted a
trustApply :: Trusted (a -> b) -> Trusted a -> Trusted b
trustElems :: Trusted (Maybe a) -> Maybe (Trusted a)
```

**Design**:
- Phantom type tracks verification status
- Only constructors in TCB module
- Static pointers for applying functions to trusted data
- Prevents accidental use of unverified data

### 6. `Hackage.Security.Server`
**Purpose**: Server-side API (minimal)

**Exports**:
- JSON serialization/deserialization
- Key management
- TUF types

**Note**: Server functionality is minimal - mostly just re-exports for creating metadata

### 7. `Hackage.Security.Key`
**Purpose**: Cryptographic key management

```haskell
data Key typ where
    KeyRSA :: KeyRSA typ -> Key typ
    KeyED25519 :: KeyED25519 typ -> Key typ

data Some a = forall typ. Some (a typ)
```

**KeyEnv**:
- Maps KeyId to public keys
- Used during signature verification
- Built from root metadata

## Typical Usage Patterns

### Client Usage

```haskell
-- 1. Create repository (implementation-specific, e.g., HTTP)
rep <- makeRepository cache remoteUrl

-- 2. Bootstrap if needed
needsBootstrap <- requiresBootstrap rep
when needsBootstrap $
  bootstrap rep trustedKeyIds threshold

-- 3. Check for updates
hasUpdates <- checkForUpdates rep (Just now)

-- 4. Access package index
when (hasUpdates == HasUpdates) $
  withIndex rep $ \callbacks -> do
    -- Look up package info
    fileInfo <- indexLookupFileInfo callbacks pkgId
    -- Download package
    downloadPackage rep pkgId destPath
```

### Index Access

```haskell
withIndex rep $ \IndexCallbacks{..} -> do
  -- Get directory
  let dir = indexDirectory

  -- Lookup specific file
  mEntry <- indexLookupFile (IndexPkgCabal pkgId)

  -- Get package metadata
  targets <- indexLookupMetadata pkgId

  -- Get file info for downloading
  fileInfo <- indexLookupFileInfo pkgId
```

## Key Design Decisions

1. **Type-Level Trust Tracking**: `Trusted` type ensures only verified data is used
2. **Checked Exceptions**: `Throws` constraint tracks potential exceptions
3. **GADT Remote Files**: Type-safe file format handling
4. **Verify Monad**: Resource management with separate cleanup/finalization
5. **Callback-Based Index**: Efficient lazy access to index entries
6. **Repository Abstraction**: Same API for local/remote/HTTP repositories
7. **Layout Types**: Explicit types for repository/cache/index layouts
8. **Static Pointers**: Safe operations on trusted data via `trustApply`

## Key Differences from Other Implementations

### Compared to go-tuf

| Aspect | hackage-security | go-tuf |
|--------|------------------|---------|
| **Update API** | Single `checkForUpdates` function | Separate methods: `Refresh()`, `GetTargetInfo()`, `DownloadTarget()` |
| **Metadata Access** | Direct field access to types | Layered: `Metadata[T]` → `TrustedMetadata` → `Updater` |
| **Trust Tracking** | Type-level `Trusted` wrapper | Runtime `TrustedMetadata` state |
| **Configuration** | Implicit in Repository record | Explicit `UpdaterConfig` struct |
| **Index Access** | Callback-based `withIndex` | Direct map access to targets |
| **Delegation** | Not exposed in main API | Full `GetRolesForTarget` support |
| **Error Handling** | Checked exceptions via constraints | Go error returns |
| **Verification** | Integrated in `checkForUpdates` | Explicit `UpdateRoot()`, `UpdateTimestamp()`, etc. |

**Advantages of hackage-security**:
- Stronger type safety (trusted types, GADTs)
- Impossible to use unverified data
- Resource safety via Verify monad
- Lazy index access

**Disadvantages**:
- Monolithic update function
- Less explicit verification steps
- Harder to understand control flow
- No clear separation of concerns (verification vs. download vs. state)

### Compared to tough

| Aspect | hackage-security | tough |
|--------|------------------|--------|
| **Repository Loading** | Abstract `Repository` record | Builder pattern `RepositoryLoader` |
| **Target Download** | `downloadPackage` (in-memory then copy) | Streaming `read_target()` or `save_target()` |
| **Index Access** | Callback-based with Directory | Direct access to `targets().signed.targets` |
| **Configuration** | Scattered in Repository | Centralized in loader builder |
| **Trust State** | Type-level `Trusted` | Runtime verification in `load()` |
| **Editing** | Not provided | High-level `RepositoryEditor` |
| **Async** | Synchronous IO | Async/await throughout |
| **Delegation** | Not in public API | Full support with `find_target()` |

**Advantages of hackage-security**:
- Type-level trust tracking
- Checked exceptions
- GADT type safety for file formats

**Disadvantages**:
- No streaming downloads
- No repository editing API
- No builder pattern for configuration
- Monolithic update process
- Callback-based index access more complex than direct access

## Pain Points in Current API

### 1. Monolithic Update Process
`checkForUpdates` does everything in one shot:
- Root rotation
- Download timestamp → snapshot → index
- Handles verification errors by restarting
- Limited observability of what's happening

**Issue**: Hard to customize, debug, or partially update

### 2. Callback-Based Index
```haskell
withIndex :: Repository down -> (IndexCallbacks -> IO a) -> IO a
```

**Issues**:
- Continuation-passing style harder to follow than direct access
- Must be used in specific scope
- Can't easily return and reuse index data

### 3. No Repository Editing
Server-side API is minimal - just type exports. No high-level tools for:
- Creating repositories
- Adding targets
- Signing metadata
- Managing delegations

### 4. Configuration Scattered
Repository configuration spread across:
- `Repository` record fields
- `RepoLayout`, `CacheLayout`, `IndexLayout` separate types
- Implicit in repository implementations

**Issue**: No single place to see/configure all options

### 5. Limited Delegation Support
Delegations are defined in `Targets` type but:
- Not exposed in `Hackage.Security.TUF` exports (commented out)
- No client API for traversing delegations
- No delegation-aware target lookup

### 6. Trusted Type Complexity
While powerful, `Trusted` types can be confusing:
- Need `trustStatic`, `trustApply` for operations
- Static pointers syntax (`static`) unfamiliar
- Harder to compose operations

### 7. Exception Handling
Checked exceptions via `Throws` constraint:
- Good: Explicit in types
- Bad: Verbose type signatures
- Confusing: `throwChecked` vs `throwUnchecked` vs regular `throw`

## Recommendations Based on Comparison

### From go-tuf

1. **Layered Architecture**: Separate concerns:
   - Low-level metadata manipulation (like `metadata` package)
   - Trusted state tracking (like `trustedmetadata`)
   - High-level client workflow (like `updater`)

2. **Explicit Update Steps**: Instead of monolithic `checkForUpdates`:
   ```haskell
   updateRoot :: UpdateState -> IO UpdateState
   updateTimestamp :: UpdateState -> IO UpdateState
   updateSnapshot :: UpdateState -> IO UpdateState
   updateTargets :: UpdateState -> IO UpdateState
   ```

3. **Configuration Type**: Centralize all configuration:
   ```haskell
   data UpdaterConfig = UpdaterConfig {
       configCache :: Path Absolute
     , configRemote :: URI
     , configLimits :: Limits
     , configLayout :: RepoLayout
     -- etc
     }
   ```

4. **Delegation Support**: Full delegation tree traversal:
   ```haskell
   findTarget :: TargetName -> Repository -> Maybe (Trusted FileInfo)
   ```

### From tough

1. **Builder Pattern** for Repository:
   ```haskell
   mkRepository :: URI -> IO RepositoryBuilder
   withCache :: Path Absolute -> RepositoryBuilder -> RepositoryBuilder
   withLimits :: Limits -> RepositoryBuilder -> RepositoryBuilder
   build :: RepositoryBuilder -> IO Repository
   ```

2. **Streaming Downloads**:
   ```haskell
   streamTarget :: TargetName -> Repository -> IO (Maybe (Handle, FileInfo))
   ```

3. **Direct Index Access**: Replace callbacks with direct access:
   ```haskell
   getIndex :: Repository -> IO Index
   indexTargets :: Index -> Map TargetName (Trusted FileInfo)
   ```

4. **Repository Editor**:
   ```haskell
   data RepositoryEditor
   newEditor :: Path Absolute -> IO RepositoryEditor
   addTarget :: TargetName -> Target -> RepositoryEditor -> RepositoryEditor
   setVersion :: FileVersion -> RepositoryEditor -> RepositoryEditor
   sign :: [Key] -> RepositoryEditor -> IO SignedRepository
   ```

5. **Simpler Trust Tracking**: Keep type safety but simplify API:
   - Consider runtime tracking for less critical paths
   - Reduce need for `trustApply` ceremony
   - Direct field access where safe

### General Improvements

1. **Separate Update from Download**: Make verification explicit:
   ```haskell
   -- Current: everything in checkForUpdates
   -- Proposed:
   fetchMetadata :: Repository -> IO RawMetadata
   verifyMetadata :: RawMetadata -> Trusted Metadata
   ```

2. **State Type**: Explicit state instead of implicit caching:
   ```haskell
   data RepositoryState = RepositoryState {
       stateRoot :: Trusted Root
     , stateTimestamp :: Maybe (Trusted Timestamp)
     , stateSnapshot :: Maybe (Trusted Snapshot)
     -- etc
     }
   ```

3. **Better Error Types**: More structured than current exceptions:
   ```haskell
   data UpdateError =
       VerificationFailed VerificationError
     | NetworkError SomeRemoteError
     | MetadataExpired Role UTCTime
     -- etc
   ```

4. **Minimize Callbacks**: Direct data access where possible

5. **Limits as First-Class**: Like go-tuf and tough:
   ```haskell
   data Limits = Limits {
       maxRootSize :: Int64
     , maxTimestampSize :: Int64
     , maxRootRotations :: Int
     -- etc
     }
   ```

## Summary

hackage-security's current API is:
- **Strengths**: Type-safe, resource-safe, prevents verification errors
- **Weaknesses**: Monolithic, callback-heavy, unclear structure, no editing support

Modern TUF libraries (go-tuf, tough) show better patterns:
- Layered architecture (metadata → trust → client)
- Explicit verification steps
- Builder patterns for configuration
- Direct data access over callbacks
- High-level editing APIs
- Better delegation support

A refactored hackage-security could maintain its strong type safety while adopting:
- Clearer separation of concerns
- More granular update operations
- Better configuration ergonomics
- Repository editing capabilities
- Simpler trust tracking where appropriate
