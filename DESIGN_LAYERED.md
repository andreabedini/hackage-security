# Layered Architecture Design for hackage-security

## Overview

This document proposes a refactoring of hackage-security into a layered architecture with clear separation of concerns. The design is inspired by go-tuf's clean layering while preserving hackage-security's strong type safety.

## Current Problems

1. **Monolithic Update**: `checkForUpdates` does everything in one function
2. **Mixed Concerns**: Verification, downloading, and state management intertwined
3. **Unclear Boundaries**: No clear separation between metadata operations and client workflow
4. **Hard to Extend**: Adding features requires modifying core update logic
5. **Limited Observability**: Difficult to see what's happening during updates
6. **Callback-Heavy**: Index access uses continuation-passing style

## Proposed Architecture

### Layer 1: Schema (Bottom Layer)
**Purpose**: Pure metadata types and operations, no I/O

**Module**: `Hackage.Security.TUF.Schema`

**Responsibilities**:
- Define TUF metadata types (Root, Timestamp, Snapshot, Targets)
- Parse/serialize JSON
- Basic metadata operations (field access, construction)
- NO verification, NO I/O, NO trust tracking

**Key Types**:
```haskell
module Hackage.Security.TUF.Schema where

-- Core metadata types (already exist, just reorganize)
data Root = Root { ... }
data Timestamp = Timestamp { ... }
data Snapshot = Snapshot { ... }
data Targets = Targets { ... }

data Signed a = Signed {
    signed :: a
  , signatures :: Signatures
  }

-- Construction
newRoot :: FileVersion -> FileExpires -> KeyEnv -> RootRoles -> Root
newTimestamp :: FileVersion -> FileExpires -> Timestamp
newSnapshot :: FileVersion -> FileExpires -> Snapshot
newTargets :: FileVersion -> FileExpires -> Targets

-- Metadata operations (no verification, just accessors)
timestampSnapshotInfo :: Timestamp -> FileInfo
snapshotRootInfo :: Snapshot -> FileInfo
snapshotTargetsInfo :: Snapshot -> FileInfo
targetsLookup :: TargetName -> Targets -> Maybe FileInfo

-- Delegation support
findTargetInDelegations :: TargetName -> Targets -> Maybe (DelegationPath, FileInfo)
data DelegationPath = DelegationPath [RoleName]
```

**What moves here**:
- `Hackage.Security.TUF.Root`
- `Hackage.Security.TUF.Timestamp`
- `Hackage.Security.TUF.Snapshot`
- `Hackage.Security.TUF.Targets`
- `Hackage.Security.TUF.Signed`
- Pure functions only, no verification

---

### Layer 2: Verification (Middle Layer)
**Purpose**: Signature verification and trust tracking

**Module**: `Hackage.Security.Client.Trusted`

**Responsibilities**:
- Verify signatures against root keys
- Track verified metadata (TrustedMetadata state)
- Enforce TUF security rules (versions, expirations)
- Verify role delegations

**Key Types**:
```haskell
module Hackage.Security.Client.Trusted where

-- Trusted metadata state
data TrustedMetadata = TrustedMetadata {
    trustedRoot :: Trusted Root
  , trustedTimestamp :: Maybe (Trusted Timestamp)
  , trustedSnapshot :: Maybe (Trusted Snapshot)
  , trustedTargets :: Map RoleName (Trusted Targets)
  , trustedRefTime :: Maybe UTCTime
  }

-- Initialize with trusted root
newTrustedMetadata :: Signed Root -> Either VerificationError TrustedMetadata

-- Update operations (return new state or error)
updateRoot :: ByteString
           -> TrustedMetadata
           -> Either VerificationError TrustedMetadata

updateTimestamp :: ByteString
                -> TrustedMetadata
                -> Either VerificationError TrustedMetadata

updateSnapshot :: ByteString
               -> TrustedMetadata
               -> Either VerificationError TrustedMetadata

updateTargets :: RoleName
              -> ByteString
              -> TrustedMetadata
              -> Either VerificationError TrustedMetadata

-- Queries
getTargetInfo :: TargetName -> TrustedMetadata -> Maybe (Trusted FileInfo)
needsRootUpdate :: FileInfo -> TrustedMetadata -> Bool
needsSnapshotUpdate :: FileInfo -> TrustedMetadata -> Bool

-- Lower-level verification
verifyRole :: Root -> RoleName -> Signed a -> Either VerificationError (Verified a)
verifyDelegation :: Targets -> RoleName -> Signed Targets
                 -> Either VerificationError (Verified Targets)
```

**What moves here**:
- Verification logic from `Hackage.Security.Client.Verify`
- Trust tracking (simplified from `Hackage.Security.Trusted`)
- Signature verification functions
- Expiration checking
- Version checking

---

### Layer 3: Repository (Middle Layer)
**Purpose**: Download, cache, and provide files

**Module**: `Hackage.Security.Client.Repository`

**Responsibilities**:
- Abstract repository access (HTTP, local, etc.)
- Manage local cache
- Handle mirrors
- Download files with size limits
- NO verification (just delivery)

**Key Types**:
```haskell
module Hackage.Security.Client.Repository where

-- Repository configuration
data RepoConfig = RepoConfig {
    repoMetadataURL :: URI
  , repoTargetsURL :: URI
  , repoCacheDir :: Path Absolute
  , repoLimits :: Limits
  , repoLayout :: RepoLayout
  , repoTransport :: Transport
  }

data Limits = Limits {
    maxRootSize :: Int64
  , maxTimestampSize :: Int64
  , maxSnapshotSize :: Int64
  , maxTargetsSize :: Int64
  , maxRootRotations :: Int
  }

-- Repository handle
data Repository = Repository {
    repoConfig :: RepoConfig
  , repoMirrors :: IORef (Maybe [Mirror])
  }

-- Operations
newRepository :: RepoConfig -> IO Repository

-- Fetch metadata (raw bytes)
fetchTimestamp :: Repository -> IO ByteString
fetchRoot :: Repository -> Maybe FileInfo -> IO ByteString
fetchSnapshot :: Repository -> FileInfo -> IO ByteString
fetchTargets :: Repository -> RoleName -> FileInfo -> IO ByteString

-- Fetch target files
fetchTarget :: Repository -> TargetName -> FileInfo -> IO ByteString
streamTarget :: Repository -> TargetName -> FileInfo -> IO Handle

-- Cache operations
getCachedRoot :: Repository -> IO (Maybe ByteString)
getCachedTimestamp :: Repository -> IO (Maybe ByteString)
getCachedSnapshot :: Repository -> IO (Maybe ByteString)
cacheMetadata :: Repository -> CachedFile -> ByteString -> IO ()
clearCache :: Repository -> IO ()

-- Index operations
openIndex :: Repository -> IO IndexHandle
data IndexHandle = IndexHandle { ... }
closeIndex :: IndexHandle -> IO ()
```

**What moves here**:
- Current `Hackage.Security.Client.Repository` (simplified)
- Remove verification logic (that goes to Layer 2)
- Keep only download/cache operations
- Add streaming support

---

### Layer 4: Index (Middle Layer)
**Purpose**: Efficient access to package index

**Module**: `Hackage.Security.Client.Index`

**Responsibilities**:
- Parse and query package index
- Provide direct access (not callbacks)
- Lazy evaluation of index entries
- Cache tar index for fast lookup

**Key Types**:
```haskell
module Hackage.Security.Client.Index where

-- Index handle
data Index = Index {
    indexDirectory :: Directory
  , indexTarHandle :: Handle
  , indexTarIndex :: Tar.TarIndex
  , indexLayout :: IndexLayout
  }

-- Direct access API (replace callbacks)
openIndex :: Repository -> IO Index
closeIndex :: Index -> IO ()

-- Queries
lookupPackage :: PackageIdentifier -> Index -> IO (Maybe PackageEntry)
lookupCabal :: PackageIdentifier -> Index -> IO (Maybe ByteString)
lookupTargets :: PackageIdentifier -> Index -> IO (Maybe (Signed Targets))

-- Enumeration
allPackages :: Index -> IO [PackageIdentifier]
packageEntries :: Index -> IO [(PackageIdentifier, PackageEntry)]

-- Entry type
data PackageEntry = PackageEntry {
    entryCabal :: ByteString
  , entryTargets :: Maybe (Signed Targets)
  , entryPreferences :: Maybe ByteString
  }
```

**What moves here**:
- Index operations from `Hackage.Security.Client`
- Replace callback API with direct access
- Keep lazy evaluation
- Simplify API

---

### Layer 5: Client/Updater (Top Layer)
**Purpose**: High-level TUF client workflow

**Module**: `Hackage.Security.Client`

**Responsibilities**:
- Orchestrate update process
- Manage TrustedMetadata state
- Provide user-facing API
- Handle update errors and retries

**Key Types**:
```haskell
module Hackage.Security.Client where

-- Client state
data Client = Client {
    clientRepo :: Repository
  , clientTrusted :: IORef TrustedMetadata
  , clientIndex :: IORef (Maybe Index)
  }

-- Initialization
newClient :: RepoConfig -> Signed Root -> IO Client
loadClient :: RepoConfig -> IO Client  -- Load from cache

-- Explicit update steps
data UpdateResult =
    UpdateAvailable UpdateInfo
  | NoUpdates
  | NeedsRootRotation FileInfo

data UpdateInfo = UpdateInfo {
    updatedRoot :: Bool
  , updatedTimestamp :: Bool
  , updatedSnapshot :: Bool
  , updatedTargets :: Bool
  , updatedIndex :: Bool
  }

-- Step-by-step updates
checkTimestamp :: Client -> IO UpdateResult
checkSnapshot :: Client -> IO UpdateResult
checkTargets :: Client -> IO UpdateResult
checkIndex :: Client -> IO UpdateResult

-- Or all-in-one (replaces checkForUpdates)
refresh :: Client -> IO UpdateInfo
refresh :: Client -> IO UpdateInfo
refresh client = do
    -- 1. Update root if needed
    rootResult <- checkAndUpdateRoot client

    -- 2. Update timestamp
    tsResult <- checkAndUpdateTimestamp client

    -- 3. Update snapshot
    ssResult <- checkAndUpdateSnapshot client

    -- 4. Update targets
    tgResult <- checkAndUpdateTargets client

    -- 5. Update index
    idxResult <- checkAndUpdateIndex client

    return $ UpdateInfo {
        updatedRoot = rootResult
      , updatedTimestamp = tsResult
      , updatedSnapshot = ssResult
      , updatedTargets = tgResult
      , updatedIndex = idxResult
      }

-- Target operations
getTargetInfo :: TargetName -> Client -> IO (Maybe (Trusted FileInfo))
downloadTarget :: TargetName -> Path Absolute -> Client -> IO ()
streamTarget :: TargetName -> Client -> IO (Maybe Handle)

-- Index access
withIndex :: Client -> (Index -> IO a) -> IO a
getPackageInfo :: PackageIdentifier -> Client -> IO (Maybe PackageEntry)

-- Bootstrap
bootstrap :: RepoConfig -> [KeyId] -> KeyThreshold -> IO Client
```

**What moves here**:
- High-level API from current `Hackage.Security.Client`
- Simplified update logic using Layer 2 and 3
- State management
- Error handling and retries

---

## Layer Dependencies

```
Layer 5: Client/Updater
         ↓ (uses)
    ┌────┴────┬──────────┐
    ↓         ↓          ↓
Layer 4:   Layer 3:   Layer 2:
Index      Repository Verification/Trusted
    ↓         ↓          ↓
    └────┬────┴──────────┘
         ↓ (all use)
Layer 1: Schema
```

**Dependency Rules**:
- Layer 1 (Schema): No dependencies, pure
- Layer 2 (Trusted): Depends only on Schema
- Layer 3 (Repository): Depends only on Schema (for types)
- Layer 4 (Index): Depends on Schema and Repository
- Layer 5 (Client): Depends on all layers

---

## Example: Refactored Update Flow

### Current (Monolithic)
```haskell
-- Everything in one function
checkForUpdates :: Repository down -> Maybe UTCTime -> IO HasUpdates
checkForUpdates rep mNow = do
    -- Download timestamp
    -- Verify timestamp
    -- Download snapshot
    -- Verify snapshot
    -- Check root hash
    -- Maybe download root
    -- Maybe verify root
    -- Download index
    -- Verify index
    -- Handle errors by retrying...
    -- Return HasUpdates or NoUpdates
```

### Proposed (Layered)
```haskell
-- Layer 2: Verification only
updateTimestamp :: ByteString -> TrustedMetadata
                -> Either VerificationError TrustedMetadata
updateTimestamp rawTS trusted = do
    -- Parse
    ts <- parseTimestamp rawTS
    -- Verify signature
    verifyRole (trustedRoot trusted) "timestamp" ts
    -- Check version
    checkVersion (trustedTimestamp trusted) ts
    -- Check expiration
    checkExpiration (trustedRefTime trusted) ts
    -- Return new trusted state
    return $ trusted { trustedTimestamp = Just (Trusted ts) }

-- Layer 3: Repository only (no verification)
fetchTimestamp :: Repository -> IO ByteString
fetchTimestamp repo = do
    -- Try cache first
    cached <- getCachedTimestamp repo
    case cached of
        Just ts -> return ts
        Nothing -> do
            -- Download from remote
            ts <- downloadFile repo "timestamp.json" (maxTimestampSize $ repoLimits $ repoConfig repo)
            -- Cache it
            cacheMetadata repo CachedTimestamp ts
            return ts

-- Layer 5: Client orchestration
checkAndUpdateTimestamp :: Client -> IO Bool
checkAndUpdateTimestamp client = do
    -- Fetch raw data (Layer 3)
    rawTS <- fetchTimestamp (clientRepo client)

    -- Verify and update trusted state (Layer 2)
    trusted <- readIORef (clientTrusted client)
    case updateTimestamp rawTS trusted of
        Left err -> throwIO err
        Right trusted' -> do
            writeIORef (clientTrusted client) trusted'
            return True
```

---

## Migration Strategy

### Phase 1: Extract Schema Layer
**Goal**: Create pure metadata layer

**Steps**:
1. Create new `Hackage.Security.TUF.Schema` module
2. Move metadata types without changing them
3. Extract pure accessor functions
4. Remove verification logic
5. Add basic construction functions
6. Ensure existing API still works via re-exports

**Changes**:
- New module: `Hackage.Security.TUF.Schema`
- No breaking changes (re-export from old locations)

**Testing**:
- All existing tests should pass
- Add tests for new schema functions

---

### Phase 2: Extract Trusted Layer
**Goal**: Separate verification from everything else

**Steps**:
1. Create `Hackage.Security.Client.Trusted` module
2. Define `TrustedMetadata` state type
3. Implement `updateRoot`, `updateTimestamp`, etc.
4. Extract verification logic from current code
5. Keep `Trusted` type but simplify its usage
6. Make verification pure (no IO)

**Changes**:
- New module: `Hackage.Security.Client.Trusted`
- Internal refactoring only
- Old API still works

**Testing**:
- Test verification logic in isolation
- Property tests for security invariants
- Test state transitions

---

### Phase 3: Simplify Repository Layer
**Goal**: Repository only downloads, doesn't verify

**Steps**:
1. Remove verification from `Repository`
2. Simplify `RemoteFile` types
3. Add `Limits` configuration type
4. Add streaming support
5. Clean up cache operations
6. Remove `Verify` monad (replaced by simpler IO)

**Changes**:
- Modified: `Hackage.Security.Client.Repository`
- Breaking: Repository interface changes
- But old API can wrap new interface

**Testing**:
- Test download operations
- Test caching
- Test mirrors
- Test error handling

---

### Phase 4: Refactor Index Layer
**Goal**: Replace callbacks with direct access

**Steps**:
1. Create `Hackage.Security.Client.Index` module
2. Implement `Index` handle type
3. Provide direct access functions
4. Remove callback-based API
5. Keep lazy evaluation
6. Optimize common operations

**Changes**:
- New module: `Hackage.Security.Client.Index`
- Breaking: Index API changes
- Provide migration guide

**Testing**:
- Test index queries
- Test lazy evaluation
- Performance benchmarks
- Compare with callback API

---

### Phase 5: Refactor Client Layer
**Goal**: Provide clean high-level API

**Steps**:
1. Create new `Client` type with explicit state
2. Implement step-by-step update functions
3. Implement `refresh` as composition of steps
4. Remove `checkForUpdates` (or make it call `refresh`)
5. Simplify error handling
6. Add logging/observability

**Changes**:
- Modified: `Hackage.Security.Client`
- Breaking: Main API changes
- Provide migration guide and compatibility layer

**Testing**:
- Integration tests
- Test update scenarios
- Test error recovery
- Test with real repositories

---

### Phase 6: Documentation and Examples
**Goal**: Help users migrate

**Steps**:
1. Write migration guide
2. Update Haddock documentation
3. Create example programs
4. Write tutorial
5. Update README

**Deliverables**:
- Migration guide (old API → new API)
- Tutorial for new users
- Example programs
- Updated documentation

---

## Benefits of Layered Design

### 1. Testability
- Each layer can be tested independently
- Mock lower layers for testing higher layers
- Pure verification logic easy to test
- Property-based testing for invariants

### 2. Extensibility
- Add features at appropriate layer
- New repository backends (Layer 3)
- New verification policies (Layer 2)
- New client workflows (Layer 5)

### 3. Observability
- Log at each layer
- See exact step in update process
- Debug verification failures
- Monitor download performance

### 4. Reusability
- Use Schema layer in server code
- Use Trusted layer for custom workflows
- Use Repository layer for other tools
- Mix and match layers

### 5. Clarity
- Clear responsibility for each layer
- Obvious where to add features
- Easier to understand codebase
- Better documentation

---

## Comparison with Other Designs

### vs. go-tuf
**Similarities**:
- Layered architecture (metadata → trusted → updater)
- Explicit state management (TrustedMetadata)
- Separate verification from download

**Differences**:
- Keep Haskell type safety (no generics needed)
- Use types instead of runtime checks where possible
- Simpler trust tracking (Trusted type)
- No need for separate config package

### vs. tough
**Similarities**:
- Direct index access (no callbacks)
- Streaming support
- Builder pattern for configuration (RepoConfig)

**Differences**:
- Synchronous (no async/await)
- Separate layers more explicitly
- No modal editing (not needed for client)
- Keep type-level trust tracking

### vs. Current hackage-security
**Preserved**:
- Strong type safety
- Trust tracking at type level
- Security properties
- Existing functionality

**Improved**:
- Clear layer boundaries
- Explicit state management
- Step-by-step updates
- Direct index access
- Better extensibility

---

## Open Questions

### 1. Backward Compatibility
**Question**: How much backward compatibility do we need?

**Options**:
- A. Full compatibility via shim layer (more work)
- B. Breaking changes with migration guide (cleaner)
- C. New modules alongside old (temporary)

**Recommendation**: Option C during transition, then B

### 2. Trust Tracking
**Question**: Keep type-level `Trusted` or move to runtime?

**Options**:
- A. Keep `Trusted` type wrapper (current approach)
- B. Runtime tracking only (simpler API)
- C. Hybrid (Trusted for critical paths)

**Recommendation**: Option C - simpler than current but keep for critical operations

### 3. Error Handling
**Question**: Keep checked exceptions or use different approach?

**Options**:
- A. Keep `Throws` constraint (current)
- B. Use `ExceptT` monad
- C. Use plain `Either` returns

**Recommendation**: Option C for verification, A for I/O operations

### 4. State Management
**Question**: `IORef` vs `StateT` vs explicit passing?

**Options**:
- A. `IORef` (mutable state)
- B. `StateT` monad (pure state)
- C. Explicit passing (functional)

**Recommendation**: Option A for Client, C for Trusted layer

---

## Success Criteria

1. **All existing functionality preserved**
   - Can do everything current API can do
   - Same security guarantees
   - Same or better performance

2. **Clearer code organization**
   - Each layer has single responsibility
   - Dependencies only go down
   - Easy to find relevant code

3. **Better testing**
   - Can test layers independently
   - Property tests for security invariants
   - Integration tests for workflows

4. **Improved user experience**
   - Simpler API for common cases
   - More control for advanced cases
   - Better error messages
   - Good documentation

5. **Easier to extend**
   - Can add features without modifying core
   - Clear place for new functionality
   - Can swap implementations of layers

---

## Timeline Estimate

- **Phase 1** (Schema): 1-2 weeks
- **Phase 2** (Trusted): 2-3 weeks
- **Phase 3** (Repository): 2-3 weeks
- **Phase 4** (Index): 1-2 weeks
- **Phase 5** (Client): 2-3 weeks
- **Phase 6** (Docs): 1-2 weeks

**Total**: 9-15 weeks for complete refactoring

**Note**: Can be done incrementally while maintaining backward compatibility
