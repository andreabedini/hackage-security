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

**Challenge**: Phase 2 is significantly more complex than Phase 1 because verification is deeply integrated with JSON parsing, KeyEnv management, and the I/O layer. This phase requires breaking down into smaller sub-phases.

#### Phase 2a: Extract JSON Parsing Utilities
**Goal**: Make JSON parsing usable without Repository/IO context

**Steps**:
1. Create helper functions in `Hackage.Security.JSON` for parsing with explicit KeyEnv
2. Add parsing functions that work with `Either DeserializationError` instead of monadic contexts
3. Separate KeyEnv extraction from JSON parsing
4. Create pure versions of `parseJSON_Keys_Layout` and `parseJSON_Keys_NoLayout`

**Changes**:
- Modified: `Hackage.Security.JSON`
- Add: `parseWithKeys :: KeyEnv -> RepoLayout -> ByteString -> Either DeserializationError (Signed a)`
- No breaking changes (add alongside existing functions)

**Testing**:
- Test parsing with explicit KeyEnv
- Test error handling for malformed JSON
- Ensure existing code still works

**Estimated effort**: 3-5 days

---

#### Phase 2b: Define TrustedMetadata State Type
**Goal**: Create the core state type for tracking verified metadata

**Steps**:
1. Create `Hackage.Security.Client.Trusted.Types` module
2. Define `TrustedMetadata` record type
3. Define `newTrustedMetadata` bootstrap function
4. Add query functions: `getTargetInfo`, `needsRootUpdate`, `needsSnapshotUpdate`
5. Add helper functions for accessing trusted metadata

**Key Types**:
```haskell
module Hackage.Security.Client.Trusted.Types where

-- Core state type
data TrustedMetadata = TrustedMetadata {
    trustedRoot :: Trusted Root
  , trustedTimestamp :: Maybe (Trusted Timestamp)
  , trustedSnapshot :: Maybe (Trusted Snapshot)
  , trustedTargets :: Map TargetPath (Trusted Targets)
  , trustedRefTime :: Maybe UTCTime
  , trustedRepoLayout :: RepoLayout
  }

-- Bootstrap from trusted root
newTrustedMetadata :: RepoLayout -> Maybe UTCTime -> Signed Root
                   -> Either VerificationError TrustedMetadata

-- Query functions
getTargetInfo :: TargetPath -> TrustedMetadata -> Maybe (Trusted FileInfo)
needsRootUpdate :: FileInfo -> TrustedMetadata -> Bool
needsSnapshotUpdate :: FileInfo -> TrustedMetadata -> Bool
getCurrentRoot :: TrustedMetadata -> Trusted Root
getCurrentSnapshot :: TrustedMetadata -> Maybe (Trusted Snapshot)
```

**Changes**:
- New module: `Hackage.Security.Client.Trusted.Types`
- Pure data types only, no verification logic yet
- No dependencies on existing Client code

**Testing**:
- Test state construction
- Test query functions
- Test bootstrap process
- Property: bootstrap always succeeds with valid root

**Estimated effort**: 2-3 days

---

#### Phase 2c: Extract Pure Verification Functions
**Goal**: Create pure verification functions that work with TrustedMetadata

**Steps**:
1. Create `Hackage.Security.Client.Trusted.Verify` module
2. Extract signature verification logic from `Hackage.Security.Trusted.TCB`
3. Implement `verifyRoot`, `verifyTimestamp`, `verifySnapshot`, `verifyTargets`
4. Each function takes `ByteString` and returns `Either VerificationError a`
5. Use existing `verifyRole'` and `VerifyRole` typeclass
6. Handle version checking, expiration, and signature verification

**Key Functions**:
```haskell
module Hackage.Security.Client.Trusted.Verify where

-- Verify and parse metadata from raw bytes
verifyRoot :: TrustedMetadata -> ByteString
           -> Either VerificationError (SignaturesVerified Root)

verifyTimestamp :: TrustedMetadata -> ByteString
                -> Either VerificationError (SignaturesVerified Timestamp)

verifySnapshot :: TrustedMetadata -> ByteString
               -> Either VerificationError (SignaturesVerified Snapshot)

verifyTargets :: TrustedMetadata -> TargetPath -> ByteString
              -> Either VerificationError (SignaturesVerified Targets)

-- Lower-level: verify against specific role spec
verifyWithRoleSpec :: HasHeader a
                   => RoleSpec a -> TargetPath -> Maybe FileVersion
                   -> Maybe UTCTime -> Signed a
                   -> Either VerificationError (SignaturesVerified a)
```

**Changes**:
- New module: `Hackage.Security.Client.Trusted.Verify`
- Extract logic from current `Hackage.Security.Trusted`
- No breaking changes to existing API

**Testing**:
- Test each verification function independently
- Test signature verification
- Test version checking
- Test expiration checking
- Property: verified metadata has valid signatures
- Property: version must increase or stay same

**Estimated effort**: 5-7 days

---

#### Phase 2d: Implement Update Functions
**Goal**: Create state update functions that combine parsing and verification

**Steps**:
1. Create `Hackage.Security.Client.Trusted` main module
2. Implement `updateRoot`, `updateTimestamp`, `updateSnapshot`, `updateTargets`
3. Each function takes `ByteString` and `TrustedMetadata`, returns new state
4. Combine Phase 2a parsing + Phase 2c verification + Phase 2b state updates
5. Handle root rotation (verify with both old and new keys)
6. Handle file info verification (hash checking)

**Key Functions**:
```haskell
module Hackage.Security.Client.Trusted where

-- Update operations (parse + verify + update state)
updateRoot :: ByteString -> TrustedMetadata
           -> Either VerificationError TrustedMetadata

updateTimestamp :: ByteString -> TrustedMetadata
                -> Either VerificationError TrustedMetadata

updateSnapshot :: ByteString -> TrustedMetadata
               -> Either VerificationError TrustedMetadata

updateTargets :: TargetPath -> ByteString -> TrustedMetadata
              -> Either VerificationError TrustedMetadata

-- Verify file info matches what's in trusted metadata
verifyFileInfo :: Trusted FileInfo -> ByteString -> Bool

-- Re-export query functions from .Types
module Hackage.Security.Client.Trusted (
    TrustedMetadata(..)
  , newTrustedMetadata
  , updateRoot
  , updateTimestamp
  , updateSnapshot
  , updateTargets
  , getTargetInfo
  , needsRootUpdate
  , needsSnapshotUpdate
  ) where
```

**Implementation Notes**:
1. Root update requires special handling:
   - Verify with OLD root keys (cross-signature)
   - Verify with NEW root keys (self-signature)
   - Update trusted root in state

2. Timestamp update:
   - Parse with current root's keys
   - Verify signatures
   - Check version >= previous version (if exists)
   - Check not expired

3. Snapshot update:
   - Must have timestamp first
   - Parse with current root's keys
   - Verify file info matches timestamp's snapshot info
   - Update state

4. Targets update:
   - Must have snapshot first
   - May be delegated role (need delegation verification)
   - Parse and verify
   - Update state

**Changes**:
- New module: `Hackage.Security.Client.Trusted`
- Combines all Phase 2 sub-modules
- No breaking changes (new API alongside existing)

**Testing**:
- Test complete update workflows
- Test root rotation
- Test error cases (expired, wrong version, bad signature)
- Test file info verification
- Integration tests with real metadata
- Property: state transitions preserve security invariants

**Estimated effort**: 7-10 days

---

#### Phase 2e: Integration with Existing Code
**Goal**: Make new Trusted layer usable from existing Client code

**Steps**:
1. Add compatibility functions in existing modules
2. Create adapter functions that bridge old and new APIs
3. Document migration path for users
4. Add examples showing both old and new usage
5. Ensure all existing tests pass

**Changes**:
- Modified: `Hackage.Security.Client` (add compatibility layer)
- Modified: `Hackage.Security.Trusted` (re-export new functions)
- No breaking changes

**Testing**:
- All existing tests must pass
- Add tests for compatibility layer
- Test migration examples

**Estimated effort**: 3-5 days

---

### Phase 2 Summary

**Total Estimated Effort**: 20-30 days (4-6 weeks)

**Key Deliverables**:
1. `Hackage.Security.JSON` - Enhanced with pure parsing functions
2. `Hackage.Security.Client.Trusted.Types` - State type definitions
3. `Hackage.Security.Client.Trusted.Verify` - Pure verification functions
4. `Hackage.Security.Client.Trusted` - Complete update API
5. Compatibility layer for existing code
6. Comprehensive test suite

**Dependencies Resolved**:
- Phase 2a solves the JSON parsing context problem
- Phase 2b creates clean state management
- Phase 2c extracts reusable verification logic
- Phase 2d combines everything into usable API
- Phase 2e ensures backward compatibility

**Risks and Mitigation**:
- **Risk**: KeyEnv management complexity
  - **Mitigation**: Phase 2a makes it explicit
- **Risk**: Breaking existing code
  - **Mitigation**: Phase 2e compatibility layer
- **Risk**: Missing edge cases in verification
  - **Mitigation**: Comprehensive property-based tests

**Testing Strategy**:
- Unit tests for each sub-phase
- Property-based tests for security invariants
- Integration tests with real TUF metadata
- Regression tests for existing functionality

---

### Phase 3: Simplify Repository Layer
**Goal**: Repository only downloads, doesn't verify

**Challenge**: Phase 3 involves removing verification from the Repository layer and simplifying it to focus solely on download/cache operations. This requires careful refactoring as the Verify monad is deeply embedded in the current implementation.

**Overall Strategy**: Rather than immediately removing verification, we'll add a simplified parallel API that Phase 2's Trusted layer can use, then document migration path.

#### Phase 3a: Analyze Current Repository Dependencies
**Goal**: Understand what needs to change and what can stay

**Steps**:
1. Map all current Repository operations and their dependencies
2. Identify which operations use the Verify monad
3. Document what verification logic is in Repository (should be minimal)
4. Understand RemoteFile types and their Trusted FileInfo parameters
5. Identify cache operations and their dependencies

**Deliverables**:
- Dependency diagram of Repository layer
- List of operations that need refactoring
- List of operations that can stay as-is

**Estimated effort**: 1-2 days

---

#### Phase 3b: Create Simplified Download Types
**Goal**: Define pure download types without verification

**Steps**:
1. Create new file type descriptors without Trusted wrappers
2. Define `DownloadRequest` type for simple downloads
3. Define `CacheKey` type for cache identification
4. Create `Limits` configuration type
5. Keep these types in a new sub-module for clarity

**Key Types**:
```haskell
module Hackage.Security.Client.Repository.Download where

-- Download request (no verification info embedded)
data DownloadRequest = DownloadRequest {
    downloadPath :: RepoPath
  , downloadFormat :: Format
  , downloadMaxSize :: Maybe Int64
  , downloadDescription :: String  -- For error messages
  }

-- Cache identification
data CacheKey =
    CachedRoot
  | CachedTimestamp
  | CachedSnapshot
  | CachedTargets TargetPath
  | CachedIndex

-- Size limits
data Limits = Limits {
    maxRootSize :: Int64
  , maxTimestampSize :: Int64
  , maxSnapshotSize :: Int64
  , maxTargetsSize :: Int64
  }

defaultLimits :: Limits
```

**Changes**:
- New module: `Hackage.Security.Client.Repository.Download`
- Pure data types only
- No dependencies on Verify monad or Trusted types

**Testing**:
- Test type construction
- Test serialization if needed

**Estimated effort**: 2-3 days

---

#### Phase 3c: Add Simple Download Functions
**Goal**: Implement basic download operations without verification

**Steps**:
1. Add `downloadFile :: Repository -> DownloadRequest -> IO ByteString`
2. Add `downloadToFile :: Repository -> DownloadRequest -> Path Absolute -> IO ()`
3. Add `streamFile :: Repository -> DownloadRequest -> IO Handle`
4. These work alongside existing operations (don't replace yet)
5. Use existing HTTP/transport infrastructure

**Key Functions**:
```haskell
module Hackage.Security.Client.Repository.Simple where

-- Simple download (no verification, just fetch bytes)
downloadFile :: Repository -> DownloadRequest -> IO ByteString

-- Download to specific file path
downloadToFile :: Repository -> DownloadRequest -> Path Absolute -> IO ()

-- Streaming download
streamFile :: Repository -> DownloadRequest -> IO Handle

-- Try cache first, then remote
downloadWithCache :: Repository -> CacheKey -> DownloadRequest -> IO ByteString
```

**Changes**:
- New module: `Hackage.Security.Client.Repository.Simple`
- Add alongside existing Repository functions
- No breaking changes to existing API
- Use existing HttpLib, transport layer

**Testing**:
- Test download from remote
- Test size limits
- Test error handling
- Test with mock repository

**Estimated effort**: 3-5 days

---

#### Phase 3d: Simplify Cache Operations
**Goal**: Make cache operations work with CacheKey instead of RemoteFile

**Steps**:
1. Add `getCached :: Repository -> CacheKey -> IO (Maybe ByteString)`
2. Add `setCached :: Repository -> CacheKey -> ByteString -> IO ()`
3. Add `clearCache :: Repository -> IO ()`
4. Add `clearCacheKey :: Repository -> CacheKey -> IO ()`
5. Keep existing cache operations for backward compatibility

**Key Functions**:
```haskell
module Hackage.Security.Client.Repository.Cache where

-- Simple cache operations
getCached :: Repository -> CacheKey -> IO (Maybe ByteString)
setCached :: Repository -> CacheKey -> ByteString -> IO ()
clearCache :: Repository -> IO ()
clearCacheKey :: Repository -> CacheKey -> IO ()

-- Cache paths
cacheKeyPath :: CacheLayout -> CacheKey -> Path Absolute
```

**Changes**:
- New module: `Hackage.Security.Client.Repository.Cache`
- Or add to existing Cache module
- Work alongside existing cache operations

**Testing**:
- Test cache read/write
- Test cache clearing
- Test cache paths

**Estimated effort**: 2-3 days

---

#### Phase 3e: Integration and Documentation
**Goal**: Document how Phase 2 Trusted layer uses simplified Repository

**Steps**:
1. Add examples showing Trusted + Simple Repository usage
2. Document migration from old Repository API
3. Show how to use downloadFile + updateTimestamp together
4. Add performance comparison notes
5. Document that old API still works (no breaking changes)

**Examples**:
```haskell
-- Old way (verification integrated)
checkForUpdates :: Repository -> Maybe UTCTime -> IO HasUpdates

-- New way (separated)
updateWorkflow :: Repository -> TrustedMetadata -> IO TrustedMetadata
updateWorkflow repo meta = do
    -- Download (Repository layer - no verification)
    rawTS <- downloadFile repo timestampRequest

    -- Verify (Trusted layer - pure)
    case updateTimestamp rawTS meta of
        Left err -> throwIO err
        Right meta' -> return meta'
```

**Changes**:
- Enhanced documentation in Repository modules
- Usage examples in module headers
- Migration guide

**Testing**:
- Verify examples compile
- Test integrated workflow
- All existing tests still pass

**Estimated effort**: 2-3 days

---

### Phase 3 Summary

**Total Estimated Effort**: 10-16 days (2-3 weeks)

**Key Deliverables**:
1. `Hackage.Security.Client.Repository.Download` - Pure download types
2. `Hackage.Security.Client.Repository.Simple` - Simple download functions
3. `Hackage.Security.Client.Repository.Cache` - Simplified cache operations
4. Comprehensive integration documentation
5. Migration guide

**Non-Breaking Approach**:
- Add new simplified API alongside existing API
- Existing code continues to work
- New code can use simplified API
- No need to refactor everything at once

**Benefits**:
- Repository layer focuses on download/cache only
- Phase 2 Trusted layer can use simplified downloads
- Easier to test download logic separately
- Can add new repository backends easily
- Streaming support becomes simpler

**Future Work** (not in Phase 3):
- Remove Verify monad entirely (would be breaking)
- Remove old Repository API (would be breaking)
- Migrate existing Client code to use new API (Phase 5)

**Risks and Mitigation**:
- **Risk**: Duplication between old and new API
  - **Mitigation**: New API is small, focused set of functions
- **Risk**: Confusion about which API to use
  - **Mitigation**: Clear documentation and examples
- **Risk**: Testing both APIs
  - **Mitigation**: New API reuses existing infrastructure

---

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

- **Phase 1** (Schema): 1-2 weeks ✓ **COMPLETED**
  - Schema layer successfully extracted
  - All tests passing
  - No breaking changes

- **Phase 2** (Trusted): 4-6 weeks (revised from 2-3 weeks) ✓ **COMPLETED**
  - Phase 2a (JSON Parsing): 3-5 days ✓
  - Phase 2b (State Types): 2-3 days ✓
  - Phase 2c (Verification): 5-7 days ✓
  - Phase 2d (Update Functions): 7-10 days ✓
  - Phase 2e (Integration): 3-5 days ✓
  - Complete Trusted API with ~880 lines of new code
  - All tests passing, zero breaking changes

- **Phase 3** (Repository): 2-3 weeks
  - Phase 3a (Analyze Dependencies): 1-2 days
  - Phase 3b (Download Types): 2-3 days
  - Phase 3c (Download Functions): 3-5 days
  - Phase 3d (Cache Operations): 2-3 days
  - Phase 3e (Integration & Docs): 2-3 days
  - Non-breaking approach: new API alongside existing
- **Phase 4** (Index): 1-2 weeks
- **Phase 5** (Client): 2-3 weeks
- **Phase 6** (Docs): 1-2 weeks

**Revised Total**: 11-17 weeks for complete refactoring (was 9-15 weeks)

**Note**: Can be done incrementally while maintaining backward compatibility

**Progress**: Phase 1 and Phase 2 complete (2 of 6 phases)
