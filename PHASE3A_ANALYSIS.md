# Phase 3a: Repository Layer Analysis

## Executive Summary

The Repository layer is responsible for downloading files and managing cache. Currently, it's tightly coupled with the Verify monad and contains embedded `Trusted FileInfo` for file verification.

**Key Finding**: The Repository layer has minimal verification logic itself - verification happens elsewhere. The main coupling is:
1. **Verify monad** - used for resource management (cleanup/finalization)
2. **Trusted FileInfo** - embedded in RemoteFile types for size limits

**Recommendation**: We can add a simplified API alongside the existing one without breaking changes.

---

## Current Repository Operations

### Core Repository Type

```haskell
data Repository down = Repository {
    repGetRemote :: forall fs typ.
        (Throws SomeRemoteError) =>
        AttemptNr ->
        RemoteFile fs typ ->
        Verify (Some (HasFormat fs), down typ)
    -- ^ Download file from remote (uses Verify monad)

    , repGetCached :: CachedFile -> IO (Maybe (Path Absolute))
    -- ^ Get cached file if available (pure IO)

    , repGetCachedRoot :: IO (Path Absolute)
    -- ^ Get cached root (always available) (pure IO)

    , repClearCache :: IO ()
    -- ^ Clear cache (pure IO)

    , repWithIndex :: forall a. (Handle -> IO a) -> IO a
    -- ^ Open index tarball for reading (pure IO)

    , repGetIndexIdx :: IO Tar.TarIndex
    -- ^ Read index index (pure IO)

    , repLockCache :: IO () -> IO ()
    -- ^ Lock cache during updates (pure IO)

    , repWithMirror :: forall a. Maybe [Mirror] -> IO a -> IO a
    -- ^ Mirror selection and retry logic (pure IO)

    , repLog :: LogMessage -> IO ()
    -- ^ Logging (pure IO)

    , repLayout :: RepoLayout
    , repIndexLayout :: IndexLayout
    , repDescription :: String
}
```

### Operations Using Verify Monad

**Only ONE operation** uses the Verify monad:
- `repGetRemote` - Downloads files from remote repository

All other operations use plain `IO` monad.

---

## RemoteFile Types (Current)

```haskell
data RemoteFile :: Type -> Type -> Type where
    RemoteTimestamp :: RemoteFile (FormatUn :- ()) Metadata
    -- No file info (timestamp size not known in advance)

    RemoteRoot :: Maybe (Trusted FileInfo) -> RemoteFile (FormatUn :- ()) Metadata
    -- Optional file info (may not be available during bootstrap)

    RemoteSnapshot :: Trusted FileInfo -> RemoteFile (FormatUn :- ()) Metadata
    -- Required file info (from timestamp)

    RemoteMirrors :: Trusted FileInfo -> RemoteFile (FormatUn :- ()) Metadata
    -- Required file info (from snapshot)

    RemoteIndex :: HasFormat fs FormatGz ->
                   Formats fs (Trusted FileInfo) ->
                   RemoteFile fs Binary
    -- Required file info (from snapshot)

    RemotePkgTarGz :: PackageIdentifier ->
                      Trusted FileInfo ->
                      RemoteFile (FormatGz :- ()) Binary
    -- Required file info (from targets)
```

**Analysis**:
- `Trusted FileInfo` is used for **size limits** (endless data attack protection)
- File info is NOT verified in Repository layer itself
- Verification happens in Client layer after download

---

## CachedFile Types (Current)

```haskell
data CachedFile =
    CachedTimestamp
  | CachedRoot
  | CachedSnapshot
  | CachedMirrors
  deriving (Eq, Ord, Show)
```

**Analysis**:
- Simple enumeration type
- No verification dependencies
- Works fine as-is for cache identification

**Missing**: Cache entries for:
- Index tarball
- Targets files
- Package files

---

## Verify Monad Analysis

```haskell
newtype Verify a = Verify {
    unVerify :: ReaderT (IORef Cleanup, IORef Finaliser) IO a
}

-- Two handlers:
-- 1. Cleanup: Always runs (close files, delete temp files)
-- 2. Finaliser: Only runs on success (move to cache)
```

**Purpose**:
- Resource management (temp files, handles)
- Atomic operations (only cache on verification success)
- Exception safety (always cleanup temp files)

**Why it's used**:
1. Download to temp file
2. If verification succeeds → move to cache (finaliser)
3. If verification fails → delete temp file (cleanup)
4. Always close handles (cleanup)

**Replacement Strategy**:
- Can use `bracket` / `finally` for resource management
- Can use explicit cache operations instead of finalisers
- Simpler for download-only operations

---

## Verification Logic in Repository

**Finding**: Repository has NO verification logic!

Verification happens in:
- `Hackage.Security.Client` - high-level verification workflow
- `Hackage.Security.Trusted` - signature verification
- `Hackage.Security.Client.Trusted` - our new pure verification (Phase 2)

Repository only:
- Uses `Trusted FileInfo` for size limits
- Moves files to cache if verification succeeds (via Verify monad)
- Does NOT check signatures
- Does NOT check hashes

---

## Dependency Diagram

```
Repository Layer
    │
    ├─→ Verify Monad (for repGetRemote only)
    │     └─→ Resource management (cleanup/finaliser)
    │
    ├─→ RemoteFile types
    │     └─→ Trusted FileInfo (for size limits)
    │
    ├─→ HttpLib / Transport
    │     └─→ Actual HTTP download
    │
    ├─→ Cache operations
    │     └─→ File system operations
    │
    └─→ Logging, Mirrors
          └─→ Pure IO operations
```

---

## What Needs to Change

### For Phase 3b: Simplified Download Types

1. **Create DownloadRequest** (replace RemoteFile for simple downloads):
   ```haskell
   data DownloadRequest = DownloadRequest {
       downloadPath :: RepoPath
     , downloadFormat :: Format
     , downloadMaxSize :: Maybe Int64  -- No Trusted wrapper
     , downloadDescription :: String
   }
   ```

2. **Extend CacheKey** (replace CachedFile):
   ```haskell
   data CacheKey =
       CachedRoot
     | CachedTimestamp
     | CachedSnapshot
     | CachedMirrors
     | CachedTargets TargetPath  -- NEW
     | CachedIndex               -- NEW
     | CachedPackage PackageIdentifier  -- NEW
   ```

3. **Create Limits** type:
   ```haskell
   data Limits = Limits {
       maxRootSize :: Int64
     , maxTimestampSize :: Int64
     , maxSnapshotSize :: Int64
     , maxMirrorsSize :: Int64
     , maxTargetsSize :: Int64
     , maxIndexSize :: Int64
   }
   ```

### For Phase 3c: Simple Download Functions

Add new functions to Repository (don't replace existing):

```haskell
-- Simple download (no Verify monad)
downloadFile :: Repository -> DownloadRequest -> IO ByteString

-- With cache
downloadWithCache :: Repository -> CacheKey -> DownloadRequest -> IO ByteString

-- To specific file
downloadToFile :: Repository -> DownloadRequest -> Path Absolute -> IO ()
```

**Strategy**:
- Implement using existing `repGetRemote` infrastructure
- Handle cleanup explicitly with `bracket`
- Don't use Verify monad finalisers
- Return raw bytes (no verification)

---

## What Can Stay As-Is

1. **repGetCached** - Already pure IO, works fine
2. **repClearCache** - Already pure IO, works fine
3. **repWithIndex** - Already pure IO, works fine
4. **repGetIndexIdx** - Already pure IO, works fine
5. **repLockCache** - Already pure IO, works fine
6. **repWithMirror** - Already pure IO, works fine
7. **repLog** - Already pure IO, works fine
8. **HttpLib interface** - Transport layer is fine
9. **Cache layout** - File system structure is fine

---

## Recommendations for Phase 3b

### Priority 1: Create Types (Phase 3b)

✅ **Do This**:
- Create `Hackage.Security.Client.Repository.Download` module
- Define `DownloadRequest`, `CacheKey`, `Limits` types
- Pure data types, no dependencies on Verify or Trusted

❌ **Don't Do This**:
- Don't modify existing RemoteFile types
- Don't modify existing Repository record
- Don't remove anything

### Priority 2: Implementation Strategy (Phase 3c)

✅ **Do This**:
- Add new download functions that use DownloadRequest
- Implement with `bracket` instead of Verify monad
- Reuse existing HttpLib / transport layer
- Keep it simple: download + size check + return bytes

❌ **Don't Do This**:
- Don't try to replace Verify monad everywhere
- Don't modify repGetRemote
- Don't break existing code

### Priority 3: Integration (Phase 3e)

✅ **Do This**:
- Show how Phase 2 Trusted layer uses new download functions
- Document: `downloadFile repo request >>= updateTimestamp`
- Provide migration examples

---

## Risk Assessment

### Low Risk ✅
- Adding new types (no changes to existing code)
- Adding new download functions (alongside existing)
- Documentation and examples

### Medium Risk ⚠️
- Implementing download functions (need to handle errors correctly)
- Size limit enforcement (must be as secure as current)
- Cache operations (must be atomic)

### High Risk ❌ (NOT doing in Phase 3)
- Removing Verify monad from existing code
- Modifying Repository record type
- Breaking existing Client code

---

## Conclusion

**Phase 3a Complete**: Repository layer is well-structured and mostly pure IO already. Only `repGetRemote` uses Verify monad for resource management.

**Path Forward**:
1. **Phase 3b**: Create simplified types (DownloadRequest, CacheKey, Limits)
2. **Phase 3c**: Add simple download functions alongside existing
3. **Phase 3d**: Add cache helpers using CacheKey
4. **Phase 3e**: Document integration with Phase 2 Trusted layer

**No Breaking Changes**: Everything adds to existing API, nothing is removed.

**Next Step**: Proceed to Phase 3b - Create Simplified Download Types
