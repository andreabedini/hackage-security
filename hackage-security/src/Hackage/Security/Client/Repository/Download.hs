{- | Phase 3b: Simplified Download Types

This module provides pure data types for describing downloads without
verification dependencies. These types are used by the simplified download
API (Phase 3c) and can be used with the Trusted layer (Phase 2).

Key differences from existing RemoteFile types:
- No Trusted wrappers (just plain Int64 for size limits)
- No GADT complexity (simple data types)
- No embedded verification info
- Clear separation: describe what to download, not how to verify

This is Phase 3b of the layered architecture refactoring described in
DESIGN_LAYERED.md.
-}
module Hackage.Security.Client.Repository.Download (
    -- * Download requests
    DownloadRequest (..),
    DownloadFormat (..),
    makeDownloadRequest,

    -- ** Common download requests
    timestampRequest,
    rootRequest,
    snapshotRequest,
    mirrorsRequest,
    targetsRequest,
    indexRequest,
    packageRequest,

    -- * Cache identification
    CacheKey (..),

    -- * Size limits
    Limits (..),
    defaultLimits,
    noLimits,
) where

import Data.Int (Int64)
import Distribution.Package (PackageIdentifier)
import Prelude

import Hackage.Security.TUF.FileMap (TargetPath (..))
import Hackage.Security.TUF.Layout.Repo (RepoLayout (..))
import Hackage.Security.TUF.Paths (RepoPath)
import Hackage.Security.Util.Path

{-------------------------------------------------------------------------------
  Download requests
-------------------------------------------------------------------------------}

{- | Description of a file to download

This is a pure data type with no verification dependencies. It simply
describes what file to download and what limits to apply.

The Repository layer will use this to download files without needing
to know about verification. The Trusted layer (Phase 2) will handle
verification of the downloaded bytes.
-}
-- | Simple format specification for downloads
data DownloadFormat
    = FormatUncompressed
    | FormatGzipped
    deriving (Show, Eq)

data DownloadRequest = DownloadRequest
    { downloadPath :: RepoPath
    -- ^ Path to the file in the repository
    , downloadFormat :: DownloadFormat
    -- ^ Expected format (compressed or uncompressed)
    , downloadMaxSize :: Maybe Int64
    -- ^ Maximum size in bytes (for endless data attack protection)
    , downloadDescription :: String
    -- ^ Description for error messages and logging
    }
    deriving (Show)

{- | Create a download request from basic parameters

This is the most general constructor. Use the helper functions below
for common metadata files.
-}
makeDownloadRequest ::
    RepoPath ->
    DownloadFormat ->
    Maybe Int64 ->
    String ->
    DownloadRequest
makeDownloadRequest = DownloadRequest

{-------------------------------------------------------------------------------
  Common download requests

  These helpers make it easy to create download requests for standard
  TUF metadata files.
-------------------------------------------------------------------------------}

-- | Download request for timestamp.json
timestampRequest :: RepoLayout -> Maybe Int64 -> DownloadRequest
timestampRequest layout maxSize =
    DownloadRequest
        { downloadPath = repoLayoutTimestamp layout
        , downloadFormat = FormatUncompressed
        , downloadMaxSize = maxSize
        , downloadDescription = "timestamp"
        }

-- | Download request for root.json
rootRequest :: RepoLayout -> Maybe Int64 -> DownloadRequest
rootRequest layout maxSize =
    DownloadRequest
        { downloadPath = repoLayoutRoot layout
        , downloadFormat = FormatUncompressed
        , downloadMaxSize = maxSize
        , downloadDescription = "root"
        }

-- | Download request for snapshot.json
snapshotRequest :: RepoLayout -> Maybe Int64 -> DownloadRequest
snapshotRequest layout maxSize =
    DownloadRequest
        { downloadPath = repoLayoutSnapshot layout
        , downloadFormat = FormatUncompressed
        , downloadMaxSize = maxSize
        , downloadDescription = "snapshot"
        }

-- | Download request for mirrors.json
mirrorsRequest :: RepoLayout -> Maybe Int64 -> DownloadRequest
mirrorsRequest layout maxSize =
    DownloadRequest
        { downloadPath = repoLayoutMirrors layout
        , downloadFormat = FormatUncompressed
        , downloadMaxSize = maxSize
        , downloadDescription = "mirrors"
        }

-- | Download request for targets.json or other targets files
targetsRequest :: RepoLayout -> TargetPath -> Maybe Int64 -> DownloadRequest
targetsRequest layout targetPath maxSize =
    DownloadRequest
        { downloadPath = rootPath (unrootPath targetPath)
        , downloadFormat = FormatUncompressed
        , downloadMaxSize = maxSize
        , downloadDescription = "targets: " ++ show targetPath
        }
  where
    -- Convert TargetPath to RepoPath
    -- This is a simplified version - real implementation may need layout info
    unrootPath :: TargetPath -> Path Unrooted
    unrootPath (TargetPathRepo p) = unrootPath' p
    unrootPath (TargetPathIndex p) = unrootPath' p

    unrootPath' :: Path root -> Path Unrooted
    unrootPath' = castRoot

-- | Download request for index tarball
indexRequest :: RepoLayout -> DownloadFormat -> Maybe Int64 -> DownloadRequest
indexRequest layout format maxSize =
    DownloadRequest
        { downloadPath = case format of
            FormatGzipped -> repoLayoutIndexTarGz layout
            FormatUncompressed -> repoLayoutIndexTar layout
        , downloadFormat = format
        , downloadMaxSize = maxSize
        , downloadDescription = "index"
        }

-- | Download request for a package tarball
packageRequest :: PackageIdentifier -> Maybe Int64 -> DownloadRequest
packageRequest pkgId maxSize =
    DownloadRequest
        { downloadPath = packagePath pkgId
        , downloadFormat = FormatGzipped
        , downloadMaxSize = maxSize
        , downloadDescription = "package: " ++ show pkgId
        }
  where
    -- Simplified package path construction
    -- Real implementation would use proper layout
    packagePath :: PackageIdentifier -> RepoPath
    packagePath pid = rootPath $ fragment $ show pid ++ ".tar.gz"

{-------------------------------------------------------------------------------
  Cache identification
-------------------------------------------------------------------------------}

{- | Key for identifying cached files

This extends the existing CachedFile type to include all file types
we might want to cache.

Unlike CachedFile which only covers metadata, CacheKey covers:
- All TUF metadata files
- Index tarball
- Targets files
- Package files
-}
data CacheKey
    = CachedRoot
    | CachedTimestamp
    | CachedSnapshot
    | CachedMirrors
    | CachedTargets TargetPath
    | CachedIndex
    | CachedPackage PackageIdentifier
    deriving (Eq, Ord, Show)

{-------------------------------------------------------------------------------
  Size limits
-------------------------------------------------------------------------------}

{- | Size limits for different file types

These limits protect against endless data attacks where a malicious
server sends infinite data. Reasonable limits based on typical file sizes.

See defaultLimits for recommended values.
-}
data Limits = Limits
    { maxRootSize :: Int64
    -- ^ Maximum size for root.json (typically a few KB)
    , maxTimestampSize :: Int64
    -- ^ Maximum size for timestamp.json (typically < 1KB)
    , maxSnapshotSize :: Int64
    -- ^ Maximum size for snapshot.json (typically a few KB)
    , maxMirrorsSize :: Int64
    -- ^ Maximum size for mirrors.json (typically a few KB)
    , maxTargetsSize :: Int64
    -- ^ Maximum size for targets.json (can be larger, many targets)
    , maxIndexSize :: Int64
    -- ^ Maximum size for index tarball (can be very large)
    }
    deriving (Show)

{- | Default size limits

These are reasonable limits based on typical Hackage repository sizes.
Clients can adjust these based on their needs.

Current limits:
- Root: 512 KB
- Timestamp: 512 KB
- Snapshot: 512 KB
- Mirrors: 512 KB
- Targets: 10 MB
- Index: 100 MB (Hackage index is ~60MB as of 2024)
-}
defaultLimits :: Limits
defaultLimits =
    Limits
        { maxRootSize = 512 * 1024 -- 512 KB
        , maxTimestampSize = 512 * 1024 -- 512 KB
        , maxSnapshotSize = 512 * 1024 -- 512 KB
        , maxMirrorsSize = 512 * 1024 -- 512 KB
        , maxTargetsSize = 10 * 1024 * 1024 -- 10 MB
        , maxIndexSize = 100 * 1024 * 1024 -- 100 MB
        }

{- | No size limits

Use with caution! This disables endless data attack protection.
Only appropriate for trusted local repositories.
-}
noLimits :: Limits
noLimits =
    Limits
        { maxRootSize = maxBound
        , maxTimestampSize = maxBound
        , maxSnapshotSize = maxBound
        , maxMirrorsSize = maxBound
        , maxTargetsSize = maxBound
        , maxIndexSize = maxBound
        }
