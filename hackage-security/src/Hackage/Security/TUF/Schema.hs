{-# LANGUAGE UndecidableInstances #-}

{- | TUF Schema Layer - Pure metadata types and operations

This module provides the pure schema layer for TUF metadata. It contains:

- Core TUF metadata types (Root, Timestamp, Snapshot, Targets, Signed)
- Supporting types (FileInfo, FileMap, Header, etc.)
- Pure accessor functions
- Construction functions
- JSON serialization/deserialization

This layer has NO I/O operations, NO verification logic, and NO trust tracking.
Those responsibilities belong to higher layers.

This is Phase 1 of the layered architecture refactoring described in DESIGN_LAYERED.md.
-}
module Hackage.Security.TUF.Schema (
    -- * Core metadata types

    -- ** Root
    Root (..),
    RootRoles (..),
    RoleSpec (..),

    -- ** Timestamp
    Timestamp (..),

    -- ** Snapshot
    Snapshot (..),

    -- ** Targets
    Targets (..),
    Delegations (..),
    DelegationSpec (..),

    -- ** Signed
    Signed (..),
    Signatures (..),
    Signature (..),
    UninterpretedSignatures (..),
    PreSignature (..),

    -- * File information
    FileInfo (..),
    FileMap,
    TargetPath (..),
    HashFn (..),
    Hash (..),
    FileLength (..),

    -- * Headers and common types
    Header (..),
    HasHeader (..),
    FileVersion (..),
    FileExpires (..),
    KeyThreshold (..),

    -- * Construction functions

    -- ** Creating metadata
    newRoot,
    newTimestamp,
    newSnapshot,
    newTargets,
    unsigned,

    -- ** Headers
    versionInitial,
    versionIncrement,
    expiresNever,
    expiresInDays,

    -- * Pure accessor functions

    -- ** Timestamp accessors
    timestampSnapshotInfo,

    -- ** Snapshot accessors
    snapshotRootInfo,
    snapshotMirrorsInfo,
    snapshotIndexTarGzInfo,
    snapshotIndexTarInfo,

    -- ** Targets accessors
    targetsLookup,

    -- ** Header accessors
    isExpired,

    -- ** FileInfo accessors
    fileInfoSHA256,
    knownFileInfoEqual,

    -- ** FileMap accessors
    emptyFileMap,
    lookupFileMap,
    insertFileMap,
    fromListFileMap,

    -- ** Signature utilities
    fromPreSignature,
    fromPreSignatures,
    toPreSignature,
    toPreSignatures,

    -- * Re-exports from submodules
    module Hackage.Security.TUF.Patterns,
) where

-- Re-export everything from the existing modules
-- This ensures backward compatibility
import Hackage.Security.TUF.Common
import Hackage.Security.TUF.FileInfo hiding (fileInfo)
import Hackage.Security.TUF.FileMap (FileMap, TargetPath (..))
import qualified Hackage.Security.TUF.FileMap as FileMap
import Hackage.Security.TUF.Header
import Hackage.Security.TUF.Patterns
import Hackage.Security.TUF.Root
import Hackage.Security.TUF.Signed
import Hackage.Security.TUF.Snapshot
import Hackage.Security.TUF.Targets
import Hackage.Security.TUF.Timestamp

-- Additional imports
import Hackage.Security.Key.Env (KeyEnv)
import Prelude

{-------------------------------------------------------------------------------
  Construction functions

  These are pure functions for creating new metadata objects.
  They do NOT perform verification or I/O.
-------------------------------------------------------------------------------}

-- | Create a new Root metadata object
newRoot ::
    FileVersion ->
    FileExpires ->
    KeyEnv ->
    RootRoles ->
    Root
newRoot rootVersion rootExpires rootKeys rootRoles =
    Root
        { rootVersion = rootVersion
        , rootExpires = rootExpires
        , rootKeys = rootKeys
        , rootRoles = rootRoles
        }

-- | Create a new Timestamp metadata object
newTimestamp ::
    FileVersion ->
    FileExpires ->
    FileInfo ->
    Timestamp
newTimestamp timestampVersion timestampExpires timestampInfoSnapshot =
    Timestamp
        { timestampVersion = timestampVersion
        , timestampExpires = timestampExpires
        , timestampInfoSnapshot = timestampInfoSnapshot
        }

-- | Create a new Snapshot metadata object
newSnapshot ::
    FileVersion ->
    FileExpires ->
    FileInfo ->
    FileInfo ->
    FileInfo ->
    Maybe FileInfo ->
    Snapshot
newSnapshot
    snapshotVersion
    snapshotExpires
    snapshotInfoRoot
    snapshotInfoMirrors
    snapshotInfoTarGz
    snapshotInfoTar =
        Snapshot
            { snapshotVersion = snapshotVersion
            , snapshotExpires = snapshotExpires
            , snapshotInfoRoot = snapshotInfoRoot
            , snapshotInfoMirrors = snapshotInfoMirrors
            , snapshotInfoTarGz = snapshotInfoTarGz
            , snapshotInfoTar = snapshotInfoTar
            }

-- | Create a new Targets metadata object
newTargets ::
    FileVersion ->
    FileExpires ->
    FileMap ->
    Maybe Delegations ->
    Targets
newTargets
    targetsVersion
    targetsExpires
    targetsTargets
    targetsDelegations =
        Targets
            { targetsVersion = targetsVersion
            , targetsExpires = targetsExpires
            , targetsTargets = targetsTargets
            , targetsDelegations = targetsDelegations
            }

{-------------------------------------------------------------------------------
  Pure accessor functions

  These are pure functions for accessing fields in metadata objects.
  They do NOT perform verification or I/O.
-------------------------------------------------------------------------------}

-- | Get the snapshot file info from a timestamp
timestampSnapshotInfo :: Timestamp -> FileInfo
timestampSnapshotInfo = timestampInfoSnapshot

-- | Get the root file info from a snapshot
snapshotRootInfo :: Snapshot -> FileInfo
snapshotRootInfo = snapshotInfoRoot

-- | Get the mirrors file info from a snapshot
snapshotMirrorsInfo :: Snapshot -> FileInfo
snapshotMirrorsInfo = snapshotInfoMirrors

-- | Get the compressed index tarball file info from a snapshot
snapshotIndexTarGzInfo :: Snapshot -> FileInfo
snapshotIndexTarGzInfo = snapshotInfoTarGz

-- | Get the uncompressed index tarball file info from a snapshot (if available)
snapshotIndexTarInfo :: Snapshot -> Maybe FileInfo
snapshotIndexTarInfo = snapshotInfoTar

{-------------------------------------------------------------------------------
  FileMap accessors

  Wrappers around FileMap functions for consistent naming
-------------------------------------------------------------------------------}

emptyFileMap :: FileMap
emptyFileMap = FileMap.empty

lookupFileMap :: TargetPath -> FileMap -> Maybe FileInfo
lookupFileMap = FileMap.lookup

insertFileMap :: TargetPath -> FileInfo -> FileMap -> FileMap
insertFileMap = FileMap.insert

fromListFileMap :: [(TargetPath, FileInfo)] -> FileMap
fromListFileMap = FileMap.fromList
