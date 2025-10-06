{-# LANGUAGE StaticPointers #-}

{- | Phase 2b: Trusted Metadata State Types

This module defines the core state type for tracking verified TUF metadata.
It contains pure data types and query functions with NO verification logic
and NO I/O operations.

This is Phase 2b of the layered architecture refactoring described in
DESIGN_LAYERED.md.
-}
module Hackage.Security.Client.Trusted.Types (
    -- * Core state type
    TrustedMetadata (..),

    -- * Construction
    newTrustedMetadata,

    -- * Query functions
    getTargetInfo,
    needsRootUpdate,
    needsSnapshotUpdate,
    getCurrentRoot,
    getCurrentTimestamp,
    getCurrentSnapshot,
    getCurrentTargets,

    -- * Helper functions
    extractRootKeys,
) where

import Data.Map (Map)
import qualified Data.Map as Map
import Data.Time (UTCTime)
import GHC.StaticPtr
import Prelude

import Hackage.Security.JSON
import Hackage.Security.Key.Env (KeyEnv)
import Hackage.Security.TUF.FileMap (TargetPath (..))
import Hackage.Security.TUF.Layout.Repo (RepoLayout (..))
import Hackage.Security.TUF.Paths (RepoPath)
import Hackage.Security.TUF.Schema
import Hackage.Security.Trusted
import Hackage.Security.Trusted.TCB (Trusted (DeclareTrusted))

{-------------------------------------------------------------------------------
  Core state type
-------------------------------------------------------------------------------}

{- | State of all trusted metadata

This tracks the current verified state of all TUF metadata files. All metadata
in this structure has been verified according to TUF rules.

Invariants:
- trustedRoot is always present (bootstrapped from a trusted source)
- trustedTimestamp, trustedSnapshot may be absent initially
- trustedTargets is a map keyed by role name (can be empty initially)
- All Trusted values have been verified with proper signatures
-}
data TrustedMetadata = TrustedMetadata
    { -- | Trusted root metadata (always present)
      trustedRoot :: Trusted Root
    , -- | Trusted timestamp (may be absent initially)
      trustedTimestamp :: Maybe (Trusted Timestamp)
    , -- | Trusted snapshot (may be absent initially)
      trustedSnapshot :: Maybe (Trusted Snapshot)
    , -- | Trusted targets files (indexed by role name)
      --
      -- The top-level targets.json is stored under an empty key
      -- Delegated targets are stored with their delegation path
      trustedTargets :: Map TargetPath (Trusted Targets)
    , -- | Reference time for expiration checks
      --
      -- When Nothing, expiration checks are skipped (use with caution!)
      trustedRefTime :: Maybe UTCTime
    , -- | Repository layout for path resolution
      trustedRepoLayout :: RepoLayout
    }

{-------------------------------------------------------------------------------
  Construction
-------------------------------------------------------------------------------}

{- | Initialize trusted metadata with a bootstrapped root

The initial root must come from a trusted source (e.g., shipped with the client
or obtained through a secure channel). This function verifies the root's
self-signature using the keys it contains.

This is the ONLY way to create a TrustedMetadata value, enforcing that
we always start from a trusted root.

Arguments:
- RepoLayout: The repository layout for path resolution
- Maybe UTCTime: Reference time for expiration checks (Nothing = skip expiry)
- Signed Root: The signed root metadata to bootstrap from

Returns:
- Left VerificationError: If the root's self-signature is invalid
- Right TrustedMetadata: Initial trusted state with only root populated
-}
newTrustedMetadata ::
    RepoLayout ->
    Maybe UTCTime ->
    Signed Root ->
    Either VerificationError TrustedMetadata
newTrustedMetadata repoLayout mRefTime signedRoot = do
    -- Verify root's self-signature
    -- The root must be signed by the keys it contains
    let root = signed signedRoot
        roleSpec = rootRolesRoot (rootRoles root)
        -- We use a dummy TargetPath here; it's only for error messages
        targetPath = TargetPathRepo (repoLayoutRoot repoLayout)

    -- Verify the root is properly self-signed
    verifiedRoot <- verifyRole'
        (DeclareTrusted roleSpec)
        targetPath
        Nothing  -- No previous version when bootstrapping
        mRefTime
        signedRoot

    return
        TrustedMetadata
            { trustedRoot = trustVerified verifiedRoot
            , trustedTimestamp = Nothing
            , trustedSnapshot = Nothing
            , trustedTargets = Map.empty
            , trustedRefTime = mRefTime
            , trustedRepoLayout = repoLayout
            }

{-------------------------------------------------------------------------------
  Query functions

  These are pure functions for querying the trusted metadata state.
  They do NOT perform I/O or verification.
-------------------------------------------------------------------------------}

{- | Get file info for a target from trusted metadata

This searches through all trusted targets files to find the requested target.
Returns Nothing if the target is not found in any trusted targets file.

Note: This only searches the targets we've already verified and cached.
It does NOT verify or fetch new targets files.
-}
getTargetInfo ::
    TargetPath ->
    TrustedMetadata ->
    Maybe (Trusted FileInfo)
getTargetInfo targetPath trustedMeta =
    -- Search through all trusted targets for this file
    case Map.elems (trustedTargets trustedMeta) of
        [] -> Nothing
        targets ->
            -- Try each targets file
            let results = [targetsLookup targetPath (trusted t) | t <- targets]
             in case [info | Just info <- results] of
                    (info : _) -> Just (DeclareTrusted info)
                    [] -> Nothing

{- | Check if root metadata needs updating

Returns True if the snapshot indicates a newer root version is available
(i.e., the root file info in the snapshot differs from our current root).

Returns False if:
- We don't have a snapshot yet
- The root info in the snapshot matches our current root
-}
needsRootUpdate ::
    FileInfo ->
    TrustedMetadata ->
    Bool
needsRootUpdate newRootInfo trustedMeta =
    case trustedSnapshot trustedMeta of
        Nothing -> False
        Just snapshot ->
            let currentRootInfo = snapshotInfoRoot (trusted snapshot)
             in not (knownFileInfoEqual newRootInfo currentRootInfo)

{- | Check if snapshot metadata needs updating

Returns True if the timestamp indicates a newer snapshot version is available
(i.e., the snapshot file info in the timestamp differs from our current snapshot).

Returns True if we don't have a timestamp yet (need to fetch initial snapshot).
-}
needsSnapshotUpdate ::
    FileInfo ->
    TrustedMetadata ->
    Bool
needsSnapshotUpdate newSnapshotInfo trustedMeta =
    case trustedTimestamp trustedMeta of
        Nothing -> True  -- No timestamp yet, need to update
        Just timestamp ->
            let currentSnapshotInfo = timestampInfoSnapshot (trusted timestamp)
             in not (knownFileInfoEqual newSnapshotInfo currentSnapshotInfo)

{- | Get the current trusted root

This is guaranteed to always succeed because TrustedMetadata always
has a root (enforced by the newTrustedMetadata constructor).
-}
getCurrentRoot :: TrustedMetadata -> Trusted Root
getCurrentRoot = trustedRoot

{- | Get the current trusted timestamp

Returns Nothing if we haven't verified a timestamp yet.
-}
getCurrentTimestamp :: TrustedMetadata -> Maybe (Trusted Timestamp)
getCurrentTimestamp = trustedTimestamp

{- | Get the current trusted snapshot

Returns Nothing if we haven't verified a snapshot yet.
-}
getCurrentSnapshot :: TrustedMetadata -> Maybe (Trusted Snapshot)
getCurrentSnapshot = trustedSnapshot

{- | Get all current trusted targets files

Returns a map of all targets files we've verified, keyed by their path.
May be empty if we haven't verified any targets files yet.
-}
getCurrentTargets :: TrustedMetadata -> Map TargetPath (Trusted Targets)
getCurrentTargets = trustedTargets

{-------------------------------------------------------------------------------
  Helper functions
-------------------------------------------------------------------------------}

{- | Extract the KeyEnv from a trusted Root

This is a convenience function for getting the keys that should be used
to verify other metadata files.

Since the Root is trusted, we can safely extract its keys.
-}
extractRootKeys :: Trusted Root -> KeyEnv
extractRootKeys trustedRoot = rootKeys (trusted trustedRoot)
