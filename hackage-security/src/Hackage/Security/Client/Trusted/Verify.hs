{-# LANGUAGE StaticPointers #-}

{- | Phase 2c: Pure Verification Functions

This module provides pure verification functions that work with TrustedMetadata.
It handles:

- Parsing raw bytes into TUF metadata structures
- Verifying signatures against trusted keys
- Checking version numbers and expiration dates
- Enforcing TUF security rules

This layer has NO I/O operations. It takes ByteStrings as input and returns
Either VerificationError or verified metadata.

This is Phase 2c of the layered architecture refactoring described in
DESIGN_LAYERED.md.
-}
module Hackage.Security.Client.Trusted.Verify (
    -- * High-level verification functions
    verifyRoot,
    verifyTimestamp,
    verifySnapshot,
    verifyTargets,

    -- * Lower-level verification
    verifyWithRoleSpec,
    verifyRootSelfSigned,
) where

import qualified Data.ByteString.Lazy as BS.L
import Data.Map (Map)
import qualified Data.Map as Map
import Data.Time (UTCTime)
import GHC.StaticPtr
import Prelude

import Hackage.Security.Client.Trusted.Types
import Hackage.Security.JSON
import Hackage.Security.Key.Env (KeyEnv)
import Hackage.Security.TUF.FileMap (TargetPath (..))
import Hackage.Security.TUF.Layout.Repo (RepoLayout (..))
import Hackage.Security.TUF.Schema
import Hackage.Security.Util.Path (fragment, rootPath)
import Hackage.Security.Trusted
import Hackage.Security.Trusted.TCB (SignaturesVerified, Trusted (DeclareTrusted), verifyRole')

{-------------------------------------------------------------------------------
  High-level verification functions

  These functions take raw bytes and TrustedMetadata, parse the bytes,
  and verify them according to TUF rules.
-------------------------------------------------------------------------------}

{- | Verify Root metadata with cross-signature and self-signature

Root updates are special because they require TWO verifications:
1. The new root must be signed by the OLD root's keys (cross-signature)
2. The new root must be signed by its OWN keys (self-signature)

This prevents an attacker from creating a fake root even if they compromise
the old root keys.

Arguments:
- ByteString: Raw bytes of the new root
- TrustedMetadata: Current trusted state (contains old root)

Returns:
- Left VerificationError: If verification fails
- Right (SignaturesVerified Root, KeyEnv): Verified root and its keys
-}
verifyRoot ::
    BS.L.ByteString ->
    TrustedMetadata ->
    Either VerificationError (SignaturesVerified Root, KeyEnv)
verifyRoot rawRoot trustedMeta = do
    let oldRoot = getCurrentRoot trustedMeta
        mRefTime = trustedRefTime trustedMeta
        repoLayout = trustedRepoLayout trustedMeta

    -- Parse the new root (using keys from the old root to verify signatures)
    (signedRoot, newKeys) <- case parseRootWithKeys rawRoot of
        Left err ->
            Left $
                VerificationErrorDeserialization
                    (TargetPathRepo (repoLayoutRoot repoLayout))
                    err
        Right result -> Right result

    let mPrevVersion = Just $ rootVersion $ trusted oldRoot
        targetPath = TargetPathRepo (repoLayoutRoot repoLayout)

    -- Step 1: Verify with OLD root's keys (cross-signature)
    let oldRoleSpec = rootRolesRoot (rootRoles (trusted oldRoot))
    _ <-
        verifyRole'
            (DeclareTrusted oldRoleSpec)
            targetPath
            mPrevVersion
            mRefTime
            signedRoot

    -- Step 2: Verify new root's self-signature
    verifiedRoot <- verifyRootSelfSigned mRefTime signedRoot

    return (verifiedRoot, newKeys)

{- | Verify Timestamp metadata

The timestamp is always downloaded fresh and should have a version number
greater than or equal to the previous timestamp.

Arguments:
- ByteString: Raw bytes of the new timestamp
- TrustedMetadata: Current trusted state (contains root with keys)

Returns:
- Left VerificationError: If verification fails
- Right (SignaturesVerified Timestamp): Verified timestamp
-}
verifyTimestamp ::
    BS.L.ByteString ->
    TrustedMetadata ->
    Either VerificationError (SignaturesVerified Timestamp)
verifyTimestamp rawTimestamp trustedMeta = do
    let root = getCurrentRoot trustedMeta
        mRefTime = trustedRefTime trustedMeta
        repoLayout = trustedRepoLayout trustedMeta
        rootKeys = extractRootKeys root
        mPrevVersion = fmap (timestampVersion . trusted) (getCurrentTimestamp trustedMeta)
        targetPath = TargetPathRepo (repoLayoutTimestamp repoLayout)

    -- Parse the timestamp using the root's keys
    signedTimestamp <- case parseMetadataWithRoot rootKeys repoLayout rawTimestamp of
        Left err ->
            Left $
                VerificationErrorDeserialization targetPath err
        Right result -> Right result

    -- Verify the timestamp
    let roleSpec = rootRolesTimestamp (rootRoles (trusted root))
    verifyRole'
        (DeclareTrusted roleSpec)
        targetPath
        mPrevVersion
        mRefTime
        signedTimestamp

{- | Verify Snapshot metadata

The snapshot must be consistent with the timestamp (we verify this in Phase 2d
when we have both).

Arguments:
- ByteString: Raw bytes of the new snapshot
- TrustedMetadata: Current trusted state (contains root with keys)

Returns:
- Left VerificationError: If verification fails
- Right (SignaturesVerified Snapshot): Verified snapshot
-}
verifySnapshot ::
    BS.L.ByteString ->
    TrustedMetadata ->
    Either VerificationError (SignaturesVerified Snapshot)
verifySnapshot rawSnapshot trustedMeta = do
    let root = getCurrentRoot trustedMeta
        mRefTime = trustedRefTime trustedMeta
        repoLayout = trustedRepoLayout trustedMeta
        rootKeys = extractRootKeys root
        mPrevVersion = fmap (snapshotVersion . trusted) (getCurrentSnapshot trustedMeta)
        targetPath = TargetPathRepo (repoLayoutSnapshot repoLayout)

    -- Parse the snapshot using the root's keys
    signedSnapshot <- case parseMetadataWithRoot rootKeys repoLayout rawSnapshot of
        Left err ->
            Left $
                VerificationErrorDeserialization targetPath err
        Right result -> Right result

    -- Verify the snapshot
    let roleSpec = rootRolesSnapshot (rootRoles (trusted root))
    verifyRole'
        (DeclareTrusted roleSpec)
        targetPath
        mPrevVersion
        mRefTime
        signedSnapshot

{- | Verify Targets metadata

Targets files can be top-level (targets.json) or delegated roles.
This function currently only handles top-level targets.

Arguments:
- TargetPath: Path to identify the targets file (for error messages)
- ByteString: Raw bytes of the targets file
- TrustedMetadata: Current trusted state (contains root with keys)

Returns:
- Left VerificationError: If verification fails
- Right (SignaturesVerified Targets): Verified targets
-}
verifyTargets ::
    TargetPath ->
    BS.L.ByteString ->
    TrustedMetadata ->
    Either VerificationError (SignaturesVerified Targets)
verifyTargets targetPath rawTargets trustedMeta = do
    let root = getCurrentRoot trustedMeta
        mRefTime = trustedRefTime trustedMeta
        rootKeys = extractRootKeys root
        -- Get previous version if we've already verified this targets file
        mPrevVersion = fmap (targetsVersion . trusted) $
            Map.lookup targetPath (getCurrentTargets trustedMeta)

    -- Parse the targets using the root's keys
    -- Note: For simplicity, we use NoLayout parsing here
    -- In the full implementation, delegated targets would need special handling
    signedTargets <- case parseJSON_Keys_NoLayout rootKeys rawTargets of
        Left err ->
            Left $
                VerificationErrorDeserialization targetPath err
        Right result -> Right result

    -- Verify the targets with the root's targets role spec
    -- TODO: Handle delegated targets properly
    let roleSpec = rootRolesTargets (rootRoles (trusted root))
    verifyRole'
        (DeclareTrusted roleSpec)
        targetPath
        mPrevVersion
        mRefTime
        signedTargets

{-------------------------------------------------------------------------------
  Lower-level verification functions
-------------------------------------------------------------------------------}

{- | Verify a root's self-signature

The root must be signed by the keys it contains. This is used both during
bootstrap (Phase 2b) and during root updates.

Arguments:
- Maybe UTCTime: Reference time for expiration checks
- Signed Root: The signed root to verify

Returns:
- Left VerificationError: If verification fails
- Right (SignaturesVerified Root): Verified root
-}
verifyRootSelfSigned ::
    Maybe UTCTime ->
    Signed Root ->
    Either VerificationError (SignaturesVerified Root)
verifyRootSelfSigned mNow signedRoot = do
    let root = signed signedRoot
        roleSpec = rootRolesRoot (rootRoles root)
        -- We use a dummy path here; it's only for error messages
        targetPath = TargetPathRepo (rootPath $ fragment "root.json")

    verifyRole'
        (DeclareTrusted roleSpec)
        targetPath
        Nothing -- No previous version when checking self-signature
        mNow
        signedRoot

{- | Verify metadata with a specific RoleSpec

This is the most general verification function. It verifies that:
1. The metadata is not expired (if reference time provided)
2. The version is >= previous version (if provided)
3. The metadata has enough valid signatures from trusted keys

This is a thin wrapper around verifyRole' from Hackage.Security.Trusted.TCB
that makes the dependencies explicit.

Arguments:
- RoleSpec a: The role specification (keys and threshold)
- TargetPath: Path for error messages
- Maybe FileVersion: Previous version (if any)
- Maybe UTCTime: Reference time for expiration checks
- Signed a: The signed metadata to verify

Returns:
- Left VerificationError: If verification fails
- Right (SignaturesVerified a): Verified metadata
-}
verifyWithRoleSpec ::
    (HasHeader a) =>
    RoleSpec a ->
    TargetPath ->
    Maybe FileVersion ->
    Maybe UTCTime ->
    Signed a ->
    Either VerificationError (SignaturesVerified a)
verifyWithRoleSpec roleSpec targetPath mPrevVersion mRefTime signedData =
    verifyRole'
        (DeclareTrusted roleSpec)
        targetPath
        mPrevVersion
        mRefTime
        signedData
