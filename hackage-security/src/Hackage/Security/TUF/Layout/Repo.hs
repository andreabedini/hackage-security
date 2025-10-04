module Hackage.Security.TUF.Layout.Repo (
    -- * Repository layout
    RepoLayout (..),
    hackageRepoLayout,
    cabalLocalRepoLayout,
) where

import Distribution.Package
import Distribution.Text
import Prelude

import Hackage.Security.TUF.Paths
import Hackage.Security.Util.Path

{-------------------------------------------------------------------------------
  Repository layout
-------------------------------------------------------------------------------}

-- | Layout of a repository
data RepoLayout = RepoLayout
    { repoLayoutRoot :: RepoPath
    -- ^ TUF root metadata
    , repoLayoutTimestamp :: RepoPath
    -- ^ TUF timestamp
    , repoLayoutSnapshot :: RepoPath
    -- ^ TUF snapshot
    , repoLayoutMirrors :: RepoPath
    -- ^ TUF mirrors list
    , repoLayoutIndexTarGz :: RepoPath
    -- ^ Compressed index tarball
    , repoLayoutIndexTar :: RepoPath
    -- ^ Uncompressed index tarball
    , repoLayoutPkgTarGz :: PackageIdentifier -> RepoPath
    -- ^ Path to the package tarball
    }

-- | The layout used on Hackage
hackageRepoLayout :: RepoLayout
hackageRepoLayout =
    RepoLayout
        { repoLayoutRoot = rp $ fragment "root.json"
        , repoLayoutTimestamp = rp $ fragment "timestamp.json"
        , repoLayoutSnapshot = rp $ fragment "snapshot.json"
        , repoLayoutMirrors = rp $ fragment "mirrors.json"
        , repoLayoutIndexTarGz = rp $ fragment "01-index.tar.gz"
        , repoLayoutIndexTar = rp $ fragment "01-index.tar"
        , repoLayoutPkgTarGz = \pkgId -> rp $ fragment "package" </> pkgFile pkgId
        }
  where
    pkgFile :: PackageIdentifier -> Path Unrooted
    pkgFile pkgId = fragment (display pkgId) <.> "tar.gz"

    rp :: Path Unrooted -> RepoPath
    rp = rootPath

{- | Layout used by cabal for ("legacy") local repos

Obviously, such repos do not normally contain any of the TUF files, so their
location is more or less arbitrary here.
-}
cabalLocalRepoLayout :: RepoLayout
cabalLocalRepoLayout =
    hackageRepoLayout
        { repoLayoutPkgTarGz = \pkgId -> rp $ pkgLoc pkgId </> pkgFile pkgId
        }
  where
    pkgLoc :: PackageIdentifier -> Path Unrooted
    pkgLoc pkgId =
        joinFragments
            [ display (packageName pkgId)
            , display (packageVersion pkgId)
            ]

    pkgFile :: PackageIdentifier -> Path Unrooted
    pkgFile pkgId = fragment (display pkgId) <.> "tar.gz"

    rp :: Path Unrooted -> RepoPath
    rp = rootPath
