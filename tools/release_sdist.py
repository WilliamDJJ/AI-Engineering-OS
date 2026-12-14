"""Write the release TARs from regular files and directories in the staged tree."""
import gzip
from pathlib import Path, PurePosixPath
import stat
import tarfile

from setuptools.command.sdist import sdist


RELEASE_EPOCH = 1790726400


def write_release_tar(destination, root, archive_root, members, *, modes=None):
    """Construct new headers using only the reviewed name, mode, size and type."""
    if not archive_root or PurePosixPath(archive_root).name != archive_root:
        raise ValueError("Invalid release archive root")
    with destination.open("xb") as raw:
        with gzip.GzipFile(filename="", fileobj=raw, mode="wb", mtime=RELEASE_EPOCH) as compressed:
            with tarfile.open(fileobj=compressed, mode="w", format=tarfile.PAX_FORMAT) as archive:
                for relative in sorted(map(Path, members)):
                    name = (PurePosixPath(archive_root) / relative).as_posix()
                    if (relative.is_absolute() or ".." in PurePosixPath(name).parts
                            or "\\" in name or ":" in name or not name.isprintable()):
                        raise ValueError("Unsafe release archive path")
                    path = root / relative
                    attributes = path.lstat()
                    info = tarfile.TarInfo(name)
                    info.mode = (modes[relative] if modes is not None
                                 else stat.S_IMODE(attributes.st_mode))
                    info.mtime = RELEASE_EPOCH
                    # A fresh TarInfo has zero IDs, empty owner names and no PAX overrides.
                    # tarfile can add a path record for a long or non-ASCII archive name.
                    if info.mode & 0o7000:
                        raise ValueError("Special permission bits in release tree")
                    if stat.S_ISDIR(attributes.st_mode):
                        info.type = tarfile.DIRTYPE
                        archive.addfile(info)
                    elif stat.S_ISREG(attributes.st_mode) and attributes.st_nlink == 1:
                        info.size = attributes.st_size
                        with path.open("rb") as payload:
                            archive.addfile(info, payload)
                    else:
                        raise ValueError("Unexpected object in release tree")


class ReleaseSdist(sdist):
    """Keep setuptools' file selection, generated metadata and archive bookkeeping."""

    def make_archive(self, base_name, format, root_dir=None, base_dir=None,
                     owner=None, group=None):
        if format != "gztar" or base_dir is None:
            raise ValueError("The release sdist requires a gzip-compressed TAR")
        destination = Path(str(base_name) + ".tar.gz")
        if not self.dry_run:
            source = Path(root_dir or ".").resolve()
            tree = source / base_dir
            destination.parent.mkdir(parents=True, exist_ok=True)
            members = [Path("."), *(path.relative_to(tree) for path in tree.rglob("*"))]
            egg_info = Path(self.get_finalized_command("egg_info").egg_info)
            if egg_info.is_absolute():
                egg_info = egg_info.relative_to(source)
            modes = {}
            for relative in members:
                original = source / relative
                # Generated root, metadata and setup.cfg permissions otherwise depend on umask.
                if relative == Path(".") or relative.is_relative_to(egg_info) or not original.exists():
                    modes[relative] = 0o755 if (tree / relative).is_dir() else 0o644
                else:
                    attributes = original.lstat()
                    if not (stat.S_ISDIR(attributes.st_mode) or
                            (stat.S_ISREG(attributes.st_mode) and attributes.st_nlink == 1)):
                        raise ValueError("Unsafe source in sdist file list")
                    modes[relative] = stat.S_IMODE(attributes.st_mode)
            write_release_tar(destination, tree, tree.name, members, modes=modes)
        return str(destination)
