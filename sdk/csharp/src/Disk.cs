using System;
using System.ComponentModel;
using System.IO;
using System.Runtime.InteropServices;
using System.Threading;
using Org.BouncyCastle.Crypto.Digests;

namespace Wardfix
{
    /// <summary>What .NET Standard 2.0 lacks: replacing a file in one step, folders only the user can read, locks between processes.</summary>
    internal static class Disk
    {
        internal static readonly bool IsWindows = RuntimeInformation.IsOSPlatform(OSPlatform.Windows);

        private static class Windows
        {
            [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true, ExactSpelling = true)]
            [return: MarshalAs(UnmanagedType.Bool)]
            internal static extern bool MoveFileExW(string from, string to, uint flags);

            [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true, ExactSpelling = true)]
            [return: MarshalAs(UnmanagedType.Bool)]
            internal static extern bool GetDiskFreeSpaceExW(string folder, out ulong available, IntPtr total, IntPtr free);
        }

        private static class Unix
        {
            [DllImport("libc", SetLastError = true)]
            internal static extern int rename(string from, string to);

            [DllImport("libc", SetLastError = true)]
            internal static extern int mkdir(string path, uint mode);

            [DllImport("libc", SetLastError = true)]
            internal static extern int chmod(string path, uint mode);
        }

        /// <summary>For a mistake of the disk; everything else is a mistake of this SDK and goes on.</summary>
        internal static bool IsDiskError(Exception e)
        {
            return e is IOException || e is UnauthorizedAccessException || e is System.Security.SecurityException || e is NotSupportedException
                   || e is ArgumentException || e is TypeLoadException; // the last one: a system without these functions
        }

        internal static bool IsFull(Exception e)
        {
            int code = e.HResult & 0xffff;
            // ERROR_DISK_FULL, ERROR_HANDLE_DISK_FULL, ERROR_DISK_QUOTA_EXCEEDED; ENOSPC, EDQUOT (Linux, macOS)
            return e is IOException && (IsWindows ? code == 112 || code == 39 || code == 1295 : code == 28 || code == 122 || code == 69);
        }

        /// <summary>On Windows a virus scanner or a second copy can hold a file for a moment: tries for about a second.</summary>
        internal static T Patiently<T>(Func<T> action)
        {
            int pause = 15;
            while (true)
            {
                try
                {
                    return action();
                }
                catch (Exception e)
                {
                    bool held = e is UnauthorizedAccessException || e is IOException && ((e.HResult & 0xffff) == 32 || (e.HResult & 0xffff) == 33);
                    if (!IsWindows || !held || pause > 500) throw;
                }
                Thread.Sleep(pause);
                pause *= 2;
            }
        }

        /// <summary>Puts a file in place of another in one step, on the same drive.</summary>
        internal static void Replace(string from, string to)
        {
            Patiently(() =>
            {
                if (IsWindows ? Windows.MoveFileExW(from, to, 1 | 8) : Unix.rename(from, to) == 0) return true; // REPLACE_EXISTING | WRITE_THROUGH
                int error = Marshal.GetLastWin32Error();
                string text = new Win32Exception(error).Message;
                if (IsWindows && error == 5) throw new UnauthorizedAccessException(text);
                throw new IOException(text, IsWindows ? unchecked((int)0x80070000) | error : error);
            });
        }

        /// <summary>Makes the folder if it is missing. On Linux and macOS only the user can look into what is made here.</summary>
        internal static void MakeFolder(string path)
        {
            if (Directory.Exists(path)) return;
            string parent = Path.GetDirectoryName(path);
            if (!IsWindows && !string.IsNullOrEmpty(parent))
            {
                MakeFolder(parent);
                if (Unix.mkdir(path, 0x1c0) == 0) return; // 0700; otherwise the line below says what is wrong
            }
            Directory.CreateDirectory(path);
        }

        /// <summary>A new file that only the user can read. Fails when the name is taken, also by a link.</summary>
        internal static FileStream CreateNew(string path)
        {
            var file = new FileStream(path, FileMode.CreateNew, FileAccess.Write, FileShare.Read);
            if (!IsWindows && Unix.chmod(path, 0x180) != 0) // 0600
            {
                file.Dispose();
                throw new IOException("cannot protect a file");
            }
            return file;
        }

        internal static bool IsLink(string path)
        {
            try
            {
                return (File.GetAttributes(path) & FileAttributes.ReparsePoint) != 0;
            }
            catch (Exception e)
            {
                if (IsDiskError(e)) return false;
                throw;
            }
        }

        internal static void Delete(string path)
        {
            try
            {
                Patiently(() =>
                {
                    File.Delete(path);
                    return true;
                });
            }
            catch (Exception e)
            {
                if (!IsDiskError(e)) throw;
            }
        }

        internal static FileStream OpenToRead(string path)
        {
            return Patiently(() => new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete));
        }

        internal static long Size(string path)
        {
            try
            {
                var file = new FileInfo(path);
                return file.Exists ? file.Length : 0;
            }
            catch (Exception e)
            {
                if (IsDiskError(e)) return 0;
                throw;
            }
        }

        /// <summary>null when the drive does not tell.</summary>
        internal static long? FreeSpace(string folder)
        {
            try
            {
                if (!IsWindows) return new DriveInfo(folder).AvailableFreeSpace;
                ulong available;
                if (!Windows.GetDiskFreeSpaceExW(folder, out available, IntPtr.Zero, IntPtr.Zero)) return null;
                return available > long.MaxValue ? long.MaxValue : (long)available;
            }
            catch (Exception e)
            {
                if (IsDiskError(e)) return null;
                throw;
            }
        }

        /// <summary>null when the file on the disk is the signed one, otherwise WRONG_SIZE or WRONG_HASH.</summary>
        internal static string FileProblem(string path, long size, string sha256, CancellationToken stop = default(CancellationToken))
        {
            var digest = new Sha256Digest();
            long read = 0;
            try
            {
                using (FileStream file = OpenToRead(path))
                {
                    var block = new byte[1 << 17];
                    int n;
                    while ((n = file.Read(block, 0, block.Length)) > 0)
                    {
                        stop.ThrowIfCancellationRequested();
                        read += n;
                        if (read > size) return "WRONG_SIZE";
                        digest.BlockUpdate(block, 0, n);
                    }
                }
            }
            catch (Exception e)
            {
                if (IsDiskError(e)) return "WRONG_SIZE";
                throw;
            }
            if (read != size) return "WRONG_SIZE";
            return Protocol.Hex(Protocol.Finish(digest)) == sha256 ? null : "WRONG_HASH";
        }

        /// <summary>
        /// A lock between processes, and between clients in one process, that the system gives back when the process dies. The file stays;
        /// its presence means nothing. null when somebody else still has the lock after <paramref name="wait"/>, or the file cannot be opened.
        /// </summary>
        internal static FileStream Lock(string path, TimeSpan wait)
        {
            System.Diagnostics.Stopwatch waited = System.Diagnostics.Stopwatch.StartNew();
            while (true)
            {
                FileStream file = null;
                try
                {
                    // Linux and macOS: FileShare.None is flock(LOCK_EX | LOCK_NB). Windows: LockFile on the first byte, as the other SDKs do.
                    file = new FileStream(path, FileMode.OpenOrCreate, FileAccess.ReadWrite,
                                          IsWindows ? FileShare.ReadWrite | FileShare.Delete : FileShare.None);
                    if (IsWindows) file.Lock(0, 1);
                    return file;
                }
                catch (Exception e)
                {
                    if (file != null) file.Dispose();
                    if (!IsDiskError(e)) throw;
                }
                if (waited.Elapsed >= wait) return null;
                Thread.Sleep(40);
            }
        }
    }
}
