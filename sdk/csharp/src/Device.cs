using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.Globalization;
using System.IO;
using System.Net.NetworkInformation;
using System.Reflection;
using System.Runtime.InteropServices;
using System.Text;
using Org.BouncyCastle.Crypto.Digests;

namespace Wardfix
{
    /// <summary>What this SDK finds out about the computer and the program: sdk/SPEC.md, sections 3, 4 and 8.</summary>
    internal static class Device
    {
        private static class Native
        {
            [DllImport("advapi32.dll", CharSet = CharSet.Unicode, ExactSpelling = true)]
            internal static extern int RegGetValueW(IntPtr key, string path, string name, uint flags, IntPtr type, [Out] byte[] data, ref uint size);

            [DllImport("kernel32.dll", CharSet = CharSet.Unicode, ExactSpelling = true)]
            [return: MarshalAs(UnmanagedType.Bool)]
            internal static extern bool GetVolumeInformationW(string root, IntPtr name, uint nameSize, out uint serial, IntPtr component,
                                                              IntPtr flags, IntPtr system, uint systemSize);
        }

        /// <summary>The system this process runs as: a 32-bit program on 64-bit Windows is windows-x86, because that is the file it needs.</summary>
        internal static string Platform()
        {
            string system = Disk.IsWindows ? "windows" : RuntimeInformation.IsOSPlatform(OSPlatform.Linux) ? "linux"
                : RuntimeInformation.IsOSPlatform(OSPlatform.OSX) ? "macos" : null;
            switch (RuntimeInformation.ProcessArchitecture)
            {
                case Architecture.X64: return system == null ? "other" : system + "-x64";
                case Architecture.Arm64: return system == null ? "other" : system + "-arm64";
                case Architecture.X86: return system == "windows" ? "windows-x86" : "other";
                default: return "other";
            }
        }

        /// <summary>The same bytes as in every other Wardfix SDK, so that a program can change its language.</summary>
        internal static byte[] RawFingerprint()
        {
            var parts = new List<string>();
            if (Disk.IsWindows) WindowsParts(parts);
            else if (RuntimeInformation.IsOSPlatform(OSPlatform.OSX)) MacPart(parts);
            else LinuxParts(parts);
            if (parts.Count == 0) NetworkCard(parts);
            if (parts.Count == 0) throw new WardfixException("nothing on this computer identifies it; set WardfixOptions.Fingerprint");
            return Protocol.Bytes(string.Join("|", parts));
        }

        private static string Registry(string path, string name)
        {
            var localMachine = new IntPtr(unchecked((int)0x80000002));
            const uint textOnlyIn64BitView = 0x00000002 | 0x00010000;
            uint size = 0;
            if (Native.RegGetValueW(localMachine, path, name, textOnlyIn64BitView, IntPtr.Zero, null, ref size) != 0 || size > 65536) return null;
            var data = new byte[size];
            if (Native.RegGetValueW(localMachine, path, name, textOnlyIn64BitView, IntPtr.Zero, data, ref size) != 0) return null;
            string text = Encoding.Unicode.GetString(data, 0, (int)Math.Min(size, (uint)data.Length));
            int end = text.IndexOf('\0');
            return end < 0 ? text : text.Substring(0, end);
        }

        /// <summary>
        /// Without MachineGuid the parts of the processor are left out too. The first SDK did it that way, and another rule would give
        /// computers that are in use already another ID.
        /// </summary>
        internal static void RegistryParts(List<string> parts, Func<string, string, string> registry)
        {
            string guid = registry(@"SOFTWARE\Microsoft\Cryptography", "MachineGuid");
            if (guid == null) return;
            parts.Add("guid:" + guid);
            foreach (string name in new[] { "Identifier", "ProcessorNameString" })
            {
                string value = registry(@"HARDWARE\DESCRIPTION\System\CentralProcessor\0", name);
                if (value != null) parts.Add("cpu:" + name + ":" + value.Trim());
            }
        }

        private static void WindowsParts(List<string> parts)
        {
            RegistryParts(parts, Registry);
            uint serial;
            string drive = Environment.GetEnvironmentVariable("SystemDrive");
            if (Native.GetVolumeInformationW((string.IsNullOrEmpty(drive) ? "C:" : drive) + "\\", IntPtr.Zero, 0, out serial, IntPtr.Zero, IntPtr.Zero,
                                             IntPtr.Zero, 0))
                parts.Add("vol:" + serial.ToString("x8", CultureInfo.InvariantCulture));
        }

        private static void LinuxParts(List<string> parts)
        {
            foreach (string path in new[] { "/etc/machine-id", "/var/lib/dbus/machine-id", "/sys/class/dmi/id/product_uuid" })
            {
                try
                {
                    string text = Encoding.ASCII.GetString(Array.FindAll(File.ReadAllBytes(path), b => b < 128)).Trim();
                    if (text.Length > 0) parts.Add(path + ":" + text);
                }
                catch (Exception e)
                {
                    if (!Disk.IsDiskError(e)) throw;
                }
            }
        }

        private static void MacPart(List<string> parts)
        {
            try
            {
                var start = new ProcessStartInfo("/usr/sbin/ioreg", "-rd1 -c IOPlatformExpertDevice")
                {
                    UseShellExecute = false, RedirectStandardOutput = true, CreateNoWindow = true
                };
                using (Process process = Process.Start(start))
                {
                    System.Threading.Tasks.Task<string> output = process.StandardOutput.ReadToEndAsync();
                    if (!output.Wait(5000))
                    {
                        process.Kill();
                        return;
                    }
                    foreach (string line in output.Result.Split('\n'))
                    {
                        int equals = line.IndexOf('=');
                        if (line.IndexOf("IOPlatformUUID", StringComparison.Ordinal) < 0 || equals < 0) continue;
                        parts.Add("mac:" + line.Substring(equals + 1).Trim().Trim('"'));
                        return;
                    }
                }
            }
            catch (Exception e)
            {
                if (e is OutOfMemoryException) throw;
                // no ioreg, or it failed: go on with the next possibility
            }
        }

        private static void NetworkCard(List<string> parts)
        {
            try
            {
                var found = new List<string>();
                foreach (NetworkInterface card in NetworkInterface.GetAllNetworkInterfaces())
                {
                    byte[] address = card.GetPhysicalAddress().GetAddressBytes();
                    if (card.NetworkInterfaceType != NetworkInterfaceType.Loopback && address.Length == 6 && Array.Exists(address, b => b != 0))
                        found.Add(Protocol.Hex(address));
                }
                found.Sort(StringComparer.Ordinal); // the order of the system can change from start to start
                if (found.Count > 0) parts.Add("node:" + found[0]);
            }
            catch (NetworkInformationException)
            {
            }
            catch (PlatformNotSupportedException)
            {
            }
        }

        /// <summary>Hex SHA-256 of the file of the program that runs, or null.</summary>
        internal static string ProgramHash()
        {
            try
            {
                Assembly program = Assembly.GetEntryAssembly();
                string path = program == null ? null : program.Location; // empty when the program is one single file
                if (string.IsNullOrEmpty(path))
                    using (Process process = Process.GetCurrentProcess()) path = process.MainModule.FileName;
                var digest = new Sha256Digest();
                using (FileStream file = Disk.OpenToRead(path))
                {
                    var block = new byte[1 << 17];
                    int n;
                    while ((n = file.Read(block, 0, block.Length)) > 0) digest.BlockUpdate(block, 0, n);
                }
                return Protocol.Hex(Protocol.Finish(digest));
            }
            catch (Exception e)
            {
                if (e is OutOfMemoryException) throw;
                return null;
            }
        }
    }
}
