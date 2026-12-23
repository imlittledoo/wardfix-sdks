using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.IO;
using System.Reflection;
using System.Runtime.InteropServices;
using System.Threading;

// As in a program made for .NET Framework 4.7.2; without this line it would behave as for 4.0. Newer .NET does not look at it.
[assembly: System.Runtime.Versioning.TargetFramework(".NETFramework,Version=v4.7.2")]

namespace Wardfix.Testing
{
    [AttributeUsage(AttributeTargets.Method)]
    internal sealed class TestAttribute : Attribute
    {
    }

    internal sealed class Failure : Exception
    {
        internal Failure(string message) : base(message)
        {
        }
    }

    /// <summary>
    /// Runs the tests one after the other, without a test library: that would be one more package to fetch and to trust.
    /// Arguments: parts of names to run only those. The last line says how many passed.
    /// </summary>
    internal static class Runner
    {
        internal static string Folder; // of the test that runs, new and empty each time

        private static int Main(string[] arguments)
        {
            if (arguments.Length > 0 && arguments[0] == "--child") return Child.Run(arguments);
            // Short names: .NET Framework knows no paths over 260 characters, and the temporary folder can be deep already.
            string root = Path.Combine(Path.GetTempPath(), "wt-" + Guid.NewGuid().ToString("N").Substring(0, 8));
            Environment.SetEnvironmentVariable("WARDFIX_STATE_DIR", Path.Combine(root, "nothing-should-be-here"));
            Environment.SetEnvironmentVariable("WARDFIX_DOMAIN", null);
            Console.WriteLine(RuntimeInformation.FrameworkDescription + ", " + Device.Platform());
            int passed = 0, failed = 0;
            int number = 0;
            foreach (Type type in new[] { typeof(DocumentTests), typeof(ClientTests), typeof(DownloadTests), typeof(NetworkTests) })
                foreach (MethodInfo method in type.GetMethods(BindingFlags.Static | BindingFlags.NonPublic | BindingFlags.DeclaredOnly))
                {
                    if (method.GetCustomAttribute<TestAttribute>() == null) continue;
                    if (arguments.Length > 0 && !Array.Exists(arguments, a => method.Name.IndexOf(a, StringComparison.OrdinalIgnoreCase) >= 0)) continue;
                    Folder = Path.Combine(root, (++number).ToString("D2"));
                    Directory.CreateDirectory(Folder);
                    Exception problem = Try((Action)method.CreateDelegate(typeof(Action)));
                    if (problem == null) passed++;
                    else
                    {
                        failed++;
                        Console.WriteLine("BAD " + method.Name + ": " + (problem is Failure ? problem.Message + "\n" + problem.StackTrace : problem.ToString()));
                    }
                }
            Check.Equal("files in the usual folder", Directory.Exists(Path.Combine(root, "nothing-should-be-here")), false);
            try
            {
                Directory.Delete(root, true);
            }
            catch (Exception e)
            {
                Console.WriteLine("the temporary folder could not be removed: " + e.GetType().Name);
            }
            Console.WriteLine("unit tests: " + passed + " of " + (passed + failed) + " passed");
            return failed == 0 && passed > 0 ? 0 : 1;
        }

        private static Exception Try(Action test)
        {
            Exception problem = new Failure("it did not end within 90 seconds");
            var thread = new Thread(() =>
            {
                try
                {
                    test();
                    problem = null;
                }
                catch (Exception e)
                {
                    problem = e;
                }
            }) { IsBackground = true };
            thread.Start();
            thread.Join(90000);
            return problem;
        }
    }

    internal static class Check
    {
        internal static void That(string what, bool holds)
        {
            if (!holds) throw new Failure(what);
        }

        internal static void Equal(string what, object got, object wanted)
        {
            if (!Equals(got, wanted)) throw new Failure(what + ": expected " + (wanted ?? "null") + ", got " + (got ?? "null"));
        }

        internal static T Throws<T>(string what, Action action) where T : Exception
        {
            try
            {
                action();
            }
            catch (Exception e)
            {
                if (e.GetType() == typeof(T)) return (T)e;
                throw new Failure(what + ": expected " + typeof(T).Name + ", got " + e);
            }
            throw new Failure(what + ": expected " + typeof(T).Name + ", but nothing happened");
        }

        internal static void Refused(string code, Action action)
        {
            Equal("code", Throws<UpdateException>(code, action).Code, code);
        }

        internal static void Soon(string what, Func<bool> condition, int seconds = 15)
        {
            Stopwatch watch = Stopwatch.StartNew();
            while (!condition())
            {
                if (watch.Elapsed.TotalSeconds > seconds) throw new Failure(what + ": did not happen within " + seconds + " seconds");
                Thread.Sleep(15);
            }
        }
    }

    /// <summary>Other programs, for what only shows when a process ends or when two run at once: this program again, with --child.</summary>
    internal static class Child
    {
        internal static Process Start(string mode, params string[] arguments)
        {
            string me = Assembly.GetEntryAssembly().Location, host = Process.GetCurrentProcess().MainModule.FileName, line = "";
            if (Path.GetFileNameWithoutExtension(host).Equals("dotnet", StringComparison.OrdinalIgnoreCase))
                line = "exec --runtimeconfig \"" + Path.ChangeExtension(me, "runtimeconfig.json") + "\" \"" + me + "\" ";
            else host = me;
            line += "--child " + mode;
            foreach (string argument in arguments) line += " \"" + argument.Replace("\"", "'") + "\"";
            return Process.Start(new ProcessStartInfo(host, line) { UseShellExecute = false, RedirectStandardError = true, CreateNoWindow = true });
        }

        /// <summary>The exit code, and how long it took.</summary>
        internal static int Wait(Process process, out TimeSpan took)
        {
            Stopwatch watch = Stopwatch.StartNew();
            string said = process.StandardError.ReadToEnd();
            if (!process.WaitForExit(40000))
            {
                process.Kill();
                throw new Failure("the other program did not end");
            }
            took = watch.Elapsed;
            if (said.Length > 0) throw new Failure("the other program said: " + said);
            return process.ExitCode;
        }

        internal static int Run(string[] a)
        {
            if (a[1] == "write")
            {
                var state = new StateFile(a[2], FakeServer.AppId, "00");
                int start = int.Parse(a[3]);
                for (int i = 0; i < 40; i++)
                {
                    int number = i;
                    state.Change(d =>
                    {
                        d.InstalledSequence = Math.Max(d.InstalledSequence, start + number);
                        d.LatestSeen = 1000 + number;
                    });
                    if (state.Error.Length > 0) Console.Error.WriteLine(state.Error);
                }
                return 0;
            }
            var options = new WardfixOptions
            {
                Version = "1.0.0", KeepState = false, Fingerprint = new byte[] { 1 }, SendProgramHash = false, Timeout = TimeSpan.FromSeconds(20),
                HeartbeatInterval = a[1] == "banned" ? TimeSpan.FromMilliseconds(100) : TimeSpan.FromSeconds(60)
            };
            var client = new WardfixClient(WardfixConfig.FromJson(a[2].Replace("'", "\"")), options);
            if (a[1] == "hang")
            {
                client.LicenseAsync(FakeServer.Key);
                Thread.Sleep(700);
                return 7;
            }
            client.License(FakeServer.Key);
            if (a[1] == "banned") Thread.Sleep(30000); // the heartbeat ends this program
            GC.KeepAlive(client);
            return 7; // without Dispose
        }
    }
}
