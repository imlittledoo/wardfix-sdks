// A complete console program: sign in, keep access while it is valid, offer an update, end cleanly.
//
// Put the sdk-config.json from your product's page in the dashboard next to the program, then build it with a reference to
// Wardfix.dll (see ../README.md). The parts worth copying, in order: catching each error on its own (the customer can act on
// "your subscription expired", not on "error 7"), giving OnInvalid to the client so that a withdrawn license stops the program
// while it runs, and `using` the client so that the session is closed at the end.
//
// Written in C# 5, like the SDK, so that it builds with every compiler that builds the SDK.

using System;
using System.Text;
using Wardfix;

namespace WardfixExample
{
    internal static class Program
    {
        // The version of YOUR program. It is compared with "Minimum version" and with the releases in the dashboard.
        private const string Version = "1.0.0";

        private static int Main()
        {
            WardfixClient client;
            try
            {
                client = new WardfixClient(WardfixConfig.FromFile(), new WardfixOptions
                {
                    Version = Version,
                    // Called on a thread of the thread pool when access ends while the program runs: banned, license ended, offline
                    // for too long. The text is the reason, for example USER_BANNED, SUBSCRIPTION_EXPIRED or NETWORK. A program with a
                    // window would use BeginInvoke here to close it.
                    OnInvalid = reason =>
                    {
                        Console.WriteLine();
                        Console.WriteLine("Access withdrawn: " + reason);
                        Environment.Exit(1);
                    },
                });
            }
            catch (WardfixException e)
            {
                // The settings are wrong, or sdk-config.json is missing.
                Console.WriteLine(e.Message);
                return 3;
            }

            using (client) // Dispose signs out, which frees the customer's session at once instead of after a time out
            {
                int problem = SignIn(client);
                if (problem != 0) return problem;
                Describe(client);
                if (!client.Offline)
                {
                    ShowNotices(client);
                    OfferUpdate(client);
                }
                try
                {
                    string announcement = client.GetVar("announcement");
                    if (!string.IsNullOrEmpty(announcement)) Console.WriteLine(Environment.NewLine + announcement);
                }
                catch (WardfixException)
                {
                    // no such variable, a higher level is needed, or there is no connection
                }

                // ---------------- your program starts here ----------------
                // The heartbeat checks the license every 60 seconds in the background and calls OnInvalid if it is withdrawn.
                Console.Write(Environment.NewLine + "Running. Press Enter to quit.");
                Console.ReadLine();
            }
            return 0;
        }

        private static int SignIn(WardfixClient client)
        {
            try
            {
                // A key alone is the simplest; offer a name and password only if your product uses accounts.
                Console.Write("License key (leave empty to use a username and password): ");
                string key = (Console.ReadLine() ?? "").Trim();
                if (key.Length > 0) client.License(key);
                else
                {
                    Console.Write("Username: ");
                    string username = (Console.ReadLine() ?? "").Trim();
                    client.Login(username, ReadHidden("Password: "));
                }
                return 0;
            }
            catch (UpdateRequiredException e)
            {
                // This program is older than the minimum version in the dashboard. The address comes from the server without the
                // signature of your company: showing it trusts the server. The signed way is the update check.
                Console.WriteLine("Please update. " + (e.ServerMessage ?? ""));
                OfferUpdate(client);
                return 2;
            }
            catch (MaintenanceException e)
            {
                Console.WriteLine(string.IsNullOrEmpty(e.ServerMessage) ? "The service is under maintenance. Try again later." : e.ServerMessage);
                return 2;
            }
            catch (RateLimitedException e)
            {
                Console.WriteLine(e.ServerMessage + " Try again in " + (int)e.RetryAfter.TotalSeconds + " seconds.");
                return 2;
            }
            catch (AuthException e)
            {
                // Wrong key, expired, banned, another computer, ... The text comes from the dashboard, so you can change it without a
                // new build of your program.
                Console.WriteLine(string.IsNullOrEmpty(e.ServerMessage) ? e.Code : e.ServerMessage);
                if (e.Code == "SUBSCRIPTION_EXPIRED")
                {
                    // A customer whose license ran out still gets security fixes.
                    ShowNotices(client);
                    OfferUpdate(client);
                }
                return 1;
            }
            catch (IntegrityException)
            {
                // The answer was not signed with the key of your product: a false server, a proxy that opens connections, a changed
                // answer. Never try again by yourself and never let the customer in anyway.
                Console.WriteLine("The answer did not come from the real license server.");
                return 3;
            }
            catch (NetworkException e)
            {
                Console.WriteLine(e.Offline == "clock_turned_back"
                    ? "The license server cannot be reached, and the date of this computer looks wrong."
                    : "The license server cannot be reached. Check your connection.");
                return 3;
            }
        }

        private static void Describe(WardfixClient client)
        {
            UserInfo user = client.User;
            Console.WriteLine();
            Console.WriteLine("Signed in - access level " + user.Level);
            if (user.Offline)
                Console.WriteLine("  No connection. This works for another " + (int)client.OfflineStatus().TimeLeft.TotalDays + " days.");
            DateTimeOffset now = client.ServerTime ?? DateTimeOffset.UtcNow; // the signed time of the server beats the clock of this computer
            foreach (TierInfo tier in user.Tiers)
            {
                string until = tier.ExpiresAt == null
                    ? "lifetime"
                    : tier.ExpiresAt.Value.ToLocalTime().ToString("yyyy-MM-dd HH:mm") + " ("
                      + Math.Max(0, (int)(tier.ExpiresAt.Value - now).TotalDays) + " days left)";
                Console.WriteLine("  " + tier.Name + " (level " + tier.Level + "): " + until + (tier.Active ? "" : "  [expired]"));
            }
        }

        private static void ShowNotices(WardfixClient client)
        {
            try
            {
                // Security notices from you. They are plain text: never show them as HTML.
                foreach (Notice notice in client.Notices("en"))
                {
                    Console.WriteLine(Environment.NewLine + "*** " + notice.Subject + " ***" + Environment.NewLine + notice.Body);
                    client.NoticeShown(notice);
                }
            }
            catch (WardfixException)
            {
                // they come again at the next start
            }
        }

        private static void OfferUpdate(WardfixClient client)
        {
            try
            {
                Update update = client.CheckUpdate(); // works without a sign-in too
                if (update == null) return;
                Console.WriteLine(Environment.NewLine + "Version " + update.Version + " is available"
                                  + (update.Security ? " and closes a security flaw." : "."));
                if (!update.CanDownload)
                {
                    Console.WriteLine(update.DownloadRefused == "LICENSE_EXPIRED" ? "Your license has ended." : "Sign in to download it.");
                    return;
                }
                Console.Write("Download it now? (y/n) ");
                if ((Console.ReadLine() ?? "").Trim().ToLowerInvariant() != "y") return;
                // A program with a window calls DownloadUpdateAsync instead, and shows the progress.
                string path = client.DownloadUpdate(update);
                // The file is the one you signed. Starting it is up to your program: the SDK never does that. Check it once more
                // right before you start it.
                client.VerifyFile(path, update);
                Console.WriteLine("Downloaded and checked: " + path);
            }
            catch (UpdateException e)
            {
                // A refused update is not "no update": somebody may be holding a fix back. NO_RELEASE_KEY: you have not set up
                // signed releases yet.
                if (e.Code != "NO_RELEASE_KEY") Console.WriteLine("The update was refused: " + e.Explanation);
            }
            catch (IntegrityException)
            {
                Console.WriteLine("The answer about updates did not come from the real license server.");
            }
            catch (WardfixException)
            {
                // no connection, or too many requests: try again another time
            }
        }

        private static string ReadHidden(string prompt)
        {
            Console.Write(prompt);
            if (Console.IsInputRedirected) return Console.ReadLine() ?? "";
            var typed = new StringBuilder();
            while (true)
            {
                ConsoleKeyInfo key = Console.ReadKey(true);
                if (key.Key == ConsoleKey.Enter) break;
                if (key.Key == ConsoleKey.Backspace)
                {
                    if (typed.Length > 0) typed.Length--;
                }
                else if (!char.IsControl(key.KeyChar)) typed.Append(key.KeyChar);
            }
            Console.WriteLine();
            return typed.ToString();
        }
    }
}
