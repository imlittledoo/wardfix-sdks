package wardfix.example;

import java.io.BufferedReader;
import java.io.InputStreamReader;
import java.nio.charset.StandardCharsets;
import java.nio.file.Path;
import java.nio.file.Paths;
import wardfix.sdk.AuthError;
import wardfix.sdk.IntegrityError;
import wardfix.sdk.NetworkError;
import wardfix.sdk.Notice;
import wardfix.sdk.OfflineStatus;
import wardfix.sdk.Options;
import wardfix.sdk.SDKError;
import wardfix.sdk.Update;
import wardfix.sdk.UpdateError;
import wardfix.sdk.User;
import wardfix.sdk.WardfixClient;

/**
 * A complete console program with the Wardfix SDK: sign-in with a license key, offline use, security notices and a signed
 * update. Start from this one.
 *
 *   java -jar build/wardfix-example.jar path/to/sdk-config.json [version]
 */
public final class Example {
    private static final String VERSION = "1.0.0"; // the version of YOUR program

    public static void main(String[] args) throws Exception {
        Path config = Paths.get(args.length > 0 ? args[0] : "sdk-config.json");
        String version = args.length > 1 ? args[1] : VERSION;
        BufferedReader console = new BufferedReader(new InputStreamReader(System.in, StandardCharsets.UTF_8));

        Options options = new Options(version).onInvalid(reason -> {
            // Called on the heartbeat thread when access ends while the program runs. Save the work, then stop.
            System.out.println("Access ended: " + reason);
            System.exit(2);
        });
        try (WardfixClient client = new WardfixClient(WardfixClient.loadConfig(config), options)) {
            System.out.print("License key: ");
            System.out.flush();
            String key = console.readLine();
            User user;
            try {
                user = client.license(key == null ? "" : key.strip());
            } catch (AuthError e) {
                System.out.println("Refused: " + e.serverMessage() + " (" + e.code() + ")"); // the wording comes from the dashboard
                showUpdate(client); // an expired license may still get security fixes
                return;
            } catch (NetworkError e) {
                OfflineStatus pass = client.offlineStatus();
                System.out.println("The license server cannot be reached"
                        + (pass.reason().equals("clock_turned_back") ? ". Check the date of this computer." : " (" + e.offline() + ")."));
                return;
            } catch (IntegrityError e) {
                System.out.println("The answer was not genuine. Is a proxy or a fake server in between?");
                return;
            }
            System.out.println("Signed in as " + user.username() + ", access level " + user.level() + (user.offline() ? ", offline" : ""));
            if (user.offline()) {
                OfflineStatus pass = client.offlineStatus();
                System.out.println("Works without a connection for " + pass.secondsLeft() / 3600 + " more hours.");
            } else {
                for (Notice notice : client.notices("en")) {
                    // Plain text: never show it as HTML.
                    System.out.println("[" + notice.severity() + "] " + notice.subject() + "\n" + notice.body());
                    client.noticeShown(notice);
                }
                showUpdate(client);
            }
            if (user.hasLevel(2)) {
                System.out.println("The Pro part of the program is open.");
            }
            System.out.println("Press Enter to end.");
            console.readLine();
        } catch (SDKError e) {
            System.out.println("The settings are wrong: " + e.getMessage());
        }
    }

    private static void showUpdate(WardfixClient client) {
        try {
            Update update = client.checkUpdate();
            if (update == null) {
                System.out.println("This is the newest version.");
                return;
            }
            System.out.println("Version " + update.version + (update.security ? " fixes a security flaw" : " is out") + ".\n" + update.notes);
            if (!update.canDownload()) {
                System.out.println("Sign in, or renew the license, to download it.");
                return;
            }
            Path file = client.downloadUpdate(update, null, (done, total) -> System.out.print("\r" + (100 * done / total) + " %"));
            System.out.println();
            client.verifyFile(file, update); // right before the installer starts
            System.out.println("Checked and ready: " + file + ". Start it yourself; the SDK never runs anything.");
        } catch (UpdateError e) {
            System.out.println("The update was refused: " + e.explanation()); // not "no update": show it
        } catch (NetworkError e) {
            System.out.println("Updates cannot be checked now.");
        } catch (AuthError e) {
            System.out.println("Updates cannot be checked now: " + e.code());
        }
    }
}
