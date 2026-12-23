// A complete small program with the Wardfix SDK: sign-in, offline use, notices and updates.
//
//     wardfix_example sdk-config.json            asks for a license key
//     wardfix_example sdk-config.json --hwid     only prints this computer's device ID, as the dashboard shows it
//
// Put the sdk-config.json from your product's page in the dashboard next to the program. Its values are public. Never load
// them from a server while the program runs: the keys in it are how the program recognises a false server.
#include <iostream>
#include <string>

#include "wardfix/wardfix.hpp"

namespace {

const char* const program_version = "1.0.0";  // YOUR version: the SDK compares it with the releases

void show_notices(wardfix::Client& client) {
    // Subjects and bodies are plain text from the company. Show them as text, never as HTML.
    for (const auto& notice : client.notices("en")) {
        std::cout << "\n[" << notice.severity << (notice.exploited ? ", exploited" : "") << "] " << notice.subject << "\n"
                  << notice.body << "\nFixed in " << notice.fixed_in << "\n";
        client.notice_shown(notice);
    }
}

void offer_update(wardfix::Client& client) {
    try {
        const auto update = client.check_update();
        if (!update) {
            std::cout << "This is the newest version.\n";
            return;
        }
        std::cout << "Version " << update->version << " is available" << (update->security ? " (a security fix)" : "") << ".\n";
        if (!update->can_download()) {
            std::cout << (update->download_refused == "LICENSE_EXPIRED" ? "It needs a running license.\n" : "Sign in to download it.\n");
            return;
        }
        std::cout << "Download it now? [y/N] ";
        std::string answer;
        std::getline(std::cin, answer);
        if (answer != "y" && answer != "Y") return;
        const auto path = client.download_update(*update, {}, [](std::int64_t done, std::int64_t total) {
            std::cout << "\r" << done * 100 / total << " %" << std::flush;
        });
        std::cout << "\nChecked and saved: " << path.u8string() << "\n";
        // The SDK starts nothing. Your program decides; check the file once more right before it runs.
        client.verify_file(path, *update);
        std::cout << "Start the installer yourself, then end this program.\n";
    } catch (const wardfix::UpdateError& e) {
        // Not "no update": somebody may be holding a fix back. Say so.
        std::cout << "The update could not be checked: " << e.message() << " (" << e.code() << ")\n";
    } catch (const wardfix::SDKError& e) {
        std::cout << "No connection for the update check (" << e.name() << ").\n";
    }
}

}  // namespace

int main(int argc, char** argv) {
    if (argc < 2) {
        std::cerr << "usage: wardfix_example sdk-config.json [--hwid]\n";
        return 2;
    }
    try {
        wardfix::Options options;
        options.on_invalid = [](const std::string& reason) {
            // Called from the background thread. Stop what needs a license; here the program simply ends.
            std::cerr << "\nAccess ended: " << reason << "\n";
            std::exit(1);
        };
        wardfix::Client client(wardfix::Config::from_file(argv[1]), program_version, options);
        if (argc > 2 && std::string(argv[2]) == "--hwid") {
            std::cout << client.hwid() << "\n";
            return 0;
        }

        std::cout << "License key: ";
        std::string key;
        std::getline(std::cin, key);
        try {
            const wardfix::User user = client.license(key);
            std::cout << "Signed in as " << user.username << ", access level " << user.level << (user.offline ? " (offline)" : "") << ".\n";
        } catch (const wardfix::UpdateRequiredError& e) {
            std::cout << e.message() << "\n";  // this version is too old to sign in, but it can still get the update
            offer_update(client);
            return 1;
        } catch (const wardfix::AuthError& e) {
            std::cout << (e.message().empty() ? e.code() : e.message()) << "\n";  // the wording comes from your dashboard
            return 1;
        } catch (const wardfix::NetworkError& e) {
            if (e.offline() == "clock_turned_back") std::cout << "Check the date of this computer.\n";
            else std::cout << "The license server cannot be reached, and this computer has no usable offline pass.\n";
            return 1;
        }

        const auto status = client.offline_status();
        if (status.usable) std::cout << "Works without a connection for " << status.seconds_left / 3600 << " more hours.\n";
        if (client.notices_waiting() > 0) show_notices(client);
        offer_update(client);

        // ... your program ...

        client.close();  // signs out; the session is free at once. The destructor does it too.
    } catch (const wardfix::SDKError& e) {
        std::cerr << "Wardfix: " << e.what() << "\n";
        return 1;
    }
    return 0;
}
