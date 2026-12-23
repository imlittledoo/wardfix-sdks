package wardfix.sdk;

import java.util.HashMap;
import java.util.Map;

/**
 * An update was refused or could not be fetched. {@link #code()} is one of the names of SPEC.md section 16. Never treat this
 * as "no update": somebody may be holding a fix back. Show {@link #explanation()}.
 */
public class UpdateError extends SDKError {
    private static final long serialVersionUID = 1L;
    private static final Map<String, String> MESSAGES = new HashMap<>();

    static {
        String[][] all = {
            {"NO_RELEASE_KEY", "This program was built without a release key, so it cannot check updates."},
            {"BAD_KEY_CHANGE", "A change of the release key is not genuine."},
            {"BAD_RELEASE", "The description of the update is damaged."},
            {"WRONG_KEY", "The update is not signed with the current release key."},
            {"BAD_SIGNATURE", "The signature of the update is not genuine."},
            {"WRONG_PRODUCT", "The update belongs to another product."},
            {"WRONG_PLATFORM", "The update is for another system."},
            {"WRONG_CHANNEL", "The update is from a channel this program does not follow."},
            {"WRONG_VERSION", "The update is not the version it claims to be."},
            {"BAD_FILE_NAME", "The file name of the update is not allowed."},
            {"EXPIRED_MANIFEST", "The signature of the update has run out. Check the date of this computer, or ask the maker of this program."},
            {"OLDER_VERSION", "The update is older than what is installed."},
            {"LOGIN_REQUIRED", "Sign in to download this update."},
            {"LICENSE_EXPIRED", "This update needs a running license."},
            {"BAD_LINK", "The download address is not allowed."},
            {"LINK_EXPIRED", "The download is not available any more. Check for updates again."},
            {"DOWNLOAD_BUSY", "Another copy of this program is downloading at the moment."},
            {"DOWNLOAD_TOO_SLOW", "The download was too slow and was stopped."},
            {"WRONG_SIZE", "The downloaded file has the wrong size. It was deleted."},
            {"WRONG_HASH", "The downloaded file is not the signed one. It was deleted."},
            {"DISK_FULL", "There is not enough free space for the update."},
            {"CANNOT_WRITE", "The update could not be saved."},
        };
        for (String[] pair : all) {
            MESSAGES.put(pair[0], pair[1]);
        }
    }

    private final String code;

    public UpdateError(String code) {
        super(code + ": " + MESSAGES.getOrDefault(code, code));
        this.code = code;
    }

    public String code() {
        return code;
    }

    /** A sentence to show the customer. */
    public String explanation() {
        return MESSAGES.getOrDefault(code, code);
    }
}
