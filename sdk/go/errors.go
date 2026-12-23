package wardfix

import "errors"

// Every error of this package is one of the types below (SPEC section 16). None of them ever holds a license key, a
// password, an installation token, a session key, a pass or a download link, and none wraps an error of the HTTP library.
//
//	var auth *wardfix.AuthError
//	if a, ok := wardfix.AsAuthError(err); ok { fmt.Println(a.Message) }   // also for RateLimited, UpdateRequired, Maintenance

// Error is implemented by every error of this package.
type Error interface {
	error
	wardfix()
}

// SDKError: wrong settings, or a wrong argument.
type SDKError struct{ Message string }

func (e *SDKError) Error() string { return e.Message }
func (*SDKError) wardfix()        {}

// NetworkError: nobody answered, or not in the right form for HTTP. After a sign-in or Check, Offline says why the
// offline pass did not help ("no_pass", "expired", "clock_turned_back", "other_user", ...); it is empty otherwise.
type NetworkError struct {
	Message string
	Offline string
}

func (e *NetworkError) Error() string { return e.Message }
func (*NetworkError) wardfix()        {}

// IntegrityError: the answer is not genuine. Never repeat by yourself, never go on as if it were fine.
type IntegrityError struct{ Message string }

func (e *IntegrityError) Error() string { return e.Message }
func (*IntegrityError) wardfix()        {}

// SessionExpiredError: the session is over and could not be renewed.
type SessionExpiredError struct{ Message string }

func (e *SessionExpiredError) Error() string { return e.Message }
func (*SessionExpiredError) wardfix()        {}

// AuthError: the real server refused. Code is the server's code (codes this SDK does not know are passed on), Message
// the company's text to show, Data the rest of the answer.
type AuthError struct {
	Code    string
	Message string
	Data    map[string]any
	handled bool
}

func (e *AuthError) Error() string {
	if e.Message != "" {
		return e.Code + ": " + e.Message
	}
	return e.Code
}
func (*AuthError) wardfix()           {}
func (e *AuthError) auth() *AuthError { return e }

// RateLimitedError (codes RATE_LIMITED and BLOCKED): try again after RetryAfter seconds.
type RateLimitedError struct {
	AuthError
	RetryAfter int64
}

// UpdateRequiredError: this version is no longer let in. DownloadURL comes from the server without a signature of the
// company: a program that shows or opens it trusts the server.
type UpdateRequiredError struct {
	AuthError
	DownloadURL string
}

// MaintenanceError: the product is in maintenance.
type MaintenanceError struct{ AuthError }

type authLike interface{ auth() *AuthError }

// AsAuthError finds the AuthError in err, also inside RateLimitedError, UpdateRequiredError and MaintenanceError.
func AsAuthError(err error) (*AuthError, bool) {
	var a authLike
	if errors.As(err, &a) {
		return a.auth(), true
	}
	return nil, false
}

var updateMessages = map[string]string{
	"NO_RELEASE_KEY":    "This program was built without a release key, so it cannot check updates.",
	"BAD_KEY_CHANGE":    "A change of the release key is not genuine.",
	"BAD_RELEASE":       "The description of the update is damaged.",
	"WRONG_KEY":         "The update is not signed with the current release key.",
	"BAD_SIGNATURE":     "The signature of the update is not genuine.",
	"WRONG_PRODUCT":     "The update belongs to another product.",
	"WRONG_PLATFORM":    "The update is for another system.",
	"WRONG_CHANNEL":     "The update is from a channel this program does not follow.",
	"WRONG_VERSION":     "The update is not the version it claims to be.",
	"BAD_FILE_NAME":     "The file name of the update is not allowed.",
	"EXPIRED_MANIFEST":  "The signature of the update has run out. Check the date of this computer, or ask the maker of this program.",
	"OLDER_VERSION":     "The update is older than what is installed.",
	"LOGIN_REQUIRED":    "Sign in to download this update.",
	"LICENSE_EXPIRED":   "This update needs a running license.",
	"BAD_LINK":          "The download address is not allowed.",
	"LINK_EXPIRED":      "The download is not available any more. Check for updates again.",
	"DOWNLOAD_BUSY":     "Another copy of this program is downloading at the moment.",
	"DOWNLOAD_TOO_SLOW": "The download was too slow and was stopped.",
	"WRONG_SIZE":        "The downloaded file has the wrong size. It was deleted.",
	"WRONG_HASH":        "The downloaded file is not the signed one. It was deleted.",
	"DISK_FULL":         "There is not enough free space for the update.",
	"CANNOT_WRITE":      "The update could not be saved.",
}

// UpdateError: an update was refused or could not be fetched. Never treat it as "no update": somebody may be holding a
// fix back.
type UpdateError struct {
	Code    string
	Message string
}

func newUpdateError(code string) *UpdateError {
	m, ok := updateMessages[code]
	if !ok {
		m = code
	}
	return &UpdateError{code, m}
}

func (e *UpdateError) Error() string { return e.Code + ": " + e.Message }
func (*UpdateError) wardfix()        {}

func codeOf(err error) string {
	if a, ok := AsAuthError(err); ok {
		return a.Code
	}
	var u *UpdateError
	if errors.As(err, &u) {
		return u.Code
	}
	return ""
}

func isNetwork(err error) bool {
	var n *NetworkError
	return errors.As(err, &n)
}

func isSessionExpired(err error) bool {
	var s *SessionExpiredError
	return errors.As(err, &s)
}

func isIntegrity(err error) bool {
	var i *IntegrityError
	return errors.As(err, &i)
}

func isOurs(err error) bool {
	var e Error
	return errors.As(err, &e)
}
