# frozen_string_literal: true

module Wardfix
  # Base class of every error this SDK raises. Raised itself for wrong settings.
  class SDKError < StandardError; end

  # The server could not be reached or answered with an unexpected HTTP status.
  class NetworkError < SDKError
    # When a sign-in or `check` fails with this, `offline` says why the offline pass did not help: "no_pass", "expired",
    # "clock_turned_back" or another reason of Client#offline_status. It is empty for every other call.
    # @return [String]
    attr_accessor :offline

    def initialize(message = "no connection")
      super
      @offline = ""
    end
  end

  # An answer failed verification: forged, changed, replayed or out of order. The session is destroyed.
  # Never repeat the call by yourself, and never go on as if it had been fine.
  class IntegrityError < SDKError; end

  # The session ended or was revoked, and could not be renewed.
  class SessionExpiredError < SDKError; end

  # The real server refused. `code` is one of the documented error codes, `message` the text of the company: show it.
  class AuthError < SDKError
    # @return [String]
    attr_reader :code
    # @return [Hash] more about the refusal, with text as keys
    attr_reader :data

    def initialize(code, message = "", data = {})
      @code = code
      @data = data
      super(message.empty? ? code : message)
    end

    # Takes the installation token and a download link out: programs log errors.
    # @api private
    def remove_private_data!
      @data = @data.except("installation", "security_release")
    end

    # True for the first caller only, so that one refusal is judged once.
    # @api private
    def first_look?
      return false if @seen

      @seen = true
    end
  end

  # Too many attempts (`RATE_LIMITED`) or a blocked address (`BLOCKED`).
  class RateLimitedError < AuthError
    # @return [Integer] seconds to wait
    attr_reader :retry_after

    def initialize(message = "", retry_after = 0, code = "RATE_LIMITED")
      super(code, message, { "retry_after" => retry_after })
      @retry_after = retry_after
    end
  end

  # This program is older than the minimum version set in the dashboard.
  class UpdateRequiredError < AuthError
    # @return [String] the address the company entered in the dashboard, or ""
    attr_reader :download_url

    def initialize(message = "", download_url = "")
      super("UPDATE_REQUIRED", message, { "download_url" => download_url })
      @download_url = download_url
    end
  end

  # The product is paused.
  class MaintenanceError < AuthError
    def initialize(message = "")
      super("MAINTENANCE", message)
    end
  end

  # An update was refused or could not be fetched. `code` is one of the names below, `message` an English sentence.
  #
  # Never treat this as "no update": somebody may be holding a fix back.
  class UpdateError < SDKError
    MESSAGES = {
      "NO_RELEASE_KEY" => "This program was built without a release key, so it cannot check updates.",
      "BAD_KEY_CHANGE" => "A change of the release key is not genuine.",
      "BAD_RELEASE" => "The description of the update is damaged.",
      "WRONG_KEY" => "The update is not signed with the current release key.",
      "BAD_SIGNATURE" => "The signature of the update is not genuine.",
      "WRONG_PRODUCT" => "The update belongs to another product.",
      "WRONG_PLATFORM" => "The update is for another system.",
      "WRONG_CHANNEL" => "The update is from a channel this program does not follow.",
      "WRONG_VERSION" => "The update is not the version it claims to be.",
      "BAD_FILE_NAME" => "The file name of the update is not allowed.",
      "EXPIRED_MANIFEST" => "The signature of the update has run out. Check the date of this computer, or ask the maker of this program.",
      "OLDER_VERSION" => "The update is older than what is installed.",
      "LOGIN_REQUIRED" => "Sign in to download this update.",
      "LICENSE_EXPIRED" => "This update needs a running license.",
      "BAD_LINK" => "The download address is not allowed.",
      "LINK_EXPIRED" => "The download is not available any more. Check for updates again.",
      "DOWNLOAD_BUSY" => "Another copy of this program is downloading at the moment.",
      "DOWNLOAD_TOO_SLOW" => "The download was too slow and was stopped.",
      "WRONG_SIZE" => "The downloaded file has the wrong size. It was deleted.",
      "WRONG_HASH" => "The downloaded file is not the signed one. It was deleted.",
      "DISK_FULL" => "There is not enough free space for the update.",
      "CANNOT_WRITE" => "The update could not be saved."
    }.freeze

    # @return [String]
    attr_reader :code

    def initialize(code)
      @code = code
      super(MESSAGES.fetch(code, code))
    end
  end
end
