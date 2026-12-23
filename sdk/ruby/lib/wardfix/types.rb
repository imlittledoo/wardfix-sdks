# frozen_string_literal: true

require "json"

module Wardfix
  # One tier of a customer. `expires_at` is a Unix time or nil (no end).
  TierInfo = Data.define(:name, :level, :expires_at, :active) do
    # @return [Boolean] whether the tier counts right now
    def active? = active
  end

  # The person who is signed in. `level` is the highest level among the active tiers.
  # `offline` is true when this was read from the offline pass, because the server could not be reached.
  UserInfo = Data.define(:username, :level, :tiers, :created_at, :last_login, :offline) do
    # @return [Boolean]
    def offline? = offline

    # @return [TierInfo, nil] the tier with this name. Only active tiers count as access.
    def tier(name) = tiers.find { |tier| tier.name == name }

    # The same comparison the server makes.
    # @return [Boolean]
    def level?(wanted) = level >= wanted
  end

  # What the server says about your product. `status` is "active", "maintenance" or "disabled".
  AppInfo = Data.define(:name, :status, :latest_version, :min_version, :download_url, :message)

  # How long the program could go on without a connection, starting now.
  # `reason` is "valid", "no_pass", "expired", "clock_turned_back" and so on, `until_time` the Unix time at which the pass ends.
  OfflineStatus = Data.define(:usable, :reason, :until_time, :seconds_left, :level) do
    # @return [Boolean]
    def usable? = usable
  end

  # Until when the company supports the product. `ends_at` is nil when it set no date.
  SupportInfo = Data.define(:ends_at, :ended) do
    # @return [Boolean]
    def ended? = ended
  end

  # A message from the company about a security flaw. `subject` and `body` are plain text: never show them as HTML.
  Notice = Data.define(:id, :created_at, :severity, :exploited, :subject, :body, :versions, :fixed_in, :release_id) do
    # @return [Boolean]
    def exploited? = exploited
  end

  # The answer of one of your own endpoints. The content does not appear in the text form of the object.
  class ProxyResponse
    attr_reader :status, :content_type
    # @return [String] the bytes that arrived
    attr_reader :body

    def initialize(status, content_type, body)
      @status = status
      @content_type = content_type
      @body = body
    end

    # @return [String] the content as UTF-8, with replacement characters where it is not
    def text = body.dup.force_encoding(Encoding::UTF_8).scrub

    # @return [Object] the content read as JSON. Raises JSON::ParserError.
    def json = JSON.parse(text)

    def inspect = "#<Wardfix::ProxyResponse status=#{status} content_type=#{content_type.inspect} bytes=#{body.bytesize}>"
    alias to_s inspect
  end

  # A newer version whose signature was checked. `notes` and `published_at` are not covered by that signature.
  class Update
    attr_reader :id, :version, :sequence, :channel, :file_name, :size, :sha256, :expires_at, :notes, :published_at
    # @return [String] "", "LOGIN_REQUIRED" or "LICENSE_EXPIRED"
    attr_reader :download_refused
    # The signed statement and the download link. The link is private.
    # @api private
    attr_accessor :offer

    # @api private
    def initialize(id:, notes:, published_at:, download_refused:, offer:, manifest:)
      @id = id
      @notes = notes
      @published_at = published_at
      @download_refused = download_refused
      @offer = offer
      @version = manifest["version"]
      @sequence = manifest["sequence"]
      @channel = manifest["channel"]
      @security = manifest["security"]
      @file_name = manifest["file_name"]
      @size = manifest["size"]
      @sha256 = manifest["sha256"]
      @expires_at = manifest["expires_at"]
    end

    # @return [Boolean] whether this version closes a security flaw
    def security? = @security

    # @return [Boolean]
    def can_download? = download_refused.empty?

    def inspect
      "#<Wardfix::Update version=#{version.inspect} sequence=#{sequence} security=#{security?} file_name=#{file_name.inspect} " \
        "size=#{size} download_refused=#{download_refused.inspect}>"
    end
    alias to_s inspect
  end
end
