# frozen_string_literal: true

require "json"
require "monitor"
require "securerandom"
require "tmpdir"
require "uri"

module Wardfix
  module Internal
    # Signs out when the program ends normally: a session left open counts against the customer's limit until it times out.
    module AtExit
      CLIENTS = ObjectSpace::WeakMap.new
      MUTEX = Mutex.new

      # The handler is registered at the first sign-in and not when the file is loaded. So it also runs in a program whose
      # whole work happens in an at_exit block of its own.
      def self.add(client)
        MUTEX.synchronize do
          CLIENTS[client] = true
          unless @registered
            @registered = true
            at_exit { run }
          end
        end
      end

      def self.remove(client) = MUTEX.synchronize { CLIENTS.delete(client) }

      def self.run
        CLIENTS.keys.each do |client|
          client.__send__(:end_session)
        rescue StandardError
          nil # the program is ending; nobody can do anything about it
        end
      end
    end
  end

  # One product on one computer. All methods can be called from any thread; calls to the server run one after the other.
  #
  #   client = Wardfix::Client.from_file("sdk-config.json", version: "1.0.0")
  #   user = client.license(key)
  #
  # Every answer of the server is signed, and nothing counts before its signature was checked. See README.md.
  class Client
    include Internal

    # Refusals that raise RateLimitedError.
    WAIT_CODES = %w[RATE_LIMITED BLOCKED].freeze
    # The server is there but gave no verdict. For the offline pass this is the same as not reaching it.
    NO_VERDICT = %w[BUSY INTERNAL_ERROR].freeze
    # Refusals that say nothing about whether this customer may use the program: the offline pass stays.
    PASS_STAYS = (NO_VERDICT + %w[RATE_LIMITED MAINTENANCE UPDATE_REQUIRED SESSION_LIMIT LIMIT_REACHED INVALID_PARAMS
                                  INVALID_REQUEST UNKNOWN_METHOD ALREADY_AUTHENTICATED NOT_AUTHENTICATED]).freeze
    # These may be about a typing mistake. They count only when the same details were accepted before.
    MAYBE_A_TYPO = %w[INVALID_CREDENTIALS BLOCKED KEY_USED KEY_EXPIRED KEY_REQUIRED USERNAME_TAKEN REGISTRATION_CLOSED].freeze
    # A report refused for one of these reasons is kept for later.
    REPORT_AGAIN = (NO_VERDICT + %w[RATE_LIMITED BLOCKED MAINTENANCE INSTALLATION_UNKNOWN]).freeze
    SIDE_SESSION_AGE = 50 # seconds; the server closes a session without sign-in after 60
    REDIRECTS = [301, 302, 303, 307, 308].freeze
    FORK = Mutex.new
    private_constant :WAIT_CODES, :NO_VERDICT, :PASS_STAYS, :MAYBE_A_TYPO, :REPORT_AGAIN, :SIDE_SESSION_AGE, :REDIRECTS, :FORK

    # Reads the dashboard's `sdk-config.json`.
    # @param path [String]
    # @return [Hash]
    def self.load_config(path)
      Internal::Protocol.json_object(File.binread(path))
    rescue SystemCallError, IOError => e
      raise SDKError, "cannot read #{path}: #{e.class.name}", cause: nil
    rescue Internal::Malformed
      raise SDKError, "#{path} must contain a JSON object", cause: nil
    end

    # A client from the dashboard's `sdk-config.json`. Takes every option of #initialize.
    # @return [Client]
    def self.from_file(path = "sdk-config.json", **options) = new(load_config(path), **options)

    # With a block: hands the client to it, closes it afterwards and returns what the block returned.
    def self.open(config, **options)
      client = new(config, **options)
      return client unless block_given?

      begin
        yield client
      ensure
        client.close
      end
    end

    # @return [String] which file an update must have, e.g. "windows-x64"
    attr_reader :platform
    # @return [String] "stable" or "beta"
    attr_reader :channel

    # @param config [Hash] what `sdk-config.json` holds. Build it into your program, never load it from the server.
    # @param version [String] the version of YOUR program
    # @param on_invalid [#call, nil] gets the reason when access ends while the program runs. It is called from a background
    #   thread. Without it the process ends with status 1.
    # @param heartbeat_interval [Numeric] seconds between two checks in the background, 0 for none
    # @param timeout [Numeric] seconds for one wait. A whole call takes at most three times as long.
    # @param fingerprint [String, nil] bytes that identify this computer, instead of those the SDK finds
    # @param client_hash [String, nil, :auto] SHA-256 of the program file as hex
    # @param platform [String, nil] found out by itself if you leave it out
    # @param channel [String, nil] taken from the configuration if you leave it out
    # @param state_dir [String, nil, :auto] folder for the state file. nil keeps everything in memory: then nothing works
    #   offline after a restart.
    # @param proxy [String, nil, :system] :system uses the proxy set in the system, nil none, an address names one
    # @param ca_file [String, nil] file with more certificates (PEM) to trust, for a company network
    # @param logger [#warn, #error, nil] for the few things worth a line. No secrets appear in it.
    # @raise [SDKError] wrong settings. Nothing was sent then.
    def initialize(config, version:, on_invalid: nil, heartbeat_interval: 60, timeout: 10, fingerprint: nil, client_hash: :auto,
                   platform: nil, channel: nil, state_dir: :auto, proxy: :system, ca_file: nil, logger: nil)
      Protocol.check_crypto!
      read_config(config, channel)
      raise SDKError, "version may contain letters, digits, dots, plus and minus, at most 32 characters" unless
        Protocol.matches?(version, Protocol::VERSION)

      @version = version
      @platform = platform || Device.platform
      raise SDKError, "platform must be a name such as windows-x64" unless Protocol.matches?(@platform, Protocol::PLATFORM)
      raise SDKError, "timeout must be more than 0" unless timeout.is_a?(Numeric) && timeout.positive?
      raise SDKError, "heartbeat_interval must be a number" unless heartbeat_interval.is_a?(Numeric)

      @timeout = timeout
      @heartbeat_interval = heartbeat_interval
      @on_invalid = on_invalid || ->(_reason) { Process.exit!(1) }
      @logger = logger
      @hwid = Protocol.compute_hwid(@app_id, fingerprint || Device.raw_fingerprint)
      @client_hash = client_hash == :auto ? Device.program_hash : client_hash
      raise SDKError, "proxy must be :system, nil or an address" unless [:system, nil].include?(proxy) || proxy.is_a?(String)

      @proxy = proxy.is_a?(String) ? Network.parse_proxy(proxy) : proxy
      @tls = Network.trusted_certificates(ca_file)
      start_empty
      @state = State.new(state_dir == :auto ? State.default_folder : state_dir, @app_id, hwid)
      load_pass
      notice_installed_update
    end

    # @return [UserInfo, nil] who is signed in
    def user = after_fork { @user }

    # @return [AppInfo, nil] what the server said about the product at the last contact
    def app = @app

    # @return [String] this device's ID as hex, as the dashboard shows it
    def hwid = Protocol.hex(@hwid)

    # @return [Integer, nil] Unix time of the last signed answer. Compare the end of a tier with this, not with the clock of
    #   the computer.
    def server_time = @server_time

    # @return [Integer] how many notices waited at the last answer
    def notices_waiting = @notices_waiting

    # @return [Hash, nil] `version`, `sequence` and `security` of the last check. A hint that check_update is worth a call,
    #   nothing more.
    def latest = @latest

    # @return [SupportInfo, nil] as of the last check_update
    def support = @support

    # @return [Boolean] somebody is signed in, or the offline pass stands in for that
    def authenticated? = after_fork { !@user.nil? && (!@session.nil? || @offline) }

    # @return [Boolean] the program runs on its offline pass
    def offline? = after_fork { @offline }

    # @return [String] why the state file could not be read or written the last time, or "". The program works all the same,
    #   but it forgets the offline pass when it ends.
    def state_error = @state.error

    def inspect = "#<Wardfix::Client version=#{@version.inspect} authenticated=#{authenticated?} offline=#{offline?}>"
    alias to_s inspect

    # --- sign-in ---------------------------------------------------------------------------------------------------

    # Makes a new session and returns what the server says about the product. You rarely need this: `license`, `login` and
    # `register` do it by themselves.
    # @return [AppInfo]
    def connect
      locked do
        destroy
        open_session
        @app
      end
    end

    # Signs in with a license key alone. Without a connection the offline pass of this device stands in.
    # @return [UserInfo]
    def license(key)
      key = utf8(key)
      authenticate("license", { "key" => key }, [:license, key])
    end

    # Signs in to an account. Without a connection the offline pass of the same account stands in; nobody can check the
    # password then.
    # @return [UserInfo]
    def login(username, password)
      username = utf8(username)
      password = utf8(password)
      authenticate("login", { "username" => username, "password" => password }, [:login, username, password])
    end

    # Makes an account and signs in to it. Always needs the server.
    # @param key [String, nil] a license key, if the product asks for one
    # @return [UserInfo]
    def register(username, password, key: nil)
      username = utf8(username)
      password = utf8(password)
      params = { "username" => username, "password" => password }
      params["key"] = utf8(key) unless key.nil? || key.empty?
      authenticate("register", params, [:login, username, password])
    end

    # Adds the tier and the time of another key to the customer who is signed in.
    # @return [UserInfo]
    def redeem(key)
      key = utf8(key)
      locked { @user = read_user(rpc("redeem", { "key" => key })["user"]) }
    end

    # Asks the server now whether access is still good. The heartbeat does this for you.
    # When the server cannot be reached and the offline pass is good, the user comes back with `offline?` true.
    # @return [UserInfo]
    def check
      locked do
        begin
          absorb(rpc("check", { "platform" => @platform }))
        rescue NetworkError, AuthError => e
          refused(e, typed: false) if e.is_a?(AuthError)
          raise if @credentials.nil? || !continue_offline(e, @credentials)
        end
        @user
      end
    end

    # Ends the session and stops the heartbeat. The client can sign in again.
    #
    # The offline pass stays, so that a program which signs out whenever it ends can start without a connection. Call #forget
    # as well when a person signs out for good.
    def logout
      stop_heartbeat
      locked do
        rpc("logout", {}, retry_once: false) if @session&.signed_in
      ensure
        destroy
        @credentials = nil
      end
      nil
    end

    # Signs out if necessary, without raising and without waiting long.
    def close
      end_session
      stop_heartbeat
      @credentials = nil # also when a call that is still running held the lock
      nil
    end

    # --- offline use -----------------------------------------------------------------------------------------------

    # Whether this program could go on without a connection, and for how long. Asks nobody.
    # @return [OfflineStatus]
    def offline_status
      document = @pass
      return OfflineStatus.new(usable: false, reason: "no_pass", until_time: nil, seconds_left: 0, level: 0) if document.nil?

      now = Clock.now
      reason, level = Protocol.judge_pass(document, now, @latest_seen)
      usable = reason == "valid"
      OfflineStatus.new(usable: usable, reason: reason, until_time: document["valid_until"],
                        seconds_left: usable ? document["valid_until"] - now : 0, level: level)
    end

    # Removes the offline pass and the installation token from this computer, e.g. when somebody signs out of a shared one. The
    # number of the installed release and the release key stay: they protect against old versions.
    def forget
      locked do
        @pass = @pass_answer = nil
        @state.change { |data| %w[offline_pass installation report].each { |name| data.delete(name) } }
      end
      nil
    end

    # --- what your product offers ------------------------------------------------------------------------------------

    # @return [String] a variable you set in the dashboard
    def get_var(name) = rpc("var.get", { "name" => utf8(name) })["value"].to_s

    # @return [String] a variable stored for this customer. A missing one raises AuthError with the code NOT_FOUND.
    def get_user_var(name) = rpc("uservar.get", { "name" => utf8(name) })["value"].to_s

    # Writes a variable of this customer, if you allow that in the dashboard.
    def set_user_var(name, value)
      rpc("uservar.set", { "name" => utf8(name), "value" => utf8(value) })
      nil
    end

    # Fetches a protected file into memory. Nothing touches the disk unless you write it there.
    # @return [String] bytes
    def get_payload(name) = decode64(rpc("payload.get", { "name" => utf8(name) })["data"])

    # Calls one of your own endpoints through the server.
    # @example client.call("quote", symbol: "ACME")
    # @return [ProxyResponse]
    def call(name, **params)
      data = rpc("proxy.call", { "name" => utf8(name), "params" => params })
      ProxyResponse.new(data["status"].is_a?(Integer) ? data["status"] : 0, Protocol.plain(data["content_type"]),
                        decode64(data.fetch("body", "")))
    end

    # Writes one line (at most 256 characters) to the event log of the product.
    def log(message)
      rpc("log", { "message" => utf8(message)[0, 256] })
      nil
    end

    # Bans this customer and device for good, if the product allows it. For your own tamper checks; there is no way back from here.
    def selfban(reason = "")
      locked do
        rpc("selfban", { "reason" => utf8(reason)[0, 256] }, retry_once: false)
        drop_pass
        destroy
        @credentials = nil
      end
      stop_heartbeat
      nil
    end

    # --- updates and notices: also without a sign-in -------------------------------------------------------------------

    # The newest release for this computer if it is newer than this program, otherwise nil.
    #
    # Works without a sign-in and after a license ran out.
    # @param key [String, nil] a license key somebody typed in. It opens the download on a computer that never signed in.
    # @return [Update, nil]
    # @raise [UpdateError] an update that cannot be trusted. That is not "no update": show it, somebody may be holding a fix back.
    def check_update(key: nil)
      params = { "platform" => @platform, "channel" => @channel }
      params["key"] = utf8(key) unless key.nil? || key.empty?
      locked do
        data = open_call("release.latest", params)
        saw_server_time(data["server_time"])
        read_support(data["support"])
        offer, result, manifest = newest(data["release"], data.fetch("key_changes", []))
        send_report
        result == "update" ? as_update(offer, manifest) : nil
      end
    end

    # Fetches the file, checks size and SHA-256 and returns its path. Does not run, install or unpack anything.
    #
    # Waits until the file is there, so call it from a worker thread. An interrupted download goes on where it stopped, if the
    # server can do that. The block gets the bytes that are there and the size now and then; `break` or an exception in it stops
    # the download, and what is there stays for the next time.
    # @param folder [String, nil] default: next to the state file. The file gets a folder of its own below it.
    # @yieldparam done [Integer]
    # @yieldparam total [Integer]
    # @return [String]
    def download_update(update, folder: nil, &progress)
      _, manifest = locked { judge(update.offer, []) }
      raise UpdateError, update.download_refused unless update.can_download?

      path = begin
        fetch_into(download_folder(folder), update, manifest, progress)
      rescue UpdateError => e
        report(update.id, "failed", e.code) if %w[WRONG_SIZE WRONG_HASH].include?(e.code)
        raise
      end
      note = { "release_id" => update.id, "version" => manifest["version"], "sequence" => manifest["sequence"] }
      locked do
        @state.change { |data| data["update"] = note }
        report(update.id, "downloaded", "")
      end
      path
    end

    # Checks a downloaded file again. Call it right before you start the installer.
    # @raise [UpdateError] the file is not the signed one
    def verify_file(path, update)
      _, manifest = locked { judge(update.offer, []) }
      problem = Files.problem(path, manifest)
      raise UpdateError, problem if problem
    end

    # Tells the company what became of an update: "downloaded", "installed" or "failed".
    #
    # `download_update` reports "downloaded" itself, and the new version reports "installed" at its first contact. Call this when
    # your installer failed, or when the program goes on running after the installation.
    # @param detail [String] a short text without personal data
    # @return [Boolean] false: not delivered yet. The SDK tries again at the next contact.
    def report_update(update, state, detail = "")
      state = state.to_s
      raise ArgumentError, "state must be downloaded, installed or failed" unless %w[downloaded installed failed].include?(state)

      detail = utf8(detail)
      locked do
        if state == "installed"
          remember_installed(update.sequence, update.version)
          @state.change { |data| data.delete("update") }
        end
        report(update.id, state, detail)
      end
    end

    # Security notices for this installation, oldest first. Show each one as plain text, then call #notice_shown.
    # @param language [String] "en" or "fr"
    # @return [Array<Notice>]
    def notices(language = "en")
      found = open_call("notice.list", { "language" => utf8(language)[0, 16] })["notices"]
      (found.is_a?(Array) ? found : []).filter_map { |entry| as_notice(entry) }
    end

    # The person has seen this notice.
    def notice_shown(notice)
      locked do
        open_call("notice.shown", { "id" => notice.id })
        @notices_waiting = [@notices_waiting - 1, 0].max
      end
      nil
    end

    private

    # --- settings and locks ------------------------------------------------------------------------------------------

    def read_config(config, channel)
      raise SDKError, "config must be a Hash" unless config.is_a?(Hash)

      config = config.transform_keys(&:to_s)
      @owner_id = config["owner_id"]
      @app_id = config["app_id"]
      raise SDKError, "invalid config: owner_id and app_id are required" unless [@owner_id, @app_id].all? do |id|
        Protocol.matches?(id, /\A[A-Za-z0-9_-]{1,64}\z/)
      end
      raise SDKError, "unsupported protocol version" unless config.fetch("protocol", 1).eql?(1)

      @server = server_address(config)
      @keys = pinned_keys(config["public_keys"])
      @release_key = release_key(config["release_public_key"])
      @channel = channel || (config["channel"].to_s.empty? ? "stable" : config["channel"])
      raise SDKError, "channel must be stable or beta" unless Protocol::CHANNELS.include?(@channel)
    end

    # `domain` in the settings, then WARDFIX_DOMAIN in the environment, replace `server_url`.
    def server_address(config)
      domain = [config["domain"], ENV.fetch("WARDFIX_DOMAIN", nil)].map { |text| text.to_s.strip }.find { |text| !text.empty? }
      address = (domain || config["server_url"]).to_s.sub(%r{/+\z}, "")
      if domain && !address.include?("://")
        host = URI.parse("https://#{address}").hostname
        address = "#{Protocol.local?(host) ? 'http' : 'https'}://#{address}"
      end
      uri = URI.parse(address)
      plain = uri.scheme == "http" && Protocol.local?(uri.hostname)
      raise SDKError, "server_url must use https://" unless uri.scheme == "https" || plain
      raise SDKError, "server_url must be an address such as https://license.example.com" if
        uri.hostname.to_s.empty? || uri.userinfo || uri.query || uri.fragment

      address
    rescue URI::Error
      raise SDKError, "server_url must be an address such as https://license.example.com", cause: nil
    end

    def pinned_keys(list)
      raise Malformed unless list.is_a?(Array) && !list.empty?

      list.to_h do |entry|
        raise Malformed unless entry.is_a?(Hash)

        entry = entry.transform_keys(&:to_s)
        key = Protocol.b64u_decode(entry["key"])
        raise Malformed unless Protocol.text?(entry["kid"]) && key.bytesize == 32

        [entry["kid"], key]
      end
    rescue Malformed
      raise SDKError, "invalid config: public_keys must contain Ed25519 keys", cause: nil
    end

    # Empty when the program was built without one: then every update check fails with NO_RELEASE_KEY.
    def release_key(text)
      key = Protocol.b64u_decode(text.nil? ? "" : text)
      raise Malformed unless [0, 32].include?(key.bytesize)

      key
    rescue Malformed
      raise SDKError, "invalid config: release_public_key must be an Ed25519 public key", cause: nil
    end

    def start_empty
      @pid = Process.pid
      @lock = Monitor.new
      @session = nil # the session somebody signs in with
      @side = nil # a session without sign-in, for updates and notices
      @user = nil
      @offline = false
      @credentials = nil
      @accepted = false # false: typed in while offline, so they may be wrong
      @app = nil
      @server_time = nil
      @held_fix = nil # the security release named in a refused sign-in
      @notices_waiting = 0
      @latest = nil
      @support = nil
      @heartbeat = nil
      @heartbeat_stop = nil
    end

    # One call at a time: the counter of a session is the nonce of its encryption.
    def locked(&block) = after_fork { @lock.synchronize(&block) }

    # A web server such as Puma or Unicorn copies the running process. Two processes must never use one session, because both
    # would encrypt with the same counter. So the copy forgets all sessions before it does anything else.
    def after_fork
      if @pid != Process.pid
        FORK.synchronize do
          if @pid != Process.pid
            @lock = Monitor.new # the old one may belong to a thread that does not exist here
            @heartbeat = @heartbeat_stop = @side = nil
            destroy
            @state.after_fork
            @pid = Process.pid # last: until now every other thread waits above
          end
        end
      end
      yield
    end

    # Text for the server. The message of an encoding error contains a part of the text, so it is not passed on.
    def utf8(text)
      text = text.to_s
      text = text.dup.force_encoding(Encoding::UTF_8) if text.encoding == Encoding::BINARY
      text = text.encode(Encoding::UTF_8)
      raise ArgumentError, "text must be valid UTF-8" unless text.valid_encoding?

      text
    rescue EncodingError
      raise ArgumentError, "text must be valid UTF-8", cause: nil
    end

    def decode64(text)
      raise IntegrityError, "malformed answer" unless text.is_a?(String)

      text.unpack1("m0")
    rescue ArgumentError
      raise IntegrityError, "malformed answer", cause: nil
    end

    def write_log(level, text)
      @logger&.public_send(level, "wardfix: #{text}")
    rescue StandardError
      nil
    end

    # --- transport -----------------------------------------------------------------------------------------------------

    # [HTTP status, content]. NetworkError for everything that is not a complete answer in time.
    def post(path, data, type, limit: Network::SMALL, total: nil, wait: @timeout)
      total ||= 3 * wait
      give_up = Clock.monotonic + total
      transfer = Network::Transfer.new("POST", @server + path, { "Content-Type" => type }, data, wait: wait, first: total,
                                                                                                 limit: limit, tls: @tls, proxy: @proxy)
      blocks = []
      size = 0
      while (block = transfer.next_block(give_up - Clock.monotonic))
        size += block.bytesize
        raise NetworkError, "the answer is too large" if size > limit

        blocks << block
      end
      expected = transfer.content_length
      raise NetworkError, "the answer was cut short" if expected && size < expected

      [transfer.status, blocks.join]
    ensure
      transfer&.close
    end

    def destroy
      @session = nil
      @user = nil
      @offline = false
    end

    # The session is over. Whoever was signed in on the offline pass still is: nothing new was learned about them.
    def drop_session
      @session = nil
      @user = nil unless @offline
    end

    def open_session
      @session = nil
      @session = handshake(update: false)
    end

    # A new session. With `update` the server lets a program in that is too old to sign in, so it can get the fix.
    def handshake(update:)
      private_key = OpenSSL::PKey.generate_key("X25519")
      client_nonce = SecureRandom.random_bytes(32)
      request = { "v" => 1, "owner_id" => @owner_id, "app_id" => @app_id, "version" => @version, "hwid" => Protocol.b64u(@hwid),
                  "client_pub" => Protocol.b64u(private_key.raw_public_key), "client_nonce" => Protocol.b64u(client_nonce),
                  "kids" => @keys.keys.first(16) }
      request["update"] = true if update
      status, content = post("/api/v1/init", JSON.generate(request), "application/json", limit: Network::HANDSHAKE)
      raise NetworkError, "init failed with HTTP #{status}" unless status == 200

      session, data = Protocol.finish_handshake(content, public_keys: @keys, owner_id: @owner_id, app_id: @app_id,
                                                         version: @version, hwid: @hwid, private_key: private_key,
                                                         client_nonce: client_nonce)
      raise_refusal(data, data["data"].is_a?(Hash) ? data["data"] : data) if session.nil?
      @app = AppInfo.new(**AppInfo.members.to_h { |name| [name, Protocol.plain(data["app"][name.to_s])] })
      saw_server_time(data["server_time"])
      session
    end

    def raise_refusal(answer, data)
      code = Protocol.plain(answer["code"])
      code = "ERROR" if code.empty?
      message = Protocol.plain(answer["message"])
      wait = data["retry_after"]
      error = if WAIT_CODES.include?(code)
                RateLimitedError.new(message, Protocol.int?(wait, 0, Protocol::MAX_TIME) ? wait : 0, code)
              elsif code == "UPDATE_REQUIRED"
                UpdateRequiredError.new(message, Protocol.plain(data["download_url"]))
              elsif code == "MAINTENANCE"
                MaintenanceError.new(message)
              else
                AuthError.new(code, message, data)
              end
      raise error, cause: nil
    end

    # One call on `session`. After SessionExpiredError and IntegrityError this session must not be used again.
    def exchange(session, method, params, total: nil, wait: @timeout)
      limit = Network::SMALL
      if method == "payload.get"
        limit = Network::LARGE
        total = [600, 3 * wait].max
      end
      plaintext = write_call(method, params)
      counter = session.next_counter
      frame = Protocol.encode_request(session.k_c2s, session.id, counter, plaintext)
      status, content = post("/api/v1/rpc", frame, "application/octet-stream", limit: limit, total: total, wait: wait)
      raise SessionExpiredError, "session rejected (HTTP #{status})" if [401, 409].include?(status)
      raise IntegrityError, "server rejected the request frame (changed on the way?)" if status == 400
      raise NetworkError, "rpc failed with HTTP #{status}" unless status == 200

      result = read_answer(Protocol.decode_response(content, session.k_s2c, session.public_key, session.id, counter))
      raise IntegrityError, "malformed response" unless result.key?("ok")

      result
    end

    # The message of a JSON error can contain a part of what was to be written.
    def write_call(method, params)
      JSON.generate({ "m" => method, "p" => params })
    rescue JSON::JSONError, EncodingError
      raise ArgumentError, "the parameters cannot be written as JSON", cause: nil
    end

    def read_answer(plain)
      Protocol.json_object(plain)
    rescue Malformed
      raise IntegrityError, "malformed response", cause: nil
    end

    def rpc_once(method, params, **limits)
      locked do
        raise SessionExpiredError, "no session: sign in first" if @session.nil?

        begin
          exchange(@session, method, params, **limits)
        rescue SessionExpiredError
          drop_session
          raise
        rescue IntegrityError
          destroy
          raise
        end
      end
    end

    def data_of(result)
      data = result["data"].is_a?(Hash) ? result["data"] : {}
      raise_refusal(result, data) unless result["ok"] == true
      data
    end

    def rpc(method, params, retry_once: true)
      locked do
        # No sign-in came to an end in this session, so for a call that needs a user it is worth nothing.
        @session = nil if @credentials && @session && !@session.signed_in
        result = begin
          rpc_once(method, params)
        rescue SessionExpiredError
          raise if !retry_once || @credentials.nil?

          sign_in_again
          rpc_once(method, params)
        end
        data_of(result)
      end
    end

    # --- sign-in ---------------------------------------------------------------------------------------------------------

    def sign_in_again
      credentials = @credentials
      typed = !@accepted
      drop_session
      if credentials[0] == :login
        sign_in("login", { "username" => credentials[1], "password" => credentials[2] }, credentials, typed)
      else
        sign_in("license", { "key" => credentials[1] }, credentials, typed)
      end
      start_heartbeat # it runs already, except in a copy of the process
    rescue NetworkError
      raise # whoever was offline before still is
    rescue SDKError => e
      destroy unless e.is_a?(AuthError) && (NO_VERDICT.include?(e.code) || e.code == "RATE_LIMITED")
      raise
    end

    # One sign-in at the server. `typed`: a person just entered these details, so they may be wrong.
    def sign_in(method, params, credentials, typed)
      params = params.merge("platform" => @platform)
      params["client_hash"] = @client_hash if @client_hash
      open_session if @session.nil?
      data = begin
        data_of(rpc_once(method, params))
      rescue SessionExpiredError
        # The server drops a connection without sign-in after 60 s, e.g. while a person looks for the key.
        raise unless typed

        open_session
        data_of(rpc_once(method, params))
      end
      @session.signed_in = true
      absorb(data)
      @credentials = credentials
      @accepted = true
    rescue NetworkError
      @session = nil # the server may have signed the user in, and only the answer was lost: nobody can tell
      raise
    rescue AuthError => e
      refused(e, typed: typed)
      raise
    end

    def authenticate(method, params, credentials)
      locked do
        destroy if @offline || @session.nil? # somebody new may be signing in
        begin
          sign_in(method, params, credentials, true)
        rescue NetworkError, AuthError => e
          # A new account needs the server. Everybody else may go on with the pass, and only when nobody answered.
          raise if method == "register" || !continue_offline(e, credentials)

          @credentials = credentials # tried again at every heartbeat
          @accepted = false
        end
        user = @user
        AtExit.add(self)
        start_heartbeat
        send_report unless @offline
        user
      end
    end

    # --- what an answer changes --------------------------------------------------------------------------------------------

    def saw_server_time(value)
      return unless Protocol.int?(value, 1, Protocol::MAX_TIME)

      @server_time = value
      @latest_seen = value # signed and fresh, so it also puts right a clock that once ran ahead
    end

    # Takes over the answer to a successful sign-in or `check`.
    def absorb(data)
      begin
        user = read_user(data["user"])
      rescue IntegrityError
        destroy
        raise
      end
      @user = user
      @offline = false
      @held_fix = nil
      saw_server_time(data["server_time"])
      @latest = read_latest(data["latest"]) if data.key?("latest")
      absorb_installation(data)
      reason, document = Protocol.open_pass(data["offline_pass"], public_keys: @keys, app_id: @app_id, hwid: hwid)
      @pass = document
      @pass_answer = document && data["offline_pass"].slice("pass", "sig", "kid")
      if document
        saw_server_time([document["issued_at"], @server_time || 0].max)
      elsif reason != "no_pass"
        write_log(:warn, "the server sent an offline pass that cannot be used: #{reason}")
      end
      save_pass
    end

    def read_user(data)
      raise IntegrityError, "malformed answer" unless data.is_a?(Hash)

      level = data.fetch("level", 0)
      tiers = data.fetch("tiers", [])
      raise IntegrityError, "malformed answer" unless level.is_a?(Integer) && tiers.is_a?(Array)

      UserInfo.new(username: Protocol.plain(data["username"]), level: level, tiers: tiers.map { |tier| read_tier(tier) },
                   created_at: time_or_nil(data["created_at"]), last_login: time_or_nil(data["last_login"]), offline: false)
    end

    def read_tier(tier)
      raise IntegrityError, "malformed answer" unless tier.is_a?(Hash)

      level = tier.fetch("level", 0)
      ends = tier["expires_at"]
      raise IntegrityError, "malformed answer" unless level.is_a?(Integer) && (ends.nil? || ends.is_a?(Integer))

      TierInfo.new(name: Protocol.plain(tier["name"]), level: level, expires_at: ends, active: tier["active"] == true)
    end

    def time_or_nil(value) = Protocol.int?(value, 0, Protocol::MAX_TIME) ? value : nil

    def read_latest(latest)
      return nil unless latest.is_a?(Hash)

      { version: Protocol.plain(latest["version"]), sequence: time_or_nil(latest["sequence"]), security: latest["security"] == true }
    end

    def absorb_installation(data)
      waiting = data["notices"]
      @notices_waiting = Protocol.int?(waiting, 0, 2**31) ? waiting : 0
      installation = State.strings(data["installation"], %w[id token], 120)
      return if installation.nil? || installation == @state["installation"]

      @state.change { |state| state["installation"] = installation }
    end

    # The real server said no. A pass must not outlive that, unless the answer was about something else.
    def refused(error, typed:)
      return unless error.first_look?

      if error.code == "SUBSCRIPTION_EXPIRED"
        fix = error.data["security_release"]
        @held_fix = fix.is_a?(Hash) ? fix : nil
        absorb_installation(error.data)
      end
      drop_pass unless PASS_STAYS.include?(error.code) || (typed && MAYBE_A_TYPO.include?(error.code))
      error.remove_private_data!
    end

    # --- offline -------------------------------------------------------------------------------------------------------------

    def load_pass
      @latest_seen = @state["latest_seen"]
      answer = @state["offline_pass"]
      _, @pass = Protocol.open_pass(answer, public_keys: @keys, app_id: @app_id, hwid: hwid)
      @pass_answer = @pass && answer
    end

    # Every check brings a new pass. The disk gets one an hour, or when something else than the dates changed.
    def save_pass(always: false)
      old = @state["offline_pass"]
      return (drop_pass if old) if @pass_answer.nil?
      return if !always && old && fresh_enough?(old)

      answer = @pass_answer
      seen = @latest_seen
      return if old == answer && @state["latest_seen"] == seen

      @state.change do |data|
        data["offline_pass"] = answer
        data["latest_seen"] = seen if seen
      end
    end

    def fresh_enough?(old)
      _, stored = Protocol.open_pass(old, public_keys: @keys, app_id: @app_id, hwid: hwid)
      return false if stored.nil?

      stored.except("issued_at", "valid_until") == @pass.except("issued_at", "valid_until") &&
        (@pass["issued_at"] - stored["issued_at"]).between?(0, 3599) && stored["valid_until"] <= @pass["valid_until"] &&
        (@state["latest_seen"] || 0) <= (@latest_seen || 0)
    end

    def drop_pass
      @pass = @pass_answer = nil
      @state.change { |data| data.delete("offline_pass") } if @state["offline_pass"]
    end

    # After `error`, goes on with the offline pass if there is one. False: `error` stands.
    def continue_offline(error, credentials)
      no_connection = error.is_a?(NetworkError)
      return false unless no_connection || NO_VERDICT.include?(error.code)

      status = offline_status
      document = @pass
      reason = status.usable? ? "" : status.reason
      # The name can be compared here. A password or a key cannot be checked without the server.
      reason = "other_user" if reason.empty? && credentials[0] == :login && !credentials[1].casecmp?(document["user"])
      error.offline = reason if no_connection
      return false unless reason.empty?

      now = Clock.now
      tiers = document["tiers"].map do |tier|
        ends = tier["expires_at"]
        TierInfo.new(name: Protocol.plain(tier["name"]), level: tier["level"], expires_at: ends, active: ends.nil? || ends > now)
      end
      @user = UserInfo.new(username: Protocol.plain(document["user"]), level: status.level, tiers: tiers, created_at: nil,
                           last_login: nil, offline: true)
      @offline = true
      remember_time(now)
      true
    end

    # While offline the computer's own clock can only raise the time already seen.
    def remember_time(now)
      return unless now > (@latest_seen || 0)

      @latest_seen = now
      return if now - (@state["latest_seen"] || 0) < Protocol::CLOCK_TOLERANCE

      @state.change { |data| data["latest_seen"] = now }
    end

    # --- updates -------------------------------------------------------------------------------------------------------------

    # A call that works before sign-in too. It uses the signed-in session if there is one, otherwise a session of its own, so that
    # asking for an update never disturbs a sign-in.
    def open_call(method, params)
      locked do
        if @session && @user && !@offline
          begin
            next data_of(rpc_once(method, params))
          rescue SessionExpiredError
            nil # the next check signs in again; this call goes on without
          end
        end
        installation = @state["installation"]
        params = params.merge("installation" => installation["token"]) if installation
        result = side_exchange(method, params)
        @state.change { |data| data.delete("installation") } if result["code"] == "INSTALLATION_UNKNOWN"
        data_of(result)
      end
    end

    def side_exchange(method, params)
      repeated = false
      begin
        @side = nil if @side && @side.age > SIDE_SESSION_AGE
        @side ||= handshake(update: true)
        exchange(@side, method, params)
      rescue SessionExpiredError
        @side = nil
        raise if repeated

        repeated = true
        retry
      rescue IntegrityError
        @side = nil
        raise
      end
    end

    # The whole check of one release, with the clock and the numbers of this moment.
    def judge(offer, changes)
      known = @state["key_changes"] || []
      current, keep = Protocol.current_release_key(@app_id, @release_key, known, changes)
      # Kept before the release is looked at: it is often still signed with the old key.
      @state.change { |data| data["key_changes"] = keep } unless keep == known
      return ["none", nil] if offer.nil?

      result, manifest = Protocol.check_release(
        offer, release_key: current, app_id: @app_id, platform: @platform, channel: @channel, version: @version,
               highest_installed: @state["installed_sequence"] || 0, now: [Clock.now, @server_time || 0].max,
               installed_version: @state["installed_version"] || ""
      )
      remember_installed(manifest["sequence"], manifest["version"]) if result == "current"
      [result, manifest]
    end

    # [offer, result, manifest] of the release to show
    def newest(offer, changes)
      result, manifest = judge(offer, changes)
      held = @held_fix
      if held && result != "current" && !(offer.is_a?(Hash) && offer["download"])
        # The license ran out and the newest release is not free. The refused sign-in named a security fix that is.
        held_result, held_manifest = judge(held, changes)
        return [held, held_result, held_manifest] if held_result == "update"
      end
      [offer, result, manifest]
    end

    # SPEC rule 12: the number and the version installed are remembered; neither ever goes down.
    def remember_installed(sequence, version = "")
      known = @state["installed_version"] || ""
      return unless sequence > (@state["installed_sequence"] || 0) || Protocol.newer_version(known, version) != known

      @state.change { |data| Protocol.mark_installed(data, sequence, version) }
    end

    # The version that was downloaded is the one that runs now: the installation worked.
    def notice_installed_update
      update = @state["update"]
      return unless update && update["version"] == @version

      @state.change do |data|
        Protocol.mark_installed(data, update["sequence"], update["version"])
        data["report"] = { "release_id" => update["release_id"], "state" => "installed", "detail" => "" }
        data.delete("update")
      end
    end

    def read_support(support)
      return unless support.is_a?(Hash)

      @support = SupportInfo.new(ends_at: time_or_nil(support["ends_at"]), ended: support["ended"] == true)
    end

    def as_update(offer, manifest)
      refused = if offer["download"].is_a?(Hash)
                  ""
                else
                  offer["download_refused"] == "LICENSE_EXPIRED" ? "LICENSE_EXPIRED" : "LOGIN_REQUIRED"
                end
      Update.new(id: Protocol.plain(offer["id"]), notes: Protocol.plain(offer["notes"]), published_at: time_or_nil(offer["published_at"]),
                 download_refused: refused, offer: offer, manifest: manifest)
    end

    def as_notice(entry)
      return nil unless entry.is_a?(Hash) && Protocol.matches?(entry["id"], Protocol::ID)

      text = ->(name) { Protocol.plain(entry[name]) }
      versions = entry["versions"].is_a?(Array) ? entry["versions"].map { |version| Protocol.plain(version) } : []
      Notice.new(id: entry["id"], created_at: time_or_nil(entry["created_at"]) || 0, severity: text.call("severity"),
                 exploited: entry["exploited"] == true, subject: text.call("subject"), body: text.call("body"), versions: versions,
                 fixed_in: text.call("fixed_in"), release_id: text.call("release_id"))
    end

    # Stored first, then sent: if it cannot be delivered it waits for the next contact. Only the latest one is kept.
    def report(release_id, state, detail)
      locked do
        note = { "release_id" => release_id, "state" => state, "detail" => detail[0, 200] }
        @state.change { |data| data["report"] = note }
        send_report
      end
    end

    # Delivers the waiting report. Raises nothing of its own: a lost report must not stop an update or a sign-in.
    def send_report
      note = @state["report"]
      return true if note.nil?

      begin
        open_call("update.result", note)
      rescue AuthError => e
        return false if REPORT_AGAIN.include?(e.code)
      rescue SDKError
        return false
      end
      @state.change { |data| data.delete("report") if data["report"] == note }
      true
    end

    # --- download --------------------------------------------------------------------------------------------------------------

    def download_folder(folder)
      return File.expand_path(folder) if folder
      return File.expand_path(File.join(@state.folder, "downloads")) if @state.folder

      Files.disk { Dir.mktmpdir("wardfix-") }
    end

    # The path of the finished file below `folder`.
    def fetch_into(folder, update, manifest, progress)
      name = "#{manifest['sequence']}-#{manifest['sha256'][0, 16]}"
      final = File.join(folder, name, manifest["file_name"])
      part = File.join(folder, "#{name}.part")
      Files.disk { FileUtils.mkdir_p(folder, mode: 0o700) }
      Files.with_lock(File.join(folder, "wardfix-download.lock"), 0) do |held|
        raise UpdateError, "CANNOT_WRITE" if held.nil?
        raise UpdateError, "DOWNLOAD_BUSY" unless held

        if Files.problem(final, manifest)
          Files.delete(final)
          fetch(update, manifest, part, progress)
          Files.disk do
            FileUtils.mkdir_p(File.dirname(final), mode: 0o700)
            Files.patiently { File.rename(part, final) }
          end
        end
        Files.tidy(folder, name)
      end
      final
    end

    # Brings `part` to the signed size and content, or raises and leaves at most a piece that can be continued.
    #
    # Not with `loop`: that swallows a StopIteration from the program's own progress block, and then an unchecked piece would
    # count as finished.
    def fetch(update, manifest, part, progress)
      refreshed = false
      while true
        have = Files.size(part)
        if have > manifest["size"]
          Files.delete(part)
          have = 0
        end
        begin
          stream(update.offer, manifest, part, have, progress) if have < manifest["size"]
        rescue UpdateError => e
          raise if e.code != "LINK_EXPIRED" || refreshed

          refreshed = true
          refresh_link(update, manifest)
          next
        end
        problem = Files.problem(part, manifest)
        return if problem.nil?

        Files.delete(part)
        raise UpdateError, problem if have.zero?
        # The piece from an earlier attempt was bad. Once more from the start; then the answer counts.
      end
    end

    def refresh_link(update, manifest)
      fresh = check_update
      raise UpdateError, "LINK_EXPIRED" unless fresh && fresh.sha256 == manifest["sha256"] && fresh.can_download?

      update.offer = fresh.offer
    end

    # The open answer to a request for the file. Redirects are followed here, one by one, because each target is checked.
    def open_download(offer, have, size)
      download = offer["download"]
      address, own = Protocol.download_address(@server, download.is_a?(Hash) ? download["url"] : nil)
      headers = have.positive? ? { "Range" => "bytes=#{have}-" } : {}
      6.times do
        transfer = Network::Transfer.new("GET", address, headers, nil, wait: Network::STALL, first: (3 * @timeout) + Network::STALL,
                                                                       limit: size, tls: @tls, proxy: @proxy)
        return transfer unless REDIRECTS.include?(transfer.status)

        location = transfer.headers.fetch("location", "")
        transfer.close
        raise UpdateError, "BAD_LINK" if own # the license server sends the file itself

        # Other servers may send us on, also to another host: no secret goes along, and the signature decides.
        address = Protocol.external_address(@server, absolute(address, location))
      end
      raise UpdateError, "BAD_LINK"
    end

    def absolute(address, location)
      URI.join(address, location).to_s
    rescue URI::Error, ArgumentError
      raise UpdateError.new("BAD_LINK"), cause: nil
    end

    def stream(offer, manifest, part, have, progress)
      size = manifest["size"]
      transfer = open_download(offer, have, size)
      have = start_of(transfer, part, have, size)
      expected = transfer.content_length
      if expected && have + expected != size
        Files.delete(part)
        raise UpdateError, "WRONG_SIZE"
      end
      free = Device.free_space(File.dirname(part))
      raise UpdateError, "DISK_FULL" if free && free < size - have

      Files.delete(part) if have.zero?
      have = write_part(transfer, part, have, size, progress)
      if have > size
        Files.delete(part)
        raise UpdateError, "WRONG_SIZE"
      end
      raise NetworkError, "the download was cut short" if have < size
    rescue UpdateError => e
      Files.delete(part) if e.code == "DISK_FULL"
      raise
    ensure
      transfer&.close
    end

    # At which byte of the file the content of this answer begins.
    def start_of(transfer, part, have, size)
      case transfer.status
      when 200 then 0
      when 206
        span = transfer.headers.fetch("content-range", "").match(%r{\Abytes ([0-9]{1,18})-[0-9]{1,18}/([0-9]{1,18})\z})
        return have if have.positive? && span && span[1].to_i == have && span[2].to_i == size

        Files.delete(part)
        raise NetworkError, "the server sent another part of the file"
      when 416
        Files.delete(part)
        raise NetworkError, "the download cannot be continued; try again"
      when 404, 410 then raise UpdateError, "LINK_EXPIRED"
      when 429
        wait = transfer.headers.fetch("retry-after", "")[/\A[0-9]{1,9}\z/].to_i
        raise RateLimitedError.new("Too many downloads. Try again later.", wait)
      else raise NetworkError, "download failed with HTTP #{transfer.status}"
      end
    end

    # The number of bytes that are there afterwards. Stops as soon as there is more than the signed size.
    def write_part(transfer, part, have, size, progress)
      flags = File::WRONLY | File::APPEND | File::BINARY | Files::NO_LINK
      flags |= File::CREAT | File::EXCL if have.zero?
      give_up = Clock.monotonic + 600 + ((size - have) / Network::SLOWEST)
      file = Files.disk { File.open(part, flags, 0o600) }
      file.sync = true # so that a full disk is noticed when writing and not when closing
      while (block = transfer.next_block(Network::STALL))
        have += block.bytesize
        break if have > size

        Files.disk { file.write(block) }
        progress&.call(have, size)
        raise UpdateError, "DOWNLOAD_TOO_SLOW" if Clock.monotonic > give_up
      end
      Files.disk { file.fsync }
      have
    ensure
      Files.disk { file&.close }
    end

    # --- heartbeat and the end ----------------------------------------------------------------------------------------------------

    # Signs out without raising and without waiting long: 3 s for a call that is still running, then 4 s for the server.
    def end_session
      AtExit.remove(self)
      after_fork { @heartbeat_stop&.close }
      return unless enter_lock(3)

      begin
        if @session&.signed_in && @user
          save_pass(always: true)
          rpc_once("logout", {}, total: 4, wait: [@timeout, 3].min)
        end
      rescue SDKError
        nil
      ensure
        destroy
        @credentials = nil
        @lock.exit
      end
    end

    def enter_lock(seconds)
      give_up = Clock.monotonic + seconds
      until @lock.try_enter
        return false if Clock.monotonic >= give_up

        sleep(0.02)
      end
      true
    end

    def start_heartbeat
      return if @heartbeat_interval <= 0 || @heartbeat&.alive?

      # One for each thread: a thread that is still ending keeps its own. Closing it wakes the thread up.
      stop = @heartbeat_stop = Thread::Queue.new
      @heartbeat = Thread.new { heartbeat_loop(stop) }
      @heartbeat.name = "wardfix-heartbeat"
      # Ruby ends all threads when the main one ends, so this one never keeps the process alive.
    rescue ThreadError => e
      write_log(:error, "no heartbeat: #{e.class.name}")
    end

    def stop_heartbeat
      after_fork do
        @heartbeat_stop&.close
        thread = @heartbeat
        thread.join(2) if thread && thread != Thread.current
        @heartbeat = nil
      end
    end

    # A slightly random interval keeps thousands of programs from asking in the same second after an outage.
    def pause(stop)
      stop.pop(timeout: @heartbeat_interval * (0.9 + (0.2 * rand)))
      !stop.closed?
    end

    def heartbeat_loop(stop)
      Thread.current.report_on_exception = false
      failures = 0
      last = Clock.now
      while pause(stop)
        failures = 0 if Clock.now - last > (2 * @heartbeat_interval) + 60 # the computer slept: give the network time to come back
        reason = beat
        last = Clock.now
        return if stop.closed? # closed while the call was running

        if reason == :again
          failures += 1
          next if failures < 3

          reason = { "expired" => "OFFLINE_EXPIRED", "clock_turned_back" => "CLOCK_TURNED_BACK" }.fetch(offline_status.reason, "NETWORK")
        elsif reason.nil?
          failures = 0
          next
        end
        return invalid(reason)
      end
    rescue StandardError, ScriptError, SystemStackError => e
      write_log(:error, "heartbeat failed: #{e.class.name}")
    end

    # nil: fine. :again: nobody answered and the pass does not help. Everything else: access ended for this reason.
    def beat
      check
      nil
    rescue NetworkError
      :again
    rescue AuthError => e
      return nil if e.code == "RATE_LIMITED" # asked too often (many customers behind one address), no verdict on the license

      NO_VERDICT.include?(e.code) ? :again : e.code
    rescue SDKError => e
      e.class.name.split("::").last
    rescue StandardError, ScriptError, SystemStackError => e # a mistake in here must not end the host program
      write_log(:error, "heartbeat failed: #{e.class.name}")
      :again
    end

    def invalid(reason)
      locked do
        destroy
        @heartbeat = nil # this thread ends here; a sign-in inside on_invalid starts a new one
      end
      @on_invalid.call(reason)
    rescue StandardError, ScriptError, SystemStackError => e # the program's own handler; access stays withdrawn
      write_log(:error, "on_invalid failed: #{e.class.name}")
    end
  end
end
