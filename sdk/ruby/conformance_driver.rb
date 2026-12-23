# frozen_string_literal: true

# The small program through which sdk/conformance/run.py drives this SDK. Commands and answers: sdk/SPEC.md, section 15.
#
# One JSON object per line in, one per line out. Only for tests: it moves the SDK's clock and speaks about its insides.

require "json"
require "tmpdir"
require_relative "lib/wardfix"

# The vectors. Every method gets the "in" of a case and returns what has to equal its "expect".
module Vectors
  P = Wardfix::Internal::Protocol
  GROUPS = %w[base64url device_id version_order file_name download_address file handshake call_request call_answer key_changes release
              offline_pass].freeze

  module_function

  def run(group, given)
    return { error: "UNSUPPORTED" } unless GROUPS.include?(group)

    public_send(group, **given.transform_keys(&:to_sym))
  rescue Wardfix::UpdateError => e
    { error: e.code }
  rescue Wardfix::SDKError => e
    { error: e.class.name.split("::").last }
  end

  def bytes(hex) = [hex].pack("H*")

  def pinned(keys) = keys.transform_values { |key| P.b64u_decode(key) }

  def base64url(text:)
    { hex: P.hex(P.b64u_decode(text)) }
  rescue Wardfix::Internal::Malformed
    { error: "INVALID" }
  end

  def device_id(app_id:, raw_fingerprint_hex:) = { hwid: P.hex(P.compute_hwid(app_id, bytes(raw_fingerprint_hex))) }

  def version_order(a:, b:) = { older: P.version_older?(a, b) }

  def file_name(name:) = { allowed: P.safe_file_name?(name) }

  def download_address(server_url:, url:)
    address, own = P.download_address(server_url, url)
    { address: address, own: own }
  end

  def file(content_b64u:, size:, sha256:)
    Dir.mktmpdir do |folder|
      path = File.join(folder, "file")
      File.binwrite(path, P.b64u_decode(content_b64u))
      { result: Wardfix::Internal::Files.problem(path, { "size" => size, "sha256" => sha256 }) || "ok" }
    end
  end

  def handshake(owner_id:, app_id:, version:, hwid:, client_private:, client_nonce:, public_keys:, answer_utf8:)
    session, data = P.finish_handshake(answer_utf8, public_keys: pinned(public_keys), owner_id: owner_id, app_id: app_id,
                                                    version: version, hwid: bytes(hwid), client_nonce: bytes(client_nonce),
                                                    private_key: OpenSSL::PKey.new_raw_private_key("X25519", bytes(client_private)))
    return { ok: false, code: data.fetch("code", "ERROR") } if session.nil?

    { ok: true, k_c2s: P.hex(session.k_c2s), k_s2c: P.hex(session.k_s2c), session_id: P.hex(session.id), server_time: data["server_time"] }
  end

  def call_request(k_c2s:, session_id:, counter:, plaintext_utf8:)
    { frame: P.hex(P.encode_request(bytes(k_c2s), bytes(session_id), counter, plaintext_utf8)) }
  end

  def call_answer(k_s2c:, session_id:, counter:, public_key:, frame:)
    plain = P.decode_response(bytes(frame), bytes(k_s2c), P.b64u_decode(public_key), bytes(session_id), counter)
    { plaintext_utf8: plain.force_encoding(Encoding::UTF_8) }
  end

  def key_changes(app_id:, built_in:, changes:)
    { key_id: P.key_id(P.follow_key_changes(app_id, P.b64u_decode(built_in), changes)[0]) }
  end

  def release(built_in:, answer:, app_id:, **own)
    key, = P.current_release_key(app_id, P.b64u_decode(built_in), [], answer["key_changes"])
    return { result: "none" } if answer["release"].nil?

    { result: P.check_release(answer["release"], release_key: key, app_id: app_id, **own)[0] }
  end

  def offline_pass(answer:, public_keys:, app_id:, hwid:, now:, latest_seen:)
    reason, document = P.open_pass(answer, public_keys: pinned(public_keys), app_id: app_id, hwid: hwid)
    level = 0
    reason, level = P.judge_pass(document, now, latest_seen) if document
    { reason: reason, level: level }
  end
end

# `download`, `verify_file` or `report` without an update from `check_update`.
class NoUpdate < Wardfix::SDKError; end

# The live part: one client at a time.
class Driver
  COMMANDS = %w[hello vector start clock license login register check status check_update download verify_file report list_notices
                notice_shown forget logout close].freeze

  def answer(line)
    request = JSON.parse(line)
    number = request.delete("id")
    command = request.delete("cmd")
    return { id: number, ok: false, error: { name: "UnknownCommand" } } unless COMMANDS.include?(command)

    { id: number, ok: true, result: public_send(command, **request.transform_keys(&:to_sym)) }
  rescue Wardfix::SDKError => e
    { id: number, ok: false, error: describe(e) }
  rescue StandardError, ScriptError, SystemStackError => e # the runner shall see that something else than an SDK error came out
    { id: number, ok: false, error: { name: "Unexpected #{e.class.name}" } }
  end

  def hello
    { sdk: "ruby", sdk_version: Wardfix::VERSION, language: "Ruby #{RUBY_VERSION}", platform: Wardfix::Internal::Device.platform, missing: [] }
  end

  # `case` is a word of the language, so the arguments are taken as a Hash.
  def vector(**arguments) = Vectors.run(arguments[:group], arguments[:case])

  def start(config:, version:, state_dir:, fingerprint_hex:, platform: "windows-x64", channel: nil, clock_offset: 0, timeout: 5, heartbeat: 0)
    close
    clock(offset: clock_offset)
    @update = nil
    @notices = {}
    @invalid = invalid = []
    @client = Wardfix::Client.new(config, version: version, state_dir: state_dir, fingerprint: [fingerprint_hex].pack("H*"),
                                          platform: platform, channel: channel, timeout: timeout, heartbeat_interval: heartbeat,
                                          on_invalid: ->(reason) { invalid << reason }, client_hash: nil)
    { hwid: @client.hwid }
  end

  def clock(offset:)
    Wardfix::Internal::Clock.define_singleton_method(:now) { Time.now.to_i + offset }
    {}
  end

  def license(key:) = person(@client.license(key))

  def login(username:, password:) = person(@client.login(username, password))

  def register(username:, password:, key: nil) = person(@client.register(username, password, key: key))

  def check = person(@client.check)

  def status
    pass = @client.offline_status
    { authenticated: @client.authenticated?, offline: @client.offline?, notices_waiting: @client.notices_waiting, latest: @client.latest,
      invalid: @invalid.dup, state_ok: @client.state_error.empty?,
      pass: { usable: pass.usable?, reason: pass.reason, seconds_left: pass.seconds_left, level: pass.level } }
  end

  def check_update(key: nil)
    @update = nil
    @update = found = @client.check_update(key: key)
    { update: found && { id: found.id, version: found.version, sequence: found.sequence, security: found.security?, file_name: found.file_name,
                         size: found.size, sha256: found.sha256, download_refused: found.download_refused } }
  end

  def download(folder: nil) = { path: @client.download_update(update, folder: folder) }

  def verify_file(path:)
    @client.verify_file(path, update)
    {}
  end

  def report(state:, detail: "") = { delivered: @client.report_update(update, state, detail) }

  def list_notices(language: "en")
    found = @client.notices(language)
    @notices = found.to_h { |notice| [notice.id, notice] }
    { notices: found.map(&:to_h) }
  end

  def notice_shown(notice:)
    @client.notice_shown(@notices.fetch(notice))
    {}
  end

  def forget
    @client.forget
    {}
  end

  def logout
    @client.logout
    {}
  end

  def close
    @client&.close
    @client = nil
    {}
  end

  private

  def update = @update || raise(NoUpdate)

  def person(user) = { username: user.username, level: user.level, offline: user.offline? }

  def describe(error)
    known = { name: error.class.name.split("::").last }
    known[:code] = error.code if error.respond_to?(:code)
    known[:offline] = error.offline if error.respond_to?(:offline) && !error.offline.empty?
    known[:retry_after] = error.retry_after if error.respond_to?(:retry_after)
    known
  end
end

if $PROGRAM_NAME == __FILE__
  # Bytes in both directions: Windows would change the ends of lines, and another locale the letters.
  $stdin.binmode
  $stdout.binmode
  driver = Driver.new
  while (line = $stdin.gets)
    next if line.strip.empty?

    $stdout.write("#{JSON.generate(driver.answer(line.force_encoding(Encoding::UTF_8)))}\n")
    $stdout.flush
  end
end
