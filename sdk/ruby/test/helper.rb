# frozen_string_literal: true

require "minitest/autorun"
require "fileutils"
require "json"
require "openssl"
require "rbconfig"
require "securerandom"
require "socket"
require "stringio"
require "tmpdir"

# Nothing in here may touch the profile of the user or a proxy of the network.
FOLDER = Dir.mktmpdir("wardfix-test-")
Minitest.after_run { FileUtils.rm_rf(FOLDER) }
%w[WARDFIX_DOMAIN HTTPS_PROXY https_proxy HTTP_PROXY http_proxy NO_PROXY no_proxy ALL_PROXY all_proxy].each { |name| ENV.delete(name) }
ENV["WARDFIX_STATE_DIR"] = File.join(FOLDER, "default")

LIBRARY = File.expand_path("../lib", __dir__)
require_relative "../lib/wardfix"

DAY = 86_400
APP_ID = "b" * 26
OWNER = "c" * 26
KEY = "MUSTER-AAAA-BBBB-CCCC"
TOKEN = "#{'d' * 26}.token-that-nobody-may-see".freeze
CONTENT = SecureRandom.random_bytes(200_000)
P = Wardfix::Internal::Protocol

# Fails `fsync` with a full disk while it is on.
module FullDisk
  class << self
    attr_accessor :on
  end

  def fsync
    raise Errno::ENOSPC if FullDisk.on

    super
  end
end
File.prepend(FullDisk)

# One HTTP request at the small server.
class Request
  attr_reader :verb, :path, :headers, :body, :socket

  def self.read(socket)
    verb, path, = socket.gets("\r\n").to_s.split
    return nil if path.nil?

    headers = {}
    while (line = socket.gets("\r\n")) && line != "\r\n"
      name, value = line.split(":", 2)
      headers[name.downcase] = value.strip
    end
    new(verb, path, headers, socket.read(headers["content-length"].to_i), socket)
  end

  def initialize(verb, path, headers, body, socket)
    @verb = verb
    @path = path
    @headers = headers
    @body = body
    @socket = socket
  end

  def reply(status, data, headers = {})
    lines = { "Content-Length" => data.bytesize, "Connection" => "close" }.merge(headers).map { |name, value| "#{name}: #{value}\r\n" }
    socket.write("HTTP/1.1 #{status} Text\r\n#{lines.join}\r\n".b + data.b)
    true
  end

  # Ends the connection without a word.
  def cut = true
end

# A license server reduced to what a test needs. `answers` holds one function for each method.
class FakeServer
  attr_reader :sessions, :calls, :ranges, :port, :key, :release_key, :answers
  attr_accessor :offset, :offline_days, :before, :download, :manifest_fields, :posts

  def initialize(tls: nil)
    @tls = tls
    @key = OpenSSL::PKey.generate_key("ED25519")
    @release_key = OpenSSL::PKey.generate_key("ED25519")
    @sessions = {}
    @calls = []
    @ranges = []
    @posts = 0
    @offset = 0
    @offline_days = 14
    @before = nil
    @download = nil
    @manifest_fields = {}
    good = method(:signed_in)
    nothing = ->(_params, _session) { {} }
    @answers = { "license" => good, "login" => good, "register" => good, "check" => good, "logout" => nothing, "update.result" => nothing,
                 "notice.shown" => nothing, "notice.list" => ->(_params, _session) { { "notices" => [] } },
                 "release.latest" => ->(_params, _session) { { "release" => offer, "key_changes" => [], "server_time" => now } } }
    @listener = TCPServer.new("127.0.0.1", 0)
    @port = @listener.addr[1]
    @threads = [Thread.new { serve }]
  end

  def url = "http://127.0.0.1:#{port}"

  def close
    @listener.close
    @threads.each(&:kill)
  end

  def now = Time.now.to_i + offset

  def config(more = {})
    { "server_url" => url, "owner_id" => OWNER, "app_id" => APP_ID, "protocol" => 1,
      "public_keys" => [{ "kid" => "k1", "key" => P.b64u(key.raw_public_key) }],
      "release_public_key" => P.b64u(release_key.raw_public_key), "channel" => "stable" }.merge(more)
  end

  def named(method) = calls.filter_map { |name, params| params if name == method }

  def signed(key, kind, document)
    raw = JSON.generate(document)
    [P.b64u(raw), P.b64u(key.sign(nil, P.signed_message(kind, raw)))]
  end

  def signed_in(_params, session)
    { "user" => { "username" => "Muster", "level" => 2, "tiers" => [{ "name" => "Pro", "level" => 2, "expires_at" => nil, "active" => true }] },
      "server_time" => now, "installation" => { "id" => "d" * 26, "token" => TOKEN }, "offline_pass" => offline_pass(session),
      "notices" => 1, "latest" => nil }
  end

  def offline_pass(session)
    return nil if offline_days.zero?

    body, signature = signed(key, "offline", {
                               "type" => "wardfix/offline/v1", "app_id" => APP_ID, "installation" => "d" * 26, "user" => "Muster",
                               "hwid" => session[:hwid], "level" => 2, "tiers" => [{ "name" => "Pro", "level" => 2, "expires_at" => nil }],
                               "version" => "1.0.0", "issued_at" => now, "valid_until" => now + (offline_days * DAY)
                             })
    { "pass" => body, "sig" => signature, "kid" => "k1" }
  end

  def offer(url = "/api/v1/download/secret-link")
    id = P.key_id(release_key.raw_public_key)
    manifest = { "type" => "wardfix/release/v1", "app_id" => APP_ID, "key_id" => id, "version" => "1.0.1", "sequence" => 7, "channel" => "stable",
                 "platform" => "any", "file_name" => "setup.exe", "size" => CONTENT.bytesize, "sha256" => P.hex(P.sha256(CONTENT)),
                 "security" => true, "created_at" => 1, "expires_at" => now + (100 * DAY) }.merge(manifest_fields)
    body, signature = signed(release_key, "release", manifest)
    { "id" => "e" * 26, "version" => manifest["version"], "sequence" => 7, "notes" => "a\u202eb", "manifest" => body, "signature" => signature,
      "key_id" => id, "download" => { "url" => url, "expires_at" => nil }, "download_refused" => "" }
  end

  # Remembers who signed in, as the real server does.
  def strict!
    good = method(:signed_in)
    refuse = ->(code) { { "ok" => false, "code" => code, "message" => "", "data" => {} } }
    sign_in = lambda do |params, session|
      next refuse.call("ALREADY_AUTHENTICATED") if session[:in]

      session[:in] = true
      good.call(params, session)
    end
    user_only = ->(answer) { ->(params, session) { session[:in] ? answer.call(params, session) : refuse.call("NOT_AUTHENTICATED") } }
    answers.merge!("license" => sign_in, "login" => sign_in, "check" => user_only.call(good), "logout" => user_only.call(->(*) { {} }),
                   "var.get" => user_only.call(->(*) { { "value" => "hello" } }))
  end

  # What a file server does that can go on in the middle.
  def serve_ranges(total: CONTENT.bytesize)
    self.download = lambda do |request|
      start = request.headers["range"].to_s[/\Abytes=(\d+)-\z/, 1].to_i
      headers = start.zero? ? {} : { "Content-Range" => "bytes #{start}-#{CONTENT.bytesize - 1}/#{total}" }
      request.reply(start.zero? ? 200 : 206, CONTENT.byteslice(start..), headers)
    end
  end

  private

  def serve
    loop do
      socket = @listener.accept
      @threads << Thread.new { attend(socket) }
    end
  rescue IOError, SystemCallError
    nil # closed
  end

  def attend(socket)
    Thread.current.report_on_exception = false
    if @tls
      socket = OpenSSL::SSL::SSLSocket.new(socket, @tls)
      socket.sync_close = true
      socket.accept
    end
    request = Request.read(socket)
    request && (request.verb == "POST" ? post(request) : get(request))
  rescue IOError, SystemCallError, OpenSSL::SSL::SSLError
    nil # the other side is gone
  ensure
    socket.close unless socket.closed?
  end

  def post(request)
    self.posts += 1
    return if before&.call(request)

    status, data = request.path == "/api/v1/init" ? init(request.body) : rpc(request.body)
    request.reply(status, data)
  end

  def get(request)
    ranges << request.headers["range"]
    return if before&.call(request)

    download ? download.call(request) : request.reply(200, CONTENT)
  end

  def init(body)
    asked = JSON.parse(body)
    private_key = OpenSSL::PKey.generate_key("X25519")
    id, nonce = Array.new(2) { SecureRandom.random_bytes(32) }
    public_key, client_nonce, hwid = %w[client_pub client_nonce hwid].map { |name| P.b64u_decode(asked[name]) }
    transcript = P.transcript_hash(OWNER, APP_ID, asked["version"], hwid, public_key, client_nonce, private_key.raw_public_key, nonce, id)
    shared = private_key.derive(OpenSSL::PKey.new_raw_public_key("X25519", public_key))
    c2s, s2c = P.derive_keys(shared, client_nonce, nonce, transcript)
    sessions[id] = { c2s: c2s, s2c: s2c, hwid: P.hex(hwid), update: asked.fetch("update", false) }
    answer = JSON.generate({ "ok" => true, "session_id" => P.b64u(id), "server_pub" => P.b64u(private_key.raw_public_key),
                             "server_nonce" => P.b64u(nonce), "server_time" => now, "app" => { "name" => "Muster", "status" => "active" } })
    signature = key.sign(nil, P.lp("wardfix/v1/init-resp") + P.lp(client_nonce) + P.lp(answer))
    [200, JSON.generate({ "v" => 1, "kid" => "k1", "body" => P.b64u(answer), "sig" => P.b64u(signature) })]
  end

  def rpc(frame)
    id = frame.byteslice(1, 32)
    counter = frame.byteslice(33, 8)
    session = sessions[id]
    return [401, ""] if session.nil?

    call = JSON.parse(opened(session[:c2s], counter, frame.byteslice(41..), "\x01".b + id + counter).force_encoding("UTF-8"))
    calls << [call["m"], call["p"]]
    answer = answers.fetch(call["m"]).call(call["p"], session)
    answer = { "ok" => true, "data" => answer } unless answer.key?("ok")
    content = sealed(session[:s2c], counter, JSON.generate(answer), "\x02".b + id + counter)
    [200, "\x01".b + counter + content + key.sign(nil, P.lp("wardfix/v1/rpc-resp") + id + counter + content)]
  end

  def cipher(kind, key, counter, label)
    cipher = OpenSSL::Cipher.new("chacha20-poly1305").public_send(kind)
    cipher.key = key
    cipher.iv = ("\0" * 4).b + counter
    yield cipher
    cipher.auth_data = label
    cipher
  end

  def sealed(key, counter, plain, label)
    cipher = cipher(:encrypt, key, counter, label) { nil }
    cipher.update(plain) + cipher.final + cipher.auth_tag(16)
  end

  def opened(key, counter, content, label)
    cipher = cipher(:decrypt, key, counter, label) { |fresh| fresh.auth_tag = content.byteslice(-16, 16) }
    cipher.update(content.byteslice(0...-16)) + cipher.final
  end
end

# What every test case can use.
class SDKTest < Minitest::Test
  include Wardfix

  attr_reader :fake, :folder

  def setup
    @folder = Dir.mktmpdir("test-", FOLDER)
    @fake = FakeServer.new
    @clients = []
    @stubs = []
  end

  def teardown
    FullDisk.on = false
    @clients.each(&:close)
    @stubs.reverse_each { |object, name, original| object.define_singleton_method(name, original) }
    fake.close
  end

  def make(config: {}, **options)
    options = { version: "1.0.0", fingerprint: "device", state_dir: File.join(folder, "state"), heartbeat_interval: 0, timeout: 2,
                client_hash: nil, platform: "windows-x64", on_invalid: ->(_reason) {} }.merge(options)
    @clients << Wardfix::Client.new(fake.config(config), **options)
    @clients.last
  end

  # Another answer for a function of a module, until the test is over.
  def stub(object, name, &answer)
    @stubs << [object, name, object.method(name)]
    object.define_singleton_method(name, &answer)
  end

  def move_clock(seconds) = stub(Wardfix::Internal::Clock, :now) { Time.now.to_i + seconds }

  def offline! = fake.before = :cut.to_proc

  def online! = fake.before = nil

  def refusal(code, data = {}) = ->(_params, _session) { { "ok" => false, "code" => code, "message" => "no", "data" => data } }

  def state_file = File.join(folder, "state", APP_ID, "state.json")

  def stored = JSON.parse(File.read(state_file, encoding: "UTF-8"))

  # Names of the files below a folder, except the lock.
  def files_in(path)
    Dir.glob("**/*", base: path).select { |name| File.file?(File.join(path, name)) }.map { |name| File.basename(name) }
       .reject { |name| name == "wardfix-download.lock" }.sort
  end

  def wait_until(seconds = 10)
    give_up = seconds_now + seconds
    until yield
      flunk "it did not happen in time" if seconds_now > give_up
      sleep(0.02)
    end
  end

  def seconds_now = Process.clock_gettime(Process::CLOCK_MONOTONIC)

  def took
    started = seconds_now
    yield
    seconds_now - started
  end

  def refused(code, &block)
    error = assert_raises(Wardfix::UpdateError, &block)
    assert_equal code, error.code
    error
  end

  # Runs Ruby code in a process of its own. Returns what it wrote and its status.
  def ruby(code, *arguments)
    output = IO.popen([RbConfig.ruby, "-I", LIBRARY, "-e", code, *arguments], err: %i[child out], &:read)
    [output, Process.last_status]
  end
end
