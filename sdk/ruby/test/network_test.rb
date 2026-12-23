# frozen_string_literal: true

require_relative "helper"

# Nothing may hold the program up or bring it down. Certificates and proxies.
class NetworkTest < SDKTest
  Network = Wardfix::Internal::Network

  # An authority nobody else knows, and a certificate of it for license.test and localhost.
  module Certificates
    def self.issue(name, key, issuer, issuer_key, extensions)
      certificate = OpenSSL::X509::Certificate.new
      certificate.version = 2
      certificate.serial = SecureRandom.random_number(2**64) + 1
      certificate.subject = OpenSSL::X509::Name.new([["CN", name]])
      certificate.issuer = issuer ? issuer.subject : certificate.subject
      certificate.public_key = key
      certificate.not_before = Time.now - DAY
      certificate.not_after = Time.now + (2 * DAY)
      factory = OpenSSL::X509::ExtensionFactory.new(issuer || certificate, certificate)
      extensions.each { |id, value, critical| certificate.add_extension(factory.create_extension(id, value, critical)) }
      certificate.sign(issuer_key, "SHA256")
    end

    def self.make
      @make ||= begin
        ca_key, key = Array.new(2) { OpenSSL::PKey::EC.generate("prime256v1") }
        ca = issue("Muster company CA", ca_key, nil, ca_key, [["basicConstraints", "CA:TRUE", true], ["keyUsage", "keyCertSign,cRLSign", true],
                                                              ["subjectKeyIdentifier", "hash", false]])
        leaf = issue("license.test", key, ca, ca_key, [["basicConstraints", "CA:FALSE", true],
                                                       ["subjectAltName", "DNS:license.test,DNS:localhost", false],
                                                       ["authorityKeyIdentifier", "keyid:always", false]])
        path = File.join(FOLDER, "ca.pem")
        File.write(path, ca.to_pem)
        context = OpenSSL::SSL::SSLContext.new
        context.cert = leaf
        context.key = key
        [path, context]
      end
    end
  end

  # Answers CONNECT and leads every name to one port on this computer.
  class Proxy
    attr_reader :asked

    def initialize(port)
      @asked = []
      @listener = TCPServer.new("127.0.0.1", 0)
      @thread = Thread.new do
        Thread.current.report_on_exception = false
        loop { serve(@listener.accept, port) }
      end
    end

    def url = "http://127.0.0.1:#{@listener.addr[1]}"

    def close
      @thread.kill
      @listener.close
    end

    private

    def serve(near, port)
      Thread.new do
        Thread.current.report_on_exception = false
        @asked << near.gets("\r\n").strip
        nil until near.gets("\r\n") == "\r\n"
        far = TCPSocket.new("127.0.0.1", port)
        near.write("HTTP/1.1 200 OK\r\n\r\n")
        [[near, far], [far, near]].map { |from, to| Thread.new { copy(from, to) } }.each(&:join)
      end
    end

    def copy(from, to)
      Thread.current.report_on_exception = false
      loop { to.write(from.readpartial(65_536)) }
    rescue IOError, SystemCallError
      [from, to].each(&:close)
    end
  end

  def secure
    path, context = Certificates.make
    fake.close
    @fake = FakeServer.new(tls: context)
    path
  end

  def at(url, **options) = make(config: { "server_url" => url }, state_dir: nil, timeout: 3, **options)

  # --- limits ----------------------------------------------------------------------------------------------------

  def test_a_name_lookup_that_hangs
    stub(Network, :connection) { |*_arguments| sleep(20) }
    client = make(timeout: 0.3)
    assert_operator took { assert_raises(NetworkError) { client.license(KEY) } }, :<, 3
  end

  def test_a_server_that_stays_silent_or_sends_a_byte_now_and_then
    client = make(timeout: 0.5)
    fake.before = ->(_request) { sleep(20) }
    assert_operator took { assert_raises(NetworkError) { client.license(KEY) } }, :<, 4
    fake.before = lambda do |request|
      request.socket.write("HTTP/1.1 200 OK\r\nContent-Length: 1000\r\n\r\n")
      100.times do
        request.socket.write("x")
        sleep(0.2)
      end
    end
    assert_operator took { assert_raises(NetworkError) { client.license(KEY) } }, :<, 4
  end

  def test_answers_that_are_too_large
    fake.offline_days = 0
    client = make(timeout: 10)
    fake.before = ->(request) { request.reply(200, "x" * (Network::HANDSHAKE + 1)) }
    assert_match(/too large/, assert_raises(NetworkError) { client.license(KEY) }.message)
    online!
    client.license(KEY)
    fake.before = ->(request) { request.reply(200, "x" * (Network::SMALL + 1)) }
    assert_match(/too large/, assert_raises(NetworkError) { client.check }.message)
    # A line that never ends, instead of a header.
    fake.before = lambda do |request|
      request.socket.write("HTTP/1.1 200 OK\r\nX: ")
      200.times { request.socket.write("x" * 65_536) }
    end
    assert_match(/AnswerTooLarge/, assert_raises(NetworkError) { make(timeout: 10).license(KEY) }.message)
  end

  def test_an_answer_that_is_cut_short
    fake.before = ->(request) { request.reply(200, "x" * 10, "Content-Length" => 900) }
    assert_raises(NetworkError) { make.license(KEY) }
  end

  def test_an_answer_that_is_no_http
    ["", "hello\r\n\r\n", "HTTP/1.1 999999\r\n\r\n", "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\nzz\r\n"].each do |bytes|
      fake.before = ->(request) { request.socket.write(bytes) || true }
      assert_raises(NetworkError, bytes.inspect) { make.license(KEY) }
    end
  end

  def test_nothing_is_unpacked_and_no_cookie_is_kept
    headers = []
    fake.before = lambda do |request|
      headers << request.headers
      request.reply(200, "\x1F\x8B".b + ("x" * 50), "Content-Encoding" => "gzip", "Set-Cookie" => "a=b")
    end
    client = make
    2.times { assert_raises(IntegrityError) { client.license(KEY) } }
    assert_equal %w[identity identity], headers.map { |sent| sent["accept-encoding"] }
    refute headers.any? { |sent| sent.key?("cookie") }
  end

  def test_other_answers_of_http
    [301, 307, 403, 500, 502, 204].each do |status|
      fake.before = ->(request) { request.reply(status, "", "Location" => fake.url) }
      posts = fake.posts
      assert_raises(NetworkError, status.to_s) { make.license(KEY) }
      assert_equal posts + 1, fake.posts, "sent once and not sent on"
    end
  end

  # Net::HTTP repeats a GET by itself unless it is told not to.
  def test_a_broken_download_is_not_repeated_by_the_library
    client = make
    update = client.check_update
    fake.before = :cut.to_proc
    assert_raises(NetworkError) { client.download_update(update, folder: File.join(folder, "d")) }
    assert_equal 1, fake.ranges.size
  end

  def test_no_thread_is_left_behind
    client = make(timeout: 0.3)
    fake.before = ->(_request) { sleep(20) }
    assert_raises(NetworkError) { client.license(KEY) }
    wait_until { Thread.list.none? { |thread| thread.name == "wardfix-request" } }
  end

  # An interrupted program (Ctrl-C, Timeout) must not leave the lock or a half-used session behind.
  def test_an_exception_from_outside_in_the_middle_of_a_call
    client = make(timeout: 5)
    client.license(KEY)
    good = fake.answers["check"]
    fake.answers["check"] = lambda do |params, session|
      sleep(1)
      good.call(params, session)
    end
    caller_thread = Thread.new do
      Thread.current.report_on_exception = false
      client.check
    end
    sleep(0.3)
    caller_thread.raise(Interrupt)
    assert_raises(Interrupt) { caller_thread.join }
    fake.answers["check"] = good
    assert_equal "Muster", client.check.username
    assert client.authenticated?
  end

  # --- certificates and proxies --------------------------------------------------------------------------------------

  def test_the_certificate_of_a_company_network
    authority = secure
    url = "https://localhost:#{fake.port}"
    assert_match(/SSL/, assert_raises(NetworkError) { at(url).license(KEY) }.message)
    assert_equal 2, at(url, ca_file: authority).license(KEY).level
  end

  def test_a_certificate_for_another_name
    authority = secure
    assert_raises(NetworkError) { at("https://127.0.0.1:#{fake.port}", ca_file: authority).license(KEY) }
  end

  def test_a_proxy_is_used_when_the_system_or_the_program_names_one
    authority = secure
    proxy = Proxy.new(fake.port)
    stub(Wardfix::Internal::Windows, :proxy) { |_host| nil }
    assert_equal 2, at("https://license.test", ca_file: authority, proxy: proxy.url).license(KEY).level
    assert_equal ["CONNECT license.test:443 HTTP/1.1"], proxy.asked.uniq
    proxy.asked.clear
    ENV["HTTPS_PROXY"] = proxy.url
    assert_equal 2, at("https://license.test", ca_file: authority).license(KEY).level
    refute_empty proxy.asked
    proxy.asked.clear
    assert_equal 2, at("https://localhost:#{fake.port}", ca_file: authority).license(KEY).level
    assert_empty proxy.asked, "this computer is never reached through a proxy"
    # A proxy that opens TLS with a certificate nobody trusts.
    assert_raises(NetworkError) { at("https://license.test").license(KEY) }
  ensure
    ENV.delete("HTTPS_PROXY")
    proxy&.close
  end

  def test_the_program_can_say_no_proxy
    ENV["HTTPS_PROXY"] = "http://127.0.0.1:1"
    uri = URI.parse("https://license.test/")
    assert_equal 1, Network.proxy_for(uri, :system).port
    assert_nil Network.proxy_for(uri, nil)
    ENV["HTTPS_PROXY"] = "socks5://127.0.0.1:1"
    assert_raises(Network::UnusableProxy) { Network.proxy_for(uri, :system) }
  ensure
    ENV.delete("HTTPS_PROXY")
  end

  def test_the_proxy_of_windows
    stub(Wardfix::Internal::Windows, :proxy) { |_host| "proxy.example:8080" }
    found = Network.proxy_for(URI.parse("https://license.test/"), :system)
    if Internal::Files::WINDOWS
      assert_equal ["proxy.example", 8080], [found.hostname, found.port]
    else
      assert_nil found
    end
  end
end
