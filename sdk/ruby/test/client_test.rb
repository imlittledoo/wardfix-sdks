# frozen_string_literal: true

require_relative "helper"

# Sign-in, offline use, heartbeat, the end of the program, wrong settings.
class ClientTest < SDKTest
  # --- offline -------------------------------------------------------------------------------------------------

  def test_the_pass_carries_the_program_over_a_restart
    refute make.license(KEY).offline?
    offline!
    client = make
    user = client.license(KEY)
    assert user.offline? && client.offline? && client.authenticated? && user.level?(2) && user.tier("Pro").active?
    status = client.offline_status
    assert_equal [true, "valid", 2], [status.usable?, status.reason, status.level]
    assert status.seconds_left.between?(13 * DAY, 14 * DAY), status.seconds_left.to_s
  end

  def test_a_wrong_name_is_refused_but_a_password_cannot_be_checked
    make.login("Muster", "right")
    offline!
    assert make.login("muster", "wrong").offline? # SPEC.md says so openly
    error = assert_raises(NetworkError) { make.login("somebody", "right") }
    assert_equal "other_user", error.offline
  end

  def test_a_failed_attempt_by_somebody_else_does_not_disturb_who_is_signed_in
    client = make
    client.login("Muster", "right")
    fake.answers["login"] = refusal("ALREADY_AUTHENTICATED")
    assert_raises(AuthError) { client.login("somebody", "x") }
    offline!
    assert client.check.offline?
  end

  def test_busy_is_no_verdict_but_a_refusal_is
    client = make
    client.license(KEY)
    fake.answers["check"] = refusal("BUSY")
    assert client.check.offline?
    fake.answers["check"] = refusal("USER_BANNED", "reason" => "x")
    assert_raises(AuthError) { client.check }
    assert_equal "no_pass", client.offline_status.reason
    refute stored.key?("offline_pass")
  end

  def test_which_refusals_cost_the_pass
    { "MAINTENANCE" => true, "SESSION_LIMIT" => true, "NOT_AUTHENTICATED" => true, "KEY_USED" => true, "INVALID_CREDENTIALS" => true,
      "USER_BANNED" => false, "SOMETHING_NEW" => false }.each do |code, stays|
      fake.answers["license"] = fake.method(:signed_in)
      make.license(KEY)
      fake.answers["license"] = refusal(code)
      client = make
      assert_raises(AuthError) { client.license(KEY) }
      assert_equal stays, client.offline_status.usable?, code
    end
  end

  def test_details_that_were_accepted_before_are_no_typing_mistake
    client = make
    client.license(KEY)
    fake.sessions.clear
    fake.answers["license"] = refusal("KEY_EXPIRED")
    assert_raises(AuthError) { client.check }
    assert_equal "no_pass", client.offline_status.reason
  end

  def test_a_sign_in_that_breaks_off_leaves_no_half_open_session
    fake.strict!
    make.license(KEY)
    client = make
    fake.before = ->(request) { request.path == "/api/v1/rpc" }
    assert client.license(KEY).offline?
    assert client.check.offline?
    online!
    refute client.check.offline?
    assert client.offline_status.usable?
    good = fake.answers["license"]
    fake.answers["license"] = refusal("BUSY")
    client = make
    assert client.license(KEY).offline?
    fake.answers["license"] = good
    refute client.check.offline?
    assert client.offline_status.usable?
  end

  def test_an_answer_that_was_lost_does_not_block_the_next_sign_in
    fake.strict!
    make.license(KEY)
    client = make
    good = fake.answers["license"]
    fake.answers["license"] = lambda do |params, session|
      good.call(params, session)
      raise IOError # signed in, but nobody hears of it
    end
    assert client.license(KEY).offline?
    fake.answers["license"] = good
    refute client.license(KEY).offline?
  end

  def test_too_many_requests_while_signing_in_again_costs_nothing
    fake.strict!
    client = make
    client.license(KEY)
    fake.sessions.clear
    good = fake.answers["license"]
    fake.answers["license"] = refusal("RATE_LIMITED", "retry_after" => 5)
    error = assert_raises(RateLimitedError) { client.check }
    assert_equal 5, error.retry_after
    fake.answers["license"] = good
    refute client.check.offline?
    assert client.authenticated? && client.offline_status.usable?
  end

  def test_a_failed_call_while_offline_changes_nothing
    fake.strict!
    make.license(KEY)
    offline!
    client = make
    client.license(KEY)
    assert_raises(NetworkError) { client.get_var("motd") }
    assert client.authenticated? && client.offline?
    assert_equal 2, client.user.level
    client.logout # nobody is signed in at the server, so there is nothing to ask it
    refute client.authenticated?
    online!
    client.license(KEY)
    fake.sessions.clear
    assert_equal "hello", client.get_var("motd")
  end

  def test_offline_use_survives_a_server_that_forgets_the_new_session_and_then_goes_away
    make.license(KEY)
    offline!
    client = make
    client.license(KEY)
    calls = 0
    fake.before = lambda do |request|
      next false if request.path == "/api/v1/init" && calls.zero?

      calls += 1
      calls == 1 ? request.reply(401, "") : request.cut
    end
    assert_raises(NetworkError) { client.get_var("motd") }
    assert client.authenticated? && client.offline?
  end

  def test_a_check_before_anybody_signed_in_does_not_cost_the_pass
    fake.strict!
    make.license(KEY)
    client = make
    client.connect
    assert_equal "NOT_AUTHENTICATED", assert_raises(AuthError) { client.check }.code
    assert client.offline_status.usable?
  end

  def test_a_ban_found_while_signing_in_again_ends_offline_use_at_once
    fake.strict!
    make.license(KEY)
    offline!
    client = make
    client.license(KEY)
    online!
    fake.answers["license"] = refusal("KEY_BANNED")
    assert_raises(AuthError) { client.check }
    refute client.authenticated?
    assert_nil client.user
    assert_equal "no_pass", client.offline_status.reason
  end

  def test_a_company_that_switches_offline_use_off_takes_the_pass_back
    client = make
    client.license(KEY)
    fake.offline_days = 0
    client.check
    assert_equal "no_pass", client.offline_status.reason
    refute stored.key?("offline_pass")
  end

  def test_a_clock_that_ran_ahead_is_put_right_by_the_server
    make.license(KEY)
    offline!
    move_clock(10 * DAY)
    make.license(KEY)
    move_clock(0)
    error = assert_raises(NetworkError) { make.license(KEY) }
    assert_equal "clock_turned_back", error.offline
    online!
    client = make
    client.license(KEY)
    assert client.offline_status.usable?
    assert_operator stored["latest_seen"], :<, Time.now.to_i + 60
  end

  def test_registering_needs_the_server
    make.login("Muster", "x")
    offline!
    assert_raises(NetworkError) { make.register("Muster", "x") }
  end

  def test_an_answer_of_a_false_server_never_leads_to_the_pass
    make.license(KEY)
    fake.before = ->(request) { request.reply(200, "<html>Please sign in to the hotel network</html>") }
    client = make
    assert_raises(IntegrityError) { client.license(KEY) }
    refute client.authenticated?
  end

  def test_forget_removes_what_belongs_to_a_person
    client = make
    client.license(KEY)
    client.report_update(client.check_update, "installed")
    client.forget
    client.close
    assert_equal ["installed_sequence"], stored.keys & %w[installation offline_pass report installed_sequence]
  end

  def test_an_expired_license_keeps_the_token_but_out_of_the_error
    fake.answers["license"] = refusal("SUBSCRIPTION_EXPIRED", "installation" => { "id" => "d" * 26, "token" => TOKEN }, "notices" => 3,
                                                              "security_release" => fake.offer, "tier" => "Pro")
    client = make
    error = assert_raises(AuthError) { client.license(KEY) }
    assert_equal({ "tier" => "Pro" }, error.data)
    assert_equal 3, client.notices_waiting
    assert_equal TOKEN, stored["installation"]["token"]
  end

  # --- calls -----------------------------------------------------------------------------------------------------

  def test_a_session_that_ended_is_renewed_once
    client = make
    client.license(KEY)
    fake.answers["var.get"] = ->(params, _session) { { "value" => params["name"] } }
    fake.sessions.clear
    assert_equal "motd", client.get_var("motd")
    assert_equal 2, fake.named("license").size
  end

  def test_a_changed_answer_ends_the_session
    client = make
    client.license(KEY)
    fake.before = ->(request) { request.reply(200, "\x01".b * 200) }
    assert_raises(IntegrityError) { client.check }
    refute client.authenticated?
  end

  def test_text_in_other_encodings
    client = make
    client.license(KEY)
    fake.answers["log"] = ->(_params, _session) { {} }
    client.log("Gr\xF6\xDFe".dup.force_encoding("ISO-8859-1"))
    client.log("Größe".b)
    assert_equal %w[Größe Größe], fake.named("log").map { |params| params["message"] }
    error = assert_raises(ArgumentError) { client.log("secret\xFF") }
    refute_includes error.full_message(highlight: false), "secret\xFF"
  end

  def test_parameters_that_json_cannot_hold
    client = make
    client.license(KEY)
    [Float::NAN, "secret\xFF"].each do |bad|
      error = assert_raises(ArgumentError) { client.call("quote", value: bad) }
      assert_nil error.cause
    end
    assert client.check, "the session still works"
  end

  def test_a_call_to_an_endpoint_and_a_payload
    client = make
    client.license(KEY)
    fake.answers["proxy.call"] = ->(params, _session) { { "status" => 200, "content_type" => "application/json", "body" => [JSON.generate(params)].pack("m0") } }
    fake.answers["payload.get"] = ->(_params, _session) { { "data" => [CONTENT].pack("m0") } }
    answer = client.call("quote", symbol: "ACME")
    assert_equal({ "name" => "quote", "params" => { "symbol" => "ACME" } }, answer.json)
    refute_includes answer.inspect, "ACME"
    assert_equal CONTENT, client.get_payload("core")
    fake.answers["payload.get"] = ->(_params, _session) { { "data" => "not base64!" } }
    assert_raises(IntegrityError) { client.get_payload("core") }
  end

  # --- heartbeat ---------------------------------------------------------------------------------------------------

  def test_the_heartbeat_withdraws_access_and_survives_a_handler_that_fails
    reasons = []
    _output, errors = capture_io do
      client = make(heartbeat_interval: 0.05, on_invalid: lambda { |reason|
        reasons << reason
        raise "a mistake in the program's own handler"
      })
      client.license(KEY)
      wait_until { fake.named("check").size > 2 }
      assert_empty reasons
      fake.answers["check"] = refusal("KEY_BANNED")
      wait_until { reasons.any? }
      sleep(0.3)
      refute client.authenticated?
    end
    assert_equal ["KEY_BANNED"], reasons
    assert_empty errors, "a thread must not write to standard error"
  end

  def test_the_heartbeat_gives_up_after_three_failures_without_a_pass
    fake.offline_days = 0
    reasons = []
    make(heartbeat_interval: 0.05, on_invalid: ->(reason) { reasons << reason }).license(KEY)
    offline!
    wait_until { reasons.any? }
    assert_equal ["NETWORK"], reasons
  end

  def test_the_heartbeat_names_a_pass_that_ended
    reasons = []
    make(heartbeat_interval: 0.05, on_invalid: ->(reason) { reasons << reason }).license(KEY)
    offline!
    move_clock(15 * DAY)
    wait_until { reasons.any? }
    assert_equal ["OFFLINE_EXPIRED"], reasons
  end

  # Two failures, a long sleep, two failures, a good answer: nobody is thrown out.
  def test_failures_before_the_computer_slept_do_not_count
    reasons = []
    client = make(heartbeat_interval: 0.01, on_invalid: ->(reason) { reasons << reason })
    results = [:again, :again, :again, :again, nil]
    now = 1000
    count = 0
    stub(Internal::Clock, :now) { now }
    client.define_singleton_method(:pause) do |_stop|
      now += 100_000 if count == 2
      count < results.size
    end
    client.define_singleton_method(:beat) { results[(count += 1) - 1] }
    client.__send__(:heartbeat_loop, Thread::Queue.new)
    assert_equal 5, count
    assert_empty reasons
  end

  def test_signing_in_again_inside_the_handler_starts_a_new_heartbeat
    client = nil
    signed_in = false
    client = make(heartbeat_interval: 0.05, on_invalid: lambda { |_reason|
      fake.answers["check"] = fake.method(:signed_in)
      client.license(KEY)
      signed_in = true
    })
    client.license(KEY)
    fake.answers["check"] = refusal("USER_BANNED")
    wait_until { signed_in }
    before = fake.named("check").size
    wait_until { fake.named("check").size > before + 1 }
    assert client.authenticated?
  end

  # --- the end, and copies of the process -----------------------------------------------------------------------------

  def test_closing_signs_out_and_does_not_wait_long
    client = make(timeout: 10)
    client.license(KEY)
    client.close
    assert_equal 1, fake.named("logout").size
    client = make(timeout: 10)
    client.license(KEY)
    fake.before = ->(_request) { sleep(30) }
    assert_operator took { client.close }, :<, 6
  end

  def test_closing_while_another_call_is_running
    client = make(timeout: 10)
    client.license(KEY)
    fake.before = ->(_request) { sleep(30) }
    busy = Thread.new do
      client.check
    rescue Wardfix::SDKError
      nil
    end
    sleep(0.3)
    assert_operator took { client.close }, :<, 6
    busy.kill
  end

  # The server never answers. The process must end by itself, soon and without a word on standard error.
  def test_the_program_can_end_in_the_middle_of_a_call
    fake.before = ->(_request) { sleep(60) }
    output = status = nil
    seconds = took do
      output, status = ruby(<<~RUBY, JSON.generate(fake.config))
        require "wardfix"
        client = Wardfix::Client.new(JSON.parse(ARGV[0]), version: "1.0.0", state_dir: nil, timeout: 20, fingerprint: "x")
        Thread.new { client.license("#{KEY}") rescue nil }
        sleep 0.7
      RUBY
    end
    assert status.success?, output
    assert_empty output
    assert_operator seconds, :<, 15
  end

  def test_the_normal_end_of_the_program_signs_out_and_no_heartbeat_holds_it_up
    output, status = ruby(<<~RUBY, JSON.generate(fake.config))
      require "wardfix"
      client = Wardfix::Client.new(JSON.parse(ARGV[0]), version: "1.0.0", state_dir: nil, heartbeat_interval: 30, fingerprint: "x")
      client.license("#{KEY}")
    RUBY
    assert status.success?, output
    assert_empty output
    assert_equal 1, fake.named("logout").size
  end

  def test_without_a_handler_the_process_ends_when_access_ends
    fake.answers["check"] = refusal("KEY_BANNED")
    _output, status = ruby(<<~RUBY, JSON.generate(fake.config))
      require "wardfix"
      client = Wardfix::Client.new(JSON.parse(ARGV[0]), version: "1.0.0", state_dir: nil, heartbeat_interval: 0.05, fingerprint: "x")
      client.license("#{KEY}")
      sleep 20
    RUBY
    assert_equal 1, status.exitstatus
  end

  # As if the process had been copied: also on Windows, which has no fork.
  def test_a_copy_of_the_process_forgets_every_session
    client = make
    client.license(KEY)
    make.check_update
    client.instance_variable_set(:@pid, -1)
    refute client.authenticated?
    assert_nil client.instance_variable_get(:@session)
    assert_nil client.instance_variable_get(:@side)
    assert_equal "Muster", client.check.username, "it signs in again by itself"
    assert_equal 2, fake.named("license").size
  end

  def test_a_real_fork
    skip "this system has no fork" unless Process.respond_to?(:fork)

    client = make
    client.license(KEY)
    reader, writer = IO.pipe
    child = fork do
      reader.close
      writer.write(client.authenticated? ? "still signed in" : client.check.username)
      writer.close
      Process.exit!(0)
    end
    writer.close
    assert_equal "Muster", reader.read
    Process.wait(child)
    assert_equal 2, fake.named("license").size
    assert client.check, "the parent goes on with its own session"
  end

  def test_several_threads_at_once
    client = make
    client.license(KEY)
    threads = Array.new(8) { Thread.new { 5.times { client.check } } }
    threads.each(&:join)
    assert_equal 40, fake.named("check").size
    assert client.authenticated?
  end

  # --- wrong settings ---------------------------------------------------------------------------------------------------

  def test_a_wrong_configuration_is_refused_at_the_start
    [{ "server_url" => "http://license.example.com" }, { "server_url" => "http://127.0.0.1.example.com" }, { "server_url" => "license" },
     { "server_url" => "https://user:x@license.example.com" }, { "server_url" => nil }, { "public_keys" => [] }, { "public_keys" => nil },
     { "public_keys" => [{ "kid" => "k1", "key" => "AAAA" }] }, { "release_public_key" => "AAAA" }, { "release_public_key" => "not base64!" },
     { "channel" => "nightly" }, { "protocol" => 2 }, { "protocol" => 1.0 }, { "app_id" => "../x" }].each do |change|
      assert_raises(SDKError, change.inspect) { make(config: change) }
    end
    assert_equal 0, fake.posts
  end

  def test_wrong_options
    [{ version: "" }, { version: "1.0 beta" }, { version: "1.0\n" }, { version: "x" * 33 }, { version: "1.0/2" }, { version: "é" }, { version: 1.0 },
     { timeout: 0 }, { heartbeat_interval: nil }, { platform: "a b" }, { channel: "nightly" }, { proxy: "socks5://127.0.0.1:1" }, { proxy: true },
     { ca_file: File.join(FOLDER, "missing.pem") }].each do |options|
      assert_raises(SDKError, options.inspect) { make(**options) }
    end
  end

  def test_the_program_works_without_release_key_and_channel
    client = Client.new(fake.config.except("release_public_key", "channel"), version: "1.0.0", state_dir: nil, heartbeat_interval: 0, fingerprint: "x")
    @clients << client
    assert_equal 2, client.license(KEY).level
    assert_equal "stable", client.channel
    refused("NO_RELEASE_KEY") { client.check_update }
  end

  def test_the_configuration_from_a_file
    path = File.join(folder, "sdk-config.json")
    File.write(path, JSON.generate(fake.config))
    client = Client.from_file(path, version: "1.0.0", state_dir: nil, heartbeat_interval: 0, fingerprint: "x")
    @clients << client
    assert_equal 2, client.license(KEY).level
    File.write(path, "[1]")
    assert_raises(SDKError) { Client.from_file(path, version: "1.0.0") }
    assert_raises(SDKError) { Client.from_file("#{path}.missing", version: "1.0.0") }
  end

  def test_open_closes_afterwards
    level = Client.open(fake.config, version: "1.0.0", state_dir: nil, heartbeat_interval: 0, fingerprint: "x") { |client| client.license(KEY).level }
    assert_equal 2, level
    assert_equal 1, fake.named("logout").size
  end

  def test_another_domain_from_the_environment
    ENV["WARDFIX_DOMAIN"] = "localhost:#{fake.port}"
    make(config: { "server_url" => "https://license.example.com" }).license(KEY)
    ENV["WARDFIX_DOMAIN"] = "http://license.example.com"
    assert_raises(SDKError) { make }
  ensure
    ENV.delete("WARDFIX_DOMAIN")
  end

  # --- what must never be said ---------------------------------------------------------------------------------------------

  def test_no_secret_in_logs_messages_or_the_text_of_objects
    log = StringIO.new
    logger = Object.new
    %i[warn error].each { |level| logger.define_singleton_method(level) { |text| log.puts(text) } }
    said = []
    attempt = lambda do |&block|
      said << block.call.inspect
    rescue StandardError => e
      said << e.full_message(highlight: false) << e.inspect << (e.respond_to?(:data) ? e.data.inspect : "")
    end
    _output, errors = capture_io do
      client = make(logger: logger)
      attempt.call { client.license(KEY) }
      attempt.call { client.login("Muster", "my-password") }
      attempt.call { client.check_update }
      attempt.call { client }
      update = client.check_update
      fake.download = ->(request) { request.reply(500, "") }
      attempt.call { client.download_update(update, folder: File.join(folder, "d")) }
      fake.answers["license"] = refusal("SUBSCRIPTION_EXPIRED", "installation" => { "id" => "d" * 26, "token" => TOKEN }, "notices" => 1,
                                                                "security_release" => fake.offer)
      attempt.call { make(logger: logger).license(KEY) }
      offline!
      attempt.call { make(state_dir: nil, logger: logger).license(KEY) }
      fake.close
      attempt.call { client.download_update(update, folder: File.join(folder, "d")) }
      attempt.call { make(state_dir: nil, logger: logger).instance_variable_get(:@state) }
    end
    text = said.join("\n") + log.string + errors
    assert_operator said.size, :>, 9
    [KEY, "my-password", TOKEN, "secret-link"].each { |secret| refute_includes text, secret }
  end
end
