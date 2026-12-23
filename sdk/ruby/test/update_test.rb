# frozen_string_literal: true

require_relative "helper"

# Updates, downloads, reports and notices.
class UpdateTest < SDKTest
  Stop = Class.new(StandardError)

  def target = File.join(folder, "d")

  def test_update_from_check_to_report
    client = make
    client.license(KEY)
    update = client.check_update
    assert_equal ["1.0.1", true, true, "ab"], [update.version, update.security?, update.can_download?, update.notes]
    seen = []
    path = client.download_update(update) { |done, total| seen << [done, total] }
    assert_equal CONTENT, File.binread(path)
    assert_equal "setup.exe", File.basename(path)
    assert path.start_with?(File.dirname(state_file)), path
    assert_equal [CONTENT.bytesize, CONTENT.bytesize], seen.last
    client.verify_file(path, update)
    assert_equal path, client.download_update(update)
    assert_equal 1, fake.ranges.size, "a good file is not fetched again"
    client.close
    newer = make(version: "1.0.1")
    newer.license(KEY)
    assert_equal %w[downloaded downloaded installed], fake.named("update.result").map { |report| report["state"] }
    assert_nil newer.check_update
    assert_equal [7, "1.0.1"], stored.values_at("installed_sequence", "installed_version")
  end

  def test_a_file_that_was_changed_afterwards
    client = make
    update = client.check_update
    path = client.download_update(update, folder: target)
    File.binwrite(path, CONTENT.sub(/\A./mn) { |byte| (byte.ord ^ 1).chr })
    refused("WRONG_HASH") { client.verify_file(path, update) }
    File.binwrite(path, "#{CONTENT}x")
    refused("WRONG_SIZE") { client.verify_file(path, update) }
    refused("WRONG_SIZE") { client.verify_file("#{path}.missing", update) }
    assert_equal CONTENT, File.binread(client.download_update(update, folder: target))
  end

  def test_a_changed_file_is_deleted_and_reported
    client = make
    client.license(KEY)
    update = client.check_update
    fake.download = ->(request) { request.reply(200, CONTENT.reverse) }
    refused("WRONG_HASH") { client.download_update(update, folder: target) }
    assert_empty files_in(target)
    assert_equal [{ "release_id" => "e" * 26, "state" => "failed", "detail" => "WRONG_HASH" }], fake.named("update.result")
  end

  def test_a_file_of_another_size
    client = make
    update = client.check_update
    endless = lambda do |request|
      request.socket.write("HTTP/1.1 200 OK\r\n\r\n")
      loop { request.socket.write(CONTENT) }
    end
    [->(request) { request.reply(200, "#{CONTENT}x") }, ->(request) { request.reply(200, CONTENT.byteslice(1..)) }, endless].each do |bad|
      fake.download = bad
      refused("WRONG_SIZE") { client.download_update(update, folder: target) }
      assert_empty files_in(target)
    end
  end

  def test_a_report_is_delivered_at_the_next_contact
    client = make
    client.license(KEY)
    update = client.check_update
    offline!
    refute client.report_update(update, "failed", "x" * 500)
    online!
    make.license(KEY)
    assert_equal [{ "release_id" => "e" * 26, "state" => "failed", "detail" => "x" * 200 }], fake.named("update.result")
    assert_raises(ArgumentError) { client.report_update(update, "exploded") }
  end

  def test_when_a_report_is_given_up
    client = make
    client.license(KEY)
    update = client.check_update
    fake.answers["update.result"] = refusal("BUSY")
    refute client.report_update(update, "failed")
    assert stored.key?("report")
    fake.answers["update.result"] = refusal("INVALID_PARAMS")
    client.report_update(update, "failed")
    refute stored.key?("report")
  end

  def test_updates_work_without_a_sign_in_and_send_the_token_once_there_is_one
    make.check_update
    refute fake.named("release.latest").first.key?("installation")
    assert fake.sessions.values.first[:update]
    make.license(KEY)
    make.check_update(key: "ANOTHER")
    assert_equal({ "platform" => "windows-x64", "channel" => "stable", "key" => "ANOTHER", "installation" => TOKEN },
                 fake.named("release.latest").last)
  end

  def test_a_side_session_is_used_again_and_renewed_once
    client = make
    2.times { client.check_update }
    assert_equal 1, fake.sessions.size
    fake.sessions.clear
    client.check_update
    assert_equal 1, fake.sessions.size
    fake.before = ->(request) { request.path == "/api/v1/rpc" && request.reply(401, "") }
    posts = fake.posts
    assert_raises(SessionExpiredError) { client.check_update }
    assert_equal posts + 3, fake.posts, "a call, a new session, the call once more, and then an end"
  end

  def test_asking_for_an_update_does_not_disturb_the_sign_in
    client = make
    client.license(KEY)
    client.check_update
    assert_equal 1, fake.sessions.size
    assert client.authenticated?
  end

  def test_a_forged_token_is_thrown_away
    make.license(KEY)
    fake.answers["notice.list"] = refusal("INSTALLATION_UNKNOWN")
    assert_raises(AuthError) { make.notices }
    refute stored.key?("installation")
  end

  def test_a_changed_release_is_refused_and_nothing_is_fetched
    { { "file_name" => "../setup.exe" } => "BAD_FILE_NAME", { "version" => "0.9" } => "OLDER_VERSION", { "platform" => "linux-x64" } => "WRONG_PLATFORM",
      { "app_id" => "x" * 26 } => "WRONG_PRODUCT", { "channel" => "beta" } => "WRONG_CHANNEL", { "expires_at" => 5 } => "EXPIRED_MANIFEST",
      { "size" => "5" } => "BAD_RELEASE" }.each do |change, code|
      fake.manifest_fields = change
      refused(code) { make.check_update }
    end
    fake.manifest_fields = {}
    fake.answers["release.latest"] = lambda do |_params, _session|
      { "release" => fake.offer.merge("signature" => P.b64u(fake.key.sign(nil, "x"))), "key_changes" => [] }
    end
    refused("BAD_SIGNATURE") { make.check_update }
    assert_empty fake.ranges
  end

  # SPEC section 10 rule 13: the version decides; the signed number only between equally old versions.
  def test_a_newer_version_counts_even_with_a_lower_number
    client = make
    client.__send__(:remember_installed, 2_000_000_000, "1.0.0")
    assert client.check_update, "a number far too high does not block a newer version"
  end

  def test_an_equally_old_version_needs_a_known_number
    fake.manifest_fields = { "version" => "1.0.0-r2" }
    refused("OLDER_VERSION") { make.check_update } # a fresh install knows no number: never an update
    client = make
    client.__send__(:remember_installed, 7, "1.0.0")
    assert client.check_update, "the same number is allowed"
    client.__send__(:remember_installed, 8, "1.0.0")
    client.close
    refused("OLDER_VERSION") { make.check_update } # below the number installed, also after a restart
  end

  def test_the_version_installed_counts_for_an_old_program_put_back
    client = make(version: "1.0.2")
    client.__send__(:remember_installed, 9, "1.0.2")
    client.close
    assert_equal "1.0.2", stored["installed_version"]
    refused("OLDER_VERSION") { make(version: "1.0.0").check_update } # 1.0.1 is older than 1.0.2, installed before
    make.__send__(:remember_installed, 10, "0.9")
    assert_equal "1.0.2", stored["installed_version"], "never becomes older"
  end

  def test_the_program_remembers_its_own_release_as_installed
    fake.manifest_fields = { "version" => "1.0.0" }
    assert_nil make.check_update
    assert_equal [7, "1.0.0"], stored.values_at("installed_sequence", "installed_version")
  end

  # The clock of the computer was set back; the signed time of the server counts.
  def test_an_old_release_cannot_be_shown_by_setting_the_clock_back
    fake.manifest_fields = { "expires_at" => Time.now.to_i - 5 }
    move_clock(-100 * DAY)
    refused("EXPIRED_MANIFEST") { make.check_update }
  end

  def test_once_a_key_change_was_followed_the_old_key_is_worth_nothing
    old = fake.release_key
    newer = OpenSSL::PKey.generate_key("ED25519")
    public_keys = [old, newer].map(&:raw_public_key)
    statement, signature = fake.signed(old, "release-key", {
                                         "type" => "wardfix/release-key/v1", "app_id" => APP_ID, "old_key_id" => P.key_id(public_keys[0]),
                                         "new_key_id" => P.key_id(public_keys[1]), "new_public_key" => P.b64u(public_keys[1]), "created_at" => 1
                                       })
    fake.answers["release.latest"] = lambda do |_params, _session|
      { "release" => fake.offer, "key_changes" => [{ "statement" => statement, "signature" => signature }] }
    end
    refused("WRONG_KEY") { make.check_update } # still signed with the old key
    fake.answers["release.latest"] = ->(_params, _session) { { "release" => fake.offer, "key_changes" => [] } }
    refused("WRONG_KEY") { make.check_update } # and the server leaves the change out
  end

  # --- the disk ------------------------------------------------------------------------------------------------------

  def test_disk_full_before_and_during_the_download
    client = make
    update = client.check_update
    free = 1000
    stub(Internal::Device, :free_space) { |_folder| free }
    refused("DISK_FULL") { client.download_update(update, folder: target) }
    free = nil # the system does not say
    FullDisk.on = true
    refused("DISK_FULL") { client.download_update(update, folder: target) }
    FullDisk.on = false
    assert_empty files_in(target)
    assert client.download_update(update, folder: target)
  end

  def test_no_permission_to_write_the_download
    client = make
    File.write(File.join(folder, "file"), "in the way")
    refused("CANNOT_WRITE") { client.download_update(client.check_update, folder: File.join(folder, "file", "below")) }
    FileUtils.mkdir_p(File.join(target, "wardfix-download.lock")) # a folder where the lock file belongs
    refused("CANNOT_WRITE") { client.download_update(client.check_update, folder: target) }
  end

  def test_two_downloads_at_once
    first = make
    second = make
    update = first.check_update
    other = second.check_update
    go_on = Thread::Queue.new
    fake.download = lambda do |request|
      go_on.pop
      request.reply(200, CONTENT)
    end
    download = Thread.new { first.download_update(update, folder: target) }
    wait_until { fake.ranges.any? }
    refused("DOWNLOAD_BUSY") { second.download_update(other, folder: target) }
    go_on.close
    assert_equal CONTENT, File.binread(download.value)
  end

  # Whatever the block does, no path comes back for a file that was not checked. StopIteration ends `loop`, so it is special.
  def test_a_download_can_be_stopped_and_goes_on_later
    fake.serve_ranges
    client = make
    update = client.check_update
    [Stop, StopIteration, KeyError, IOError, Errno::ENOENT].each do |kind|
      assert_raises(kind) { client.download_update(update, folder: target) { raise kind } }
      assert_equal 1, files_in(target).size
      assert files_in(target).first.end_with?(".part"), "until it is checked it has a name nobody would run"
    end
    result = client.download_update(update, folder: target) { break :stopped }
    assert_equal :stopped, result
    assert_equal CONTENT, File.binread(client.download_update(update, folder: target))
    assert_match(/\Abytes=[1-9]\d*-\z/, fake.ranges.last)
    assert_equal ["setup.exe"], files_in(target)
  end

  def test_a_download_that_breaks_off_leaves_a_piece
    client = make
    update = client.check_update
    fake.download = ->(request) { request.reply(200, CONTENT.byteslice(0, 100_000), "Content-Length" => CONTENT.bytesize) }
    assert_raises(NetworkError) { client.download_update(update, folder: target) }
    assert_equal 100_000, File.size(Dir[File.join(target, "*.part")].first)
    fake.serve_ranges
    assert_equal CONTENT, File.binread(client.download_update(update, folder: target))
    assert_equal "bytes=100000-", fake.ranges.last
  end

  def test_a_piece_that_does_not_fit_is_thrown_away_and_the_file_fetched_once_more
    client = make
    update = client.check_update
    FileUtils.mkdir_p(target)
    part = File.join(target, "7-#{update.sha256[0, 16]}.part")
    fake.serve_ranges
    ["y" * 500, "y" * CONTENT.bytesize, "y" * (CONTENT.bytesize + 5)].each do |piece|
      File.binwrite(part, piece)
      path = client.download_update(update, folder: target)
      assert_equal CONTENT, File.binread(path)
      File.unlink(path)
    end
  end

  def test_the_rest_of_a_file_must_name_the_signed_size
    { CONTENT.bytesize => true, "*" => false, CONTENT.bytesize + 1 => false }.each do |total, good|
      place = File.join(folder, "size-#{good}-#{total.hash.abs}")
      fake.serve_ranges(total: total)
      client = make
      update = client.check_update
      assert_raises(Stop) { client.download_update(update, folder: place) { raise Stop } }
      if good
        assert client.download_update(update, folder: place)
      else
        assert_raises(NetworkError) { client.download_update(update, folder: place) }
        assert_empty files_in(place)
      end
    end
  end

  def test_odd_answers_to_a_download
    [[206, { "Content-Range" => "bytes 0-9/200000" }, NetworkError], [206, {}, NetworkError], [416, {}, NetworkError], [500, {}, NetworkError],
     [429, { "Retry-After" => "77" }, RateLimitedError], [404, {}, UpdateError], [410, {}, UpdateError], [302, { "Location" => "/x" }, UpdateError]]
      .each do |status, headers, kind|
      fake.download = ->(request) { request.reply(status, "0123456789", headers) }
      client = make
      error = assert_raises(kind, status.to_s) { client.download_update(client.check_update, folder: target) }
      assert_equal 77, error.retry_after if status == 429
      assert_empty files_in(target).reject { |name| name.end_with?(".part") }
    end
  end

  def test_a_link_that_ran_out_is_renewed_once
    client = make
    update = client.check_update
    answers = [404, 200]
    fake.download = ->(request) { answers.shift == 404 ? request.reply(404, "") : request.reply(200, CONTENT) }
    assert client.download_update(update, folder: target)
    fake.download = ->(request) { request.reply(404, "") }
    asked = fake.ranges.size
    refused("LINK_EXPIRED") { client.download_update(update, folder: File.join(folder, "other")) }
    assert_equal asked + 2, fake.ranges.size
  end

  def test_other_servers_may_send_the_download_on_but_not_everywhere
    files = FakeServer.new
    fake.answers["release.latest"] = ->(_params, _session) { { "release" => fake.offer("#{files.url}/a"), "key_changes" => [] } }
    client = make
    update = client.check_update
    ["http://files.example.com/x", "file:///etc/passwd", "", "#{files.url}/a"].each do |address|
      files.download = ->(request) { request.reply(302, "", "Location" => address) }
      refused("BAD_LINK") { client.download_update(update, folder: target) }
    end
    # An empty address leads back to the same one, so the last two go round: one request and five redirects each.
    assert_equal 1 + 1 + 6 + 6, files.ranges.size
    files.download = nil
    assert client.download_update(update, folder: target)
  ensure
    files&.close
  end

  def test_a_download_that_is_too_slow_is_stopped
    client = make
    update = client.check_update
    fake.serve_ranges
    now = 0.0
    stub(Internal::Clock, :monotonic) { now += 400 }
    refused("DOWNLOAD_TOO_SLOW") { client.download_update(update, folder: target) }
  end

  def test_old_downloads_are_removed_but_nothing_else
    old = "3-#{'0' * 16}"
    FileUtils.mkdir_p(File.join(target, old))
    File.write(File.join(target, old, "setup.exe"), "old")
    File.write(File.join(target, "4-#{'0' * 16}.part"), "old")
    File.write(File.join(target, "holiday.jpg"), "not ours")
    client = make
    client.download_update(client.check_update, folder: target)
    assert_equal ["holiday.jpg", "setup.exe"], files_in(target)
    refute File.exist?(File.join(target, old))
  end

  # --- notices -------------------------------------------------------------------------------------------------------------

  def test_notices
    good = { "id" => "f" * 26, "created_at" => 5, "severity" => "high", "exploited" => true, "subject" => "Update\e[31m now",
             "body" => "Line 1\nLine 2\u202e", "versions" => ["1.0.0"], "fixed_in" => "1.0.1", "release_id" => "e" * 26, "new_field" => 1 }
    fake.answers["notice.list"] = ->(_params, _session) { { "notices" => [good, "nonsense", { "id" => "../x" }, { "id" => "g" * 26 }] } }
    client = make
    client.license(KEY)
    assert_equal 1, client.notices_waiting
    first, second, *rest = client.notices("fr")
    assert_empty rest
    assert_equal ["Update[31m now", "Line 1\nLine 2", ["1.0.0"]], [first.subject, first.body, first.versions]
    assert first.exploited?
    assert_equal ["", [], false], [second.subject, second.versions, second.exploited?]
    client.notice_shown(first)
    assert_equal [{ "language" => "fr" }], fake.named("notice.list")
    assert_equal [{ "id" => "f" * 26 }], fake.named("notice.shown")
    assert_equal 0, client.notices_waiting
  end
end
