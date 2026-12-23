# frozen_string_literal: true

require_relative "helper"

# The file on the disk, and what the SDK finds out about the computer.
class StateTest < SDKTest
  State = Wardfix::Internal::State
  Device = Wardfix::Internal::Device
  Windows = Wardfix::Internal::Windows

  def state(path = File.join(folder, "state"), hwid: "a" * 64) = State.new(path, APP_ID, hwid)

  def test_what_is_on_the_disk
    client = make
    client.license(KEY)
    client.close
    assert_equal ["wardfix/state/v1", APP_ID, client.hwid], stored.values_at("format", "app_id", "hwid")
    assert_empty %w[installation offline_pass latest_seen] - stored.keys
    refute_includes File.read(state_file), KEY
  end

  def test_only_the_user_can_read_it
    skip "Windows gives rights in another way" if Internal::Files::WINDOWS

    make.license(KEY)
    assert_equal [0o600, 0o700], [File.stat(state_file).mode & 0o777, File.stat(File.dirname(state_file)).mode & 0o777]
  end

  def test_a_crash_while_writing_leaves_the_old_file
    kept = state
    kept.change { |data| data["installed_sequence"] = 1 }
    before = File.binread(kept.path)
    original = File.method(:rename)
    stub(File, :rename) { |_from, _to| raise Errno::EIO }
    kept.change { |data| data["installed_sequence"] = 2 }
    File.define_singleton_method(:rename, original)
    FullDisk.on = true
    kept.change { |data| data["installed_sequence"] = 3 }
    FullDisk.on = false
    assert_equal before, File.binread(kept.path)
    assert_equal %w[state.json state.lock], Dir.children(kept.folder).sort
    assert_equal 3, kept["installed_sequence"], "the program goes on from memory"
    refute_empty kept.error
    kept.change { |data| data["installed_sequence"] = 4 }
    assert_empty kept.error
    assert_equal 4, state["installed_sequence"]
  end

  def test_a_damaged_file_counts_as_empty
    good = JSON.generate({ "format" => "wardfix/state/v1", "app_id" => APP_ID, "hwid" => "a" * 64, "installed_sequence" => 5 })
    FileUtils.mkdir_p(File.dirname(state_file))
    File.write(state_file, good)
    assert_equal 5, state["installed_sequence"]
    ["", "{", "[]", "\0" * 300, good.sub("v1", "v9"), good.sub(APP_ID, "x" * 26), "[" * 200_000, good + (" " * 1_048_576), "\xFF\xFE"].each do |bad|
      File.binwrite(state_file, bad)
      assert_nil state["installed_sequence"]
    end
  end

  def test_fields_of_the_wrong_kind_are_left_out_one_by_one
    FileUtils.mkdir_p(File.dirname(state_file))
    File.write(state_file, JSON.generate({ "format" => "wardfix/state/v1", "app_id" => APP_ID, "hwid" => "a" * 64, "installation" => 7,
                                           "latest_seen" => "x", "key_changes" => [1], "installed_sequence" => 6, "offline_pass" => { "pass" => nil },
                                           "update" => [], "report" => "" }))
    kept = state
    assert_equal 6, kept["installed_sequence"]
    %w[installation latest_seen key_changes offline_pass update report].each { |name| assert_nil kept[name], name }
  end

  def test_a_file_from_another_computer_gives_only_the_key_changes
    changes = [{ "statement" => "s", "signature" => "t" }]
    state.change { |data| data.merge!("key_changes" => changes, "installed_sequence" => 9, "installation" => { "id" => "i", "token" => "t" }) }
    other = state(hwid: "b" * 64)
    assert_equal changes, other["key_changes"]
    assert_nil other["installed_sequence"]
    assert_nil other["installation"]
  end

  def test_two_programs_write_at_the_same_time
    code = <<~RUBY
      require "wardfix"
      state = Wardfix::Internal::State.new(ARGV[0], "#{APP_ID}", "a" * 64)
      15.times { state.change { |data| data["installed_sequence"] = (data["installed_sequence"] || 0) + 1 } }
      print state.error
    RUBY
    results = Array.new(2) { Thread.new { ruby(code, File.join(folder, "state")) } }.map(&:value)
    results.each { |output, status| assert status.success? && output.empty?, output }
    assert_equal 30, state["installed_sequence"]
  end

  def test_the_installed_number_never_goes_down
    first = state
    second = state
    first.change { |data| data["installed_sequence"] = 9 }
    second.change { |data| data["latest_seen"] = 5 }
    assert_equal 9, state["installed_sequence"]
    client = make
    client.__send__(:remember_installed, 12)
    client.__send__(:remember_installed, 3)
    assert_equal 12, stored["installed_sequence"]
  end

  def test_the_installed_version_never_becomes_older
    first = state
    second = state
    first.change { |data| P.mark_installed(data, 5, "1.2.0") }
    second.change { |data| P.mark_installed(data, 3, "1.1.0") } # this copy read the file before the other one wrote it
    assert_equal [5, "1.2.0"], state.then { |now| [now["installed_sequence"], now["installed_version"]] }
    first.change { |data| data["latest_seen"] = 5 }
    File.write(state_file, File.read(state_file).sub('"1.2.0"', '"1.0.0"')) # an older copy of the program wrote this
    first.change { |data| data["latest_seen"] = 6 }
    assert_equal "1.2.0", state["installed_version"], "what this copy remembers is not lost"
    File.write(state_file, File.read(state_file).sub('"1.2.0"', '"bad version!"'))
    assert_nil state["installed_version"], "a field of the wrong kind is ignored"
  end

  def test_no_folder_at_all
    memory = state(nil)
    memory.change { |data| data["latest_seen"] = 5 }
    assert_equal 5, memory["latest_seen"]
    assert_nil memory.path
  end

  def test_the_usual_folder_of_each_system
    ENV.delete("WARDFIX_STATE_DIR")
    home = File.join(FOLDER, "home")
    old = %w[LOCALAPPDATA XDG_STATE_HOME].to_h { |name| [name, ENV.fetch(name, nil)] }
    stub(Dir, :home) { home }
    ENV["LOCALAPPDATA"] = nil
    assert_equal "#{home}/AppData/Local/Wardfix", State.default_folder(:windows)
    ENV["LOCALAPPDATA"] = File.join(home, "local")
    assert_equal "#{home}/local/Wardfix", State.default_folder(:windows)
    assert_equal "#{home}/Library/Application Support/Wardfix", State.default_folder(:macos)
    ENV["XDG_STATE_HOME"] = "relative"
    assert_equal "#{home}/.local/state/wardfix", State.default_folder(:linux)
    ENV["XDG_STATE_HOME"] = File.join(home, "xdg")
    assert_equal "#{home}/xdg/wardfix", State.default_folder(:linux)
    stub(Dir, :home) { raise ArgumentError, "couldn't find HOME" }
    assert_nil State.default_folder(:macos)
  ensure
    old&.each { |name, value| ENV[name] = value }
    ENV["WARDFIX_STATE_DIR"] = File.join(FOLDER, "default")
  end

  def test_a_product_name_cannot_leave_the_folder
    assert_nil State.new(folder, "../x", "a" * 64).folder
  end

  # --- the computer ------------------------------------------------------------------------------------------------

  def test_names_of_platforms
    { ["x64-mingw-ucrt", "x64", 64] => "windows-x64", ["mingw32", "i386", 32] => "windows-x86", ["mingw32", "aarch64", 64] => "windows-arm64",
      ["linux-gnu", "x86_64", 64] => "linux-x64", ["linux-musl", "aarch64", 64] => "linux-arm64", ["linux-gnu", "i686", 32] => "other",
      ["darwin23", "arm64", 64] => "macos-arm64", ["darwin23", "x86_64", 64] => "macos-x64", ["freebsd14", "amd64", 64] => "other" }
      .each { |given, name| assert_equal name, Device.platform(*given), given.inspect }
  end

  def test_this_computer_has_a_stable_device_id
    first = Device.raw_fingerprint
    refute_empty first
    assert_equal first, Device.raw_fingerprint
    assert_equal Encoding::BINARY, first.encoding
  end

  # The parts and their order are the same in every SDK: a program that changes its language keeps its device ID.
  def test_the_parts_on_windows
    values = { "MachineGuid" => "guid-1", "Identifier" => " Intel64 ", "ProcessorNameString" => "CPU  " }
    stub(Windows, :registry) { |_root, _path, name| values[name] }
    stub(Windows, :volume_serial) { "0000beef" }
    assert_equal ["guid:guid-1", "cpu:Identifier:Intel64", "cpu:ProcessorNameString:CPU", "vol:0000beef"], Device.windows_parts
    values.delete("Identifier")
    assert_equal ["guid:guid-1", "cpu:ProcessorNameString:CPU", "vol:0000beef"], Device.windows_parts
  end

  # Programs in use build the device ID this way; another rule would lock their customers out.
  def test_without_a_machine_guid_the_processor_is_left_out_too
    stub(Windows, :registry) { |_root, _path, name| name == "MachineGuid" ? nil : "x" }
    stub(Windows, :volume_serial) { "0000beef" }
    assert_equal ["vol:0000beef"], Device.windows_parts
  end

  def test_the_real_registry_and_drive
    skip "only on Windows" unless Internal::Files::WINDOWS

    assert_equal(%w[guid cpu cpu vol], Device.windows_parts.map { |part| part.split(":").first })
    assert_match(/\A[0-9a-f]{8}\z/, Windows.volume_serial)
    refute_empty Windows.certificates
  end

  def test_a_computer_that_nothing_identifies
    %i[windows_parts linux_parts mac_parts network_card].each { |name| stub(Device, name) { [] } }
    assert_raises(SDKError) { Device.raw_fingerprint }
  end

  def test_free_space
    free = Device.free_space(folder)
    assert_kind_of Integer, free
    assert_operator free, :>, 0
    assert_nil Device.free_space(File.join(folder, "missing", "folder"))
  end

  def test_a_tool_that_hangs_or_is_missing
    assert_equal "", Device.command_output(["/no/such/tool"], 1)
    return if Internal::Files::WINDOWS

    assert_operator took { assert_equal "", Device.command_output(%w[sleep 20], 0.3) }, :<, 5
  end

  def test_which_proxy_windows_names
    settings = { "ProxyEnable" => 1, "ProxyServer" => "http=a:80;https=b:81", "ProxyOverride" => "*.intern.example;<local>" }
    stub(Windows, :registry) { |_root, _path, name| settings[name] }
    assert_equal "b:81", Windows.proxy("license.example.com")
    assert_nil Windows.proxy("license.intern.example")
    assert_nil Windows.proxy("license")
    settings["ProxyServer"] = "proxy:8080"
    assert_equal "proxy:8080", Windows.proxy("license.example.com")
    settings["ProxyEnable"] = 0
    assert_nil Windows.proxy("license.example.com")
  end
end
