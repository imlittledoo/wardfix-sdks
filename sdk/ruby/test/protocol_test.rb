# frozen_string_literal: true

require_relative "helper"
require_relative "../conformance_driver"

# The pure functions: vectors, and what the vectors do not cover.
class ProtocolTest < Minitest::Test
  VECTORS = ENV.fetch("WARDFIX_VECTORS", File.expand_path("../../conformance/vectors.json", __dir__))

  def test_every_vector
    skip "vectors.json is not here (it belongs to the conformance kit)" unless File.file?(VECTORS)

    groups = JSON.parse(File.read(VECTORS, encoding: "UTF-8"))["groups"]
    assert_equal Vectors::GROUPS.sort, groups.keys.sort
    groups.each do |group, cases|
      cases.each { |entry| assert_equal entry["expect"], JSON.parse(JSON.generate(Vectors.run(group, entry["in"]))), entry["id"] }
    end
  end

  # Without the vectors at hand these two must still hold: libraries differ exactly here.
  def test_a_signature_with_a_second_half_above_the_group_order_is_refused
    order = (2**252) + 27_742_317_777_372_353_535_851_937_790_883_648_493
    key = OpenSSL::PKey.generate_key("ED25519")
    good = key.sign(nil, "text")
    second = good.byteslice(32, 32).reverse.unpack1("H*").to_i(16) + order
    stretched = good.byteslice(0, 32) + [second.to_s(16).rjust(64, "0")].pack("H*").reverse

    assert P.verified?(key.raw_public_key, good, "text")
    refute P.verified?(key.raw_public_key, stretched, "text")
    refute P.verified?(key.raw_public_key, good.byteslice(0, 63), "text")
    refute P.verified?(key.raw_public_key, "", "text")
  end

  def test_a_server_key_that_gives_a_secret_of_zeros_is_refused
    mine = OpenSSL::PKey.generate_key("X25519")
    ["\0" * 32, "\x01#{"\0" * 31}"].each do |bad|
      assert_raises(Wardfix::IntegrityError) { P.shared_secret(mine, bad.b) }
    end
  end

  # The check in the SDK itself, in case a library one day returns the zeros instead of an error.
  def test_zeros_are_refused_also_when_the_library_returns_them
    careless = Object.new
    def careless.derive(_other) = ("\0" * 32).b
    other = OpenSSL::PKey.generate_key("X25519").raw_public_key
    assert_raises(Wardfix::IntegrityError) { P.shared_secret(careless, other) }
  end

  def test_json_from_outside
    object = ->(text) { P.json_object(text) }
    assert_equal({ "a" => 2 }, object.call('{"a":1,"a":2}'), "the last of two equal names counts, in every version of the library")
    assert_equal({ "json_class" => "String", "raw" => [65] }, object.call('{"json_class":"String","raw":[65]}'), "never makes objects")
    ["", "[]", "7", "null", '{"a":NaN}', '{"a":Infinity}', '{"a":1} x', "{\"a\":\"\xFF\"}", ("[" * 200_000), '{"a":' * 5000].each do |bad|
      assert_raises(Wardfix::Internal::Malformed) { object.call(bad.b) }
    end
  end

  def test_an_error_about_json_does_not_repeat_the_input
    error = assert_raises(Wardfix::Internal::Malformed) { P.json_object('{"token":secret}') }
    assert_nil error.cause
    refute_includes error.full_message(highlight: false), "secret"
  end

  def test_whole_numbers_are_whole_numbers
    assert P.int?(5, 1, 9)
    [true, "5", 5.0, nil, 0, 10].each { |bad| refute P.int?(bad, 1, 9) }
  end

  def test_text_that_is_not_unicode
    refute P.safe_file_name?("setup\xFF.exe")
    refute P.safe_file_name?("setup\xED\xA0\x80.exe") # half a surrogate pair
    assert_raises(Wardfix::Internal::Malformed) { P.b64u_decode("AA\xFF") }
    assert_equal "ab", P.plain("a\xFFb")
    assert_equal "a\tb\nc", P.plain("a\tb\nc\u0007\u202e")
  end

  def test_a_damaged_list_of_key_changes_on_the_disk_is_left_out
    key = OpenSSL::PKey.generate_key("ED25519").raw_public_key
    current, keep = P.current_release_key(APP_ID, key, [{ "statement" => "AAAA", "signature" => "AAAA" }], [])
    assert_equal [key, []], [current, keep]
  end

  def test_a_session_does_not_show_its_keys
    session = Wardfix::Internal::Session.new(id: "i", k_c2s: "key-one", k_s2c: "key-two", public_key: "p")
    refute_match(/key-/, "#{session} #{session.inspect}")
    assert_equal [1, 2], [session.next_counter, session.next_counter]
  end
end
