# frozen_string_literal: true

require "json"
require "openssl"
require "uri"

module Wardfix
  # Everything in here can change without notice. Programs use Wardfix::Client.
  # @api private
  module Internal
    # Something does not have the form it should have. Never leaves the SDK.
    class Malformed < StandardError; end

    # The computer's clocks. Everything that depends on the date asks here.
    module Clock
      def self.now = Time.now.to_i

      # Seconds that only ever go up, for time limits.
      def self.monotonic = Process.clock_gettime(Process::CLOCK_MONOTONIC)
    end

    # The keys and the counter of one session.
    class Session
      attr_reader :id, :k_c2s, :k_s2c, :public_key
      # Whether a sign-in came to an end in this session.
      attr_accessor :signed_in

      def initialize(id:, k_c2s:, k_s2c:, public_key:)
        @id = id
        @k_c2s = k_c2s
        @k_s2c = k_s2c
        @public_key = public_key
        @counter = 0
        @opened = Clock.monotonic
      end

      # The counter is the nonce. It grows for every request, also after an error, so that no number is used twice.
      def next_counter = @counter += 1

      def age = Clock.monotonic - @opened

      def inspect = "#<Wardfix session>"
      alias to_s inspect
    end

    # Protocol wardfix/v1 and the signed documents. Pure functions: rules and order of the checks are in sdk/SPEC.md, the test
    # vectors in sdk/conformance/vectors.json.
    #
    # All cryptography is done by OpenSSL through the "openssl" library that comes with Ruby. Two things to know about it:
    # - A signature whose second half is not below the group order is refused by OpenSSL itself.
    # - X25519 with a result of 32 zero bytes is an error in OpenSSL (PKeyError). It is checked here once more all the same.
    module Protocol
      PROTO = "wardfix/v1"
      LOCAL_HOSTS = %w[localhost 127.0.0.1 ::1].freeze

      ID = /\A[a-z2-7]{26}\z/
      VERSION = /\A[0-9A-Za-z.+-]{1,32}\z/
      PLATFORM = /\A[0-9A-Za-z._-]{1,32}\z/
      SHA256_HEX = /\A[0-9a-f]{64}\z/
      CHANNELS = %w[stable beta].freeze
      MAX_SIGNED = 4096 # bytes of a manifest or a key change
      MAX_PASS = 65_536
      MAX_KEY_CHANGES = 100
      MAX_SEQUENCE = 2_000_000_000
      MAX_SIZE = (2**53) - 1
      MAX_TIME = 2**40
      CLOCK_TOLERANCE = 300 # seconds the clock may be behind without counting as turned back

      FRAME_VERSION = "\x01".b.freeze
      ANSWER_LABEL = "\x02".b.freeze
      ZERO_SECRET = ("\x00" * 32).b.freeze

      module_function

      # Raises SDKError when the "openssl" library of this Ruby lacks something this SDK needs.
      def check_crypto!
        unless OpenSSL::PKey.respond_to?(:new_raw_public_key) && OpenSSL::KDF.respond_to?(:hkdf)
          raise SDKError, "the openssl library of this Ruby is too old: version 3.2 or later is needed"
        end

        own = OpenSSL::PKey.generate_key("X25519")
        OpenSSL::PKey.new_raw_public_key("X25519", own.raw_public_key)
        OpenSSL::PKey.new_raw_public_key("ED25519", ZERO_SECRET)
        OpenSSL::Cipher.new("chacha20-poly1305")
        nil
      rescue OpenSSL::OpenSSLError, RuntimeError
        raise SDKError, "the OpenSSL of this Ruby has no X25519, Ed25519 or ChaCha20-Poly1305", cause: nil
      end

      # --- encodings and kinds of values -------------------------------------------------------------------------

      def b64u(bytes) = [bytes].pack("m0").tr("+/", "-_").delete("=").force_encoding(Encoding::UTF_8)

      def b64u_decode(text)
        raise Malformed unless matches?(text, /\A[A-Za-z0-9_-]*\z/) && text.length % 4 != 1

        bytes = (text.tr("-_", "+/") + ("=" * (-text.length % 4))).unpack1("m0")
        raise Malformed unless b64u(bytes) == text # bits left over in the last character

        bytes
      rescue ArgumentError
        raise Malformed, cause: nil
      end

      def hex(bytes) = bytes.unpack1("H*")

      def lp(data) = [data.bytesize].pack("N") + data.b

      def u64(number) = [number].pack("Q>")

      def sha256(*parts)
        digest = OpenSSL::Digest.new("SHA256")
        parts.each { |part| digest << part }
        digest.digest
      end

      # The JSON object in these bytes. The text of a JSON error contains a part of the input, so it never leaves this method.
      def json_object(bytes)
        text = bytes.dup.force_encoding(Encoding::UTF_8)
        raise Malformed unless text.valid_encoding?

        # Of two fields with the same name the last one counts, as in the other SDKs. Libraries before 2.13 do not know the
        # option and ignore it; from 3.0 on two such fields would be an error without it.
        data = JSON.parse(text, max_nesting: 100, allow_nan: false, allow_duplicate_key: true)
        raise Malformed unless data.is_a?(Hash)

        data
      rescue JSON::JSONError, EncodingError, ArgumentError, TypeError
        raise Malformed, cause: nil
      end

      # Some versions of the JSON library turn half a surrogate pair into bytes that are not UTF-8.
      def text?(value) = value.is_a?(String) && value.valid_encoding?

      def matches?(value, pattern) = text?(value) && pattern.match?(value)

      # `true`, "5" and 5.0 are not whole numbers.
      def int?(value, low, high) = value.is_a?(Integer) && value.between?(low, high)

      # Text to show: no control or reversing characters, whatever the server sends.
      def plain(value)
        return "" unless value.is_a?(String)

        value.scrub("").gsub(/[\u0000-\u0008\u000b-\u001f\u007f-\u009f\u061c\u200e\u200f\u2028-\u202e\u2066-\u2069]/, "")
      end

      # --- sessions ----------------------------------------------------------------------------------------------

      def compute_hwid(app_id, raw_fingerprint) = sha256(lp("#{PROTO}/hwid"), lp(app_id), lp(raw_fingerprint))

      def transcript_hash(owner_id, app_id, version, hwid, client_pub, client_nonce, server_pub, server_nonce, session_id)
        parts = ["#{PROTO}/init", owner_id, app_id, version, hwid, client_pub, client_nonce, server_pub, server_nonce, session_id]
        sha256(*parts.map { |part| lp(part) })
      end

      # [k_c2s, k_s2c]
      def derive_keys(shared, client_nonce, server_nonce, transcript)
        okm = OpenSSL::KDF.hkdf(shared, salt: client_nonce + server_nonce, info: "#{PROTO}/keys".b + transcript, length: 64,
                                        hash: "SHA256")
        [okm.byteslice(0, 32), okm.byteslice(32, 32)]
      end

      def nonce(counter) = "\x00\x00\x00\x00".b + u64(counter)

      def encode_request(k_c2s, session_id, counter, plaintext)
        head = FRAME_VERSION + session_id + u64(counter)
        cipher = OpenSSL::Cipher.new("chacha20-poly1305")
        cipher.encrypt
        cipher.key = k_c2s
        cipher.iv = nonce(counter)
        cipher.auth_data = head
        sealed = cipher.update(plaintext) + cipher.final
        head + sealed + cipher.auth_tag(16)
      end

      # Checks counter and signature, then decrypts. IntegrityError for every failure.
      def decode_response(frame, k_s2c, public_key, session_id, counter)
        unless frame.bytesize >= 1 + 8 + 16 + 64 && frame.getbyte(0) == 1
          raise IntegrityError, "malformed response frame"
        end

        number = frame.byteslice(1, 8)
        raise IntegrityError, "response counter mismatch" unless number.unpack1("Q>") == counter

        sealed = frame.byteslice(9, frame.bytesize - 9 - 64)
        signature = frame.byteslice(-64, 64)
        unless verified?(public_key, signature, lp("#{PROTO}/rpc-resp") + session_id + number + sealed)
          raise IntegrityError, "invalid response signature"
        end

        open_sealed(k_s2c, nonce(counter), sealed, ANSWER_LABEL + session_id + number)
      end

      def open_sealed(key, nonce, sealed, label)
        content = sealed.byteslice(0, sealed.bytesize - 16)
        cipher = OpenSSL::Cipher.new("chacha20-poly1305")
        cipher.decrypt
        cipher.key = key
        cipher.iv = nonce
        cipher.auth_tag = sealed.byteslice(-16, 16)
        cipher.auth_data = label
        plain = content.empty? ? "".b : cipher.update(content)
        plain + cipher.final # `final` compares the tag; nothing is handed out before
      rescue OpenSSL::Cipher::CipherError
        raise IntegrityError, "response decryption failed", cause: nil
      end

      def verified?(public_key, signature, message)
        OpenSSL::PKey.new_raw_public_key("ED25519", public_key).verify(nil, signature, message) == true
      rescue OpenSSL::PKey::PKeyError
        false
      end

      # [session, body] for a handshake answer, or [nil, body] for a refusal the server signed.
      #
      # The body is read only after its signature was checked. IntegrityError for everything that is not genuine.
      def finish_handshake(content, public_keys:, owner_id:, app_id:, version:, hwid:, private_key:, client_nonce:)
        kid, body, signature = handshake_envelope(content)
        public_key = kid.is_a?(String) ? public_keys[kid] : nil
        raise IntegrityError, "init response signed with an unknown key" if public_key.nil?

        unless verified?(public_key, signature, lp("#{PROTO}/init-resp") + lp(client_nonce) + lp(body))
          raise IntegrityError, "invalid init signature"
        end

        data = handshake_body(body)
        return [nil, data] unless data["ok"] == true

        session_id, server_pub, server_nonce = handshake_values(data)
        shared = shared_secret(private_key, server_pub)
        transcript = transcript_hash(owner_id, app_id, version, hwid, private_key.raw_public_key, client_nonce, server_pub,
                                     server_nonce, session_id)
        k_c2s, k_s2c = derive_keys(shared, client_nonce, server_nonce, transcript)
        [Session.new(id: session_id, k_c2s: k_c2s, k_s2c: k_s2c, public_key: public_key), data]
      end

      def handshake_envelope(content)
        envelope = json_object(content)
        body = b64u_decode(envelope["body"])
        signature = b64u_decode(envelope["sig"])
        raise Malformed unless int?(envelope["v"], 1, 1)

        [envelope["kid"], body, signature]
      rescue Malformed
        raise IntegrityError, "malformed init response", cause: nil
      end

      def handshake_body(body)
        json_object(body)
      rescue Malformed
        raise IntegrityError, "malformed init body", cause: nil
      end

      def handshake_values(data)
        values = %w[session_id server_pub server_nonce].map { |name| b64u_decode(data[name]) }
        raise Malformed unless values.all? { |value| value.bytesize == 32 } && data["app"].is_a?(Hash)

        values
      rescue Malformed
        raise IntegrityError, "malformed init body", cause: nil
      end

      def shared_secret(private_key, server_pub)
        shared = private_key.derive(OpenSSL::PKey.new_raw_public_key("X25519", server_pub))
        if shared.bytesize != 32 || OpenSSL.fixed_length_secure_compare(shared, ZERO_SECRET)
          raise IntegrityError, "invalid server key"
        end

        shared
      rescue OpenSSL::PKey::PKeyError
        raise IntegrityError, "invalid server key", cause: nil
      end

      # --- signed documents --------------------------------------------------------------------------------------

      # The bytes an Ed25519 key signs outside a session: a purpose label, then the exact document.
      def signed_message(kind, body) = lp("#{PROTO}/#{kind}") + lp(body)

      def key_id(public_key) = b64u(sha256(public_key))[0, 16]

      # [document, signature], both as bytes
      def signed_pair(body, signature, limit)
        document = b64u_decode(body)
        bytes = b64u_decode(signature)
        raise Malformed unless document.bytesize.between?(1, limit) && bytes.bytesize == 64

        [document, bytes]
      end

      def refuse(code) = raise(UpdateError.new(code), cause: nil)

      # Characters that are not allowed in a file name on some system, or that hide what the name really is.
      BAD_IN_NAME = %r{[/\\:*?"<>|\u0000-\u001f\u007f-\u009f\u00ad\u061c\u200b-\u200f\u2028-\u202e\u2060-\u206f\ufeff]}
      DEVICE_NAME = /\A(?:con|prn|aux|nul|com[0-9]|lpt[0-9])(?:\..*)?\z/im
      private_constant :BAD_IN_NAME, :DEVICE_NAME

      # A plain name: no folder, no drive, no invisible or reversing character, nothing Windows reserves.
      def safe_file_name?(name)
        text?(name) && name.bytesize.between?(1, 255) && !BAD_IN_NAME.match?(name) &&
          !name.start_with?(" ", ".") && !name.end_with?(" ", ".") && !DEVICE_NAME.match?(name)
      end

      # The numbers before the first "-" or "+". A part that does not start with a digit counts as 0.
      def version_numbers(version)
        numbers = version[/\A[^-+]*/].split(".").map { |part| part[/\A[0-9]*/].to_i }
        numbers.pop while numbers.last == 0
        numbers
      end

      def version_older?(first, second) = (version_numbers(first) <=> version_numbers(second)).negative?

      # The newer of two versions; "" stands for none.
      def newer_version(first, second)
        return second.to_s if first.to_s.empty?
        return first if second.to_s.empty?

        version_older?(first, second) ? second : first
      end

      # Neither the number nor the version installed ever goes down (SPEC section 10 rule 12, section 13).
      def mark_installed(data, sequence, version)
        data["installed_sequence"] = [sequence, data["installed_sequence"] || 0].max
        data["installed_version"] = newer_version(data["installed_version"] || "", version) if matches?(version, VERSION)
      end

      MANIFEST_RULES = {
        "type" => ->(v) { v == "wardfix/release/v1" },
        "app_id" => ->(v) { text?(v) },
        "key_id" => ->(v) { text?(v) },
        "version" => ->(v) { matches?(v, VERSION) },
        "sequence" => ->(v) { int?(v, 1, MAX_SEQUENCE) },
        "channel" => ->(v) { CHANNELS.include?(v) },
        "platform" => ->(v) { text?(v) },
        "file_name" => ->(v) { v.is_a?(String) }, # safe_file_name? looks at the rest and has an error of its own
        "size" => ->(v) { int?(v, 1, MAX_SIZE) },
        "sha256" => ->(v) { matches?(v, SHA256_HEX) },
        "security" => ->(v) { [true, false].include?(v) },
        "created_at" => ->(v) { int?(v, 1, MAX_TIME) },
        "expires_at" => ->(v) { int?(v, 1, MAX_TIME) }
      }.freeze
      private_constant :MANIFEST_RULES

      # [the release key that counts now, the statements that lead to it], starting from the key built into the program.
      #
      # Only the last key counts: a key is often changed because somebody else may have the old one.
      def follow_key_changes(app_id, built_in, changes)
        refuse("BAD_KEY_CHANGE") unless changes.is_a?(Array) && changes.length <= MAX_KEY_CHANGES
        current = built_in
        seen = [built_in]
        used = []
        changes.each do |change|
          new_key = next_key(app_id, current, change)
          next if new_key.nil? # a change from before this program was built, or of a key it never had

          refuse("BAD_KEY_CHANGE") if seen.include?(new_key)
          current = new_key
          seen << new_key
          used << { "statement" => change["statement"], "signature" => change["signature"] }
        end
        [current, used]
      end

      # The key this statement names, or nil when it is not about the current key.
      def next_key(app_id, current, change)
        raise Malformed unless change.is_a?(Hash)

        document, signature = signed_pair(change["statement"], change["signature"], MAX_SIGNED)
        data = json_object(document)
        return nil unless data["old_key_id"] == key_id(current)

        new_key = b64u_decode(data["new_public_key"])
        genuine = verified?(current, signature, signed_message("release-key", document)) &&
                  data["type"] == "wardfix/release-key/v1" && data["app_id"] == app_id &&
                  new_key.bytesize == 32 && data["new_key_id"] == key_id(new_key)
        raise Malformed unless genuine

        new_key
      rescue Malformed
        refuse("BAD_KEY_CHANGE")
      end

      # [the key that counts now, the statements to keep]. `known` were kept earlier and go first: once a program followed a
      # change, no answer can lead it back to the old key.
      def current_release_key(app_id, built_in, known, received)
        refuse("NO_RELEASE_KEY") if built_in.empty?
        begin
          current, = follow_key_changes(app_id, built_in, known)
        rescue UpdateError
          current = built_in # the file on the disk was damaged; the server sends the statements again
          known = []
        end
        current, new = follow_key_changes(app_id, current, received)
        [current, (known + new).last(MAX_KEY_CHANGES)]
      end

      # ["update" or "current", manifest] for the `release` part of an answer; UpdateError for everything else.
      def check_release(offer, release_key:, app_id:, platform:, channel:, version:, highest_installed:, now:, installed_version: "")
        refuse("BAD_RELEASE") unless offer.is_a?(Hash)
        begin
          document, signature = signed_pair(offer["manifest"], offer["signature"], MAX_SIGNED)
        rescue Malformed
          refuse("BAD_RELEASE")
        end
        refuse("WRONG_KEY") unless offer["key_id"] == key_id(release_key)
        refuse("BAD_SIGNATURE") unless verified?(release_key, signature, signed_message("release", document))
        manifest = read_manifest(document)
        refuse("WRONG_KEY") unless manifest["key_id"] == key_id(release_key)
        refuse("WRONG_PRODUCT") unless manifest["app_id"] == app_id
        refuse("WRONG_PLATFORM") unless [platform, "any"].include?(manifest["platform"])
        refuse("WRONG_CHANNEL") if manifest["channel"] == "beta" && channel != "beta"
        refuse("WRONG_VERSION") unless manifest["version"] == offer["version"]
        refuse("BAD_FILE_NAME") unless safe_file_name?(manifest["file_name"])
        # Also when this version is installed already: an old answer may be hiding a newer release.
        refuse("EXPIRED_MANIFEST") unless manifest["expires_at"] > now
        return ["current", manifest] if manifest["version"] == version

        # The version decides, against this program and against the newest version this computer ever installed (an old
        # program put back must not be led to an old release). The signed number decides only between equally old versions:
        # otherwise one release with a number far too high, which a server in the wrong hands can have signed, would make
        # every later release "older" for good. Without an installed number there is nothing to compare with: an equally old
        # version (1.2.0-rc1 or an older build of 1.2.0 for a program 1.2.0) may be older, so it is not an update.
        floor = installed_version.to_s.empty? || !version_older?(version, installed_version) ? version : installed_version
        if version_older?(manifest["version"], floor) ||
           (!version_older?(floor, manifest["version"]) && (highest_installed < 1 || manifest["sequence"] < highest_installed))
          refuse("OLDER_VERSION")
        end
        ["update", manifest]
      end

      def read_manifest(document)
        manifest = json_object(document)
        raise Malformed unless MANIFEST_RULES.all? { |name, rule| manifest.key?(name) && rule.call(manifest[name]) }

        manifest
      rescue Malformed
        refuse("BAD_RELEASE")
      end

      # [full address, is it on the license server] for the `url` of a download. UpdateError when it is not allowed.
      def download_address(server_url, url)
        return [server_url + url, true] if matches?(url, %r{\A/api/v1/download/[A-Za-z0-9._-]{1,300}\z})

        [external_address(server_url, url), false]
      end

      # https:// anywhere. http:// only on this computer, and only while the license server is on this computer too.
      def external_address(server_url, url)
        refuse("BAD_LINK") unless matches?(url, /\A[!-~]{1,4096}\z/) && !url.include?("\\")
        address = URI.parse(url)
        server = URI.parse(server_url)
        local = [address, server].all? { |uri| uri.scheme == "http" && local?(uri.hostname) }
        allowed = (address.scheme == "https" || local) && !address.hostname.to_s.empty? &&
                  !url[%r{\A[^/?#]*//[^/?#]*}].to_s.include?("@") && address.port.to_i.between?(1, 65_535)
        refuse("BAD_LINK") unless allowed
        url
      rescue URI::Error
        refuse("BAD_LINK")
      end

      def local?(host) = LOCAL_HOSTS.include?(host.to_s.downcase)

      # --- offline passes ----------------------------------------------------------------------------------------

      # ["valid", document] for a genuine offline pass of this product and device, otherwise [reason, nil]. No dates yet.
      def open_pass(answer, public_keys:, app_id:, hwid:)
        return ["no_pass", nil] unless answer.is_a?(Hash)

        document, signature = signed_pair(answer["pass"], answer["sig"], MAX_PASS)
        kid = answer["kid"]
        return ["unknown_key", nil] unless kid.is_a?(String) && public_keys.key?(kid)
        return ["bad_signature", nil] unless verified?(public_keys[kid], signature, signed_message("offline", document))

        data = json_object(document)
        return ["malformed", nil] unless sound_pass?(data)
        return ["wrong_product", nil] unless data["app_id"] == app_id
        return ["wrong_device", nil] unless data["hwid"] == hwid

        ["valid", data]
      rescue Malformed
        ["malformed", nil]
      end

      def sound_pass?(data)
        data["type"] == "wardfix/offline/v1" && %w[app_id hwid user].all? { |name| text?(data[name]) } &&
          %w[issued_at valid_until].all? { |name| int?(data[name], 1, MAX_TIME) } &&
          data["tiers"].is_a?(Array) && data["tiers"].all? { |tier| sound_tier?(tier) }
      end

      def sound_tier?(tier)
        tier.is_a?(Hash) && text?(tier["name"]) && int?(tier["level"], -(2**31), (2**31) - 1) &&
          tier.key?("expires_at") && (tier["expires_at"].nil? || int?(tier["expires_at"], 0, MAX_TIME))
      end

      # [reason, access level] of an opened pass at this moment. Unless it is "valid" the level is 0.
      def judge_pass(document, now, latest_seen)
        return ["clock_turned_back", 0] if now < [document["issued_at"], latest_seen || 0].max - CLOCK_TOLERANCE
        return ["expired", 0] if now >= document["valid_until"]

        levels = document["tiers"].filter_map { |tier| tier["level"] if tier["expires_at"].nil? || tier["expires_at"] > now }
        ["valid", levels.max || 0]
      end
    end
  end
end
