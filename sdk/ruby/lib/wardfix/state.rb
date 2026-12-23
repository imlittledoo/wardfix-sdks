# frozen_string_literal: true

require "fileutils"
require "json"
require "securerandom"
require_relative "device"

module Wardfix
  module Internal
    # One small JSON file per product, user and computer: `<folder>/<app_id>/state.json`. All SDKs share its form.
    #
    # A problem with the disk never stops the program: then the values live in memory until it ends, and `error` says why.
    class State
      FORMAT = "wardfix/state/v1"
      MAX_BYTES = 1_048_576

      # Name of the last problem with the disk, or "".
      attr_reader :error
      # The folder of this product, or nil when everything stays in memory.
      attr_reader :folder

      # The usual place of each system for data that belongs to one user on one computer; nil when there is none.
      def self.default_folder(system = Device.system)
        override = ENV.fetch("WARDFIX_STATE_DIR", "").strip
        return override unless override.empty?

        home = home_folder
        case system
        when :windows
          base = ENV.fetch("LOCALAPPDATA", "")
          base = File.join(home, "AppData", "Local") if base.empty? && home
          File.absolute_path?(base) ? File.join(base, "Wardfix") : nil
        when :macos
          home && File.join(home, "Library", "Application Support", "Wardfix")
        else
          base = ENV.fetch("XDG_STATE_HOME", "")
          base = home && File.join(home, ".local", "state") unless File.absolute_path?(base)
          base && File.join(base, "wardfix")
        end
      end

      def self.home_folder
        home = Dir.home
        File.absolute_path?(home) ? home : nil
      rescue ArgumentError
        nil
      end
      private_class_method :home_folder

      def initialize(folder, app_id, hwid)
        @folder = File.join(folder, app_id) if folder && app_id.match?(/\A[A-Za-z0-9_-]{1,64}\z/)
        @app_id = app_id
        @hwid = hwid
        @error = ""
        @mutex = Mutex.new
        @data = read || {}
      end

      # One field as it was at the last reading or writing.
      def [](name) = @data[name]

      def path = @folder && File.join(@folder, "state.json")

      # Reads again, lets the block edit, writes: a second copy of the program may have written in the meantime.
      # The block can run twice, on a fresh copy each time.
      def change(&edit)
        @mutex.synchronize { @data = change_on_disk(@data, &edit) || edited(@data, &edit) }
        nil
      end

      # The lock may have been held by a thread that does not exist in the copy.
      def after_fork = @mutex = Mutex.new

      def inspect = "#<Wardfix state error=#{@error.inspect}>"
      alias to_s inspect

      private

      def edited(data)
        copy = data.dup
        yield copy
        copy
      end

      # The new content, or nil when the disk did not take it.
      def change_on_disk(memory, &edit)
        return nil if @folder.nil?

        FileUtils.mkdir_p(@folder, mode: 0o700)
        data = Files.with_lock(File.join(@folder, "state.lock"), 2) do
          disk = read
          start = (disk || memory).dup
          highest = [memory["installed_sequence"] || 0, start["installed_sequence"] || 0].max
          start["installed_sequence"] = highest if highest.positive? # never goes down
          newest = Protocol.newer_version(memory["installed_version"] || "", start["installed_version"] || "")
          start["installed_version"] = newest unless newest.empty? # neither does this
          content = edited(start, &edit)
          write(content) unless content == disk
          content
        end
        @error = ""
        data
      rescue SystemCallError, IOError, JSON::JSONError => e
        @error = e.class.name
        nil
      end

      # What the file holds, or nil when there is none or it is of no use.
      def read
        return nil if @folder.nil?

        bytes = Files.patiently { File.open(path, "rb") { |file| file.read(MAX_BYTES + 1) } } || ""
        bytes.bytesize <= MAX_BYTES ? clean(Protocol.json_object(bytes)) : nil
      rescue Errno::ENOENT, Malformed
        nil
      rescue SystemCallError, IOError => e
        @error = e.class.name
        nil
      end

      # Complete or not at all: a new file under another name, flushed to the disk, then put in place.
      def write(data)
        text = JSON.generate({ "format" => FORMAT, "app_id" => @app_id, "hwid" => @hwid }.merge(data))
        part = "#{path}.#{Process.pid}-#{SecureRandom.hex(4)}.tmp"
        begin
          File.open(part, File::WRONLY | File::CREAT | File::EXCL | File::BINARY, 0o600) do |file|
            file.write(text)
            file.flush
            file.fsync
          end
          Files.patiently { File.rename(part, path) }
          done = true
        ensure
          Files.delete(part) unless done
        end
      end

      # Only what has the right shape. The file belongs to the user, so it can contain anything.
      def clean(raw)
        return nil unless raw["format"] == FORMAT && raw["app_id"] == @app_id

        changes = clean_changes(raw["key_changes"])
        out = changes ? { "key_changes" => changes } : {}
        return out unless raw["hwid"] == @hwid # copied from another computer: only what proves itself is of use here

        out.merge(clean_texts(raw), clean_update(raw["update"]), clean_numbers(raw))
      end

      def clean_changes(changes)
        return nil unless changes.is_a?(Array) && changes.length.between?(1, Protocol::MAX_KEY_CHANGES)

        kept = changes.map { |change| State.strings(change, %w[statement signature], 6000) }
        kept.all? ? kept : nil
      end

      def clean_texts(raw)
        { "installation" => [%w[id token], 120], "offline_pass" => [%w[pass sig kid], 100_000],
          "report" => [%w[release_id state detail], 200] }
          .filter_map { |name, (fields, limit)| (value = State.strings(raw[name], fields, limit)) && [name, value] }.to_h
      end

      def clean_update(update)
        value = State.strings(update, %w[release_id version], 64)
        return {} unless value && Protocol.int?(update["sequence"], 1, Protocol::MAX_SEQUENCE)

        { "update" => value.merge("sequence" => update["sequence"]) }
      end

      def clean_numbers(raw)
        { "latest_seen" => Protocol::MAX_TIME, "installed_sequence" => Protocol::MAX_SEQUENCE }
          .filter_map { |name, highest| [name, raw[name]] if Protocol.int?(raw[name], 1, highest) }.to_h
          .merge(Protocol.matches?(raw["installed_version"], Protocol::VERSION) ? { "installed_version" => raw["installed_version"] } : {})
      end

      # A Hash with exactly these fields if all of them are text of at most `limit` characters, otherwise nil.
      def self.strings(value, names, limit)
        return nil unless value.is_a?(Hash)
        return nil unless names.all? { |name| Protocol.text?(value[name]) && value[name].length <= limit }

        value.slice(*names)
      end
    end
  end
end
