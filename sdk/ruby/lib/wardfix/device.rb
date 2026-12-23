# frozen_string_literal: true

require "rbconfig"
require_relative "files"
require_relative "windows"

module Wardfix
  module Internal
    # What the SDK has to know about this computer.
    module Device
      LINUX_IDS = %w[/etc/machine-id /var/lib/dbus/machine-id /sys/class/dmi/id/product_uuid].freeze
      PROCESSOR = 'HARDWARE\DESCRIPTION\System\CentralProcessor\0'

      module_function

      # :windows, :macos, :linux or :other
      def system(host_os = RbConfig::CONFIG["host_os"])
        case host_os
        when /mswin|mingw/ then :windows
        when /darwin/ then :macos
        when /linux/ then :linux
        else :other
        end
      end

      # The system this process runs as. A 32-bit Ruby on 64-bit Windows is "windows-x86": that is the file it needs.
      def platform(host_os = RbConfig::CONFIG["host_os"], host_cpu = RbConfig::CONFIG["host_cpu"], bits = pointer_bits)
        kind = case host_cpu
               when /\A(?:x86_64|x64|amd64)\z/i then "x64"
               when /\A(?:aarch64|arm64)\z/i then "arm64"
               when /\A(?:i[3-6]86|x86)\z/i then "x86"
               end
        name = "#{system(host_os)}-#{kind}"
        known = %w[windows-x64 windows-arm64 linux-x64 linux-arm64 macos-x64 macos-arm64]
        return name if (bits == 64 && known.include?(name)) || name == "windows-x86"

        "other"
      end

      def pointer_bits = [nil].pack("p").bytesize * 8

      # The parts every SDK joins in the same way, so that a program can change its language and keep its device ID.
      def raw_fingerprint
        parts = case system
                when :windows then windows_parts
                when :macos then mac_parts
                else linux_parts
                end
        parts = network_card if parts.empty?
        if parts.empty?
          raise SDKError, "nothing on this computer identifies it; pass a fingerprint of your own with `fingerprint:`" \
                          "#{' (or is the gem "fiddle" missing in the Gemfile?)' if system == :windows}"
        end

        parts.join("|").b
      end

      # Without a MachineGuid the processor is left out too. Programs in use build the device ID this way; another rule would lock
      # their customers out.
      def windows_parts
        parts = []
        guid = Windows.registry(:HKEY_LOCAL_MACHINE, 'SOFTWARE\Microsoft\Cryptography', "MachineGuid")
        if guid
          parts << "guid:#{guid}"
          %w[Identifier ProcessorNameString].each do |name|
            value = Windows.registry(:HKEY_LOCAL_MACHINE, PROCESSOR, name)
            parts << "cpu:#{name}:#{value.to_s.strip}" if value
          end
        end
        serial = Windows.volume_serial
        parts << "vol:#{serial}" if serial
        parts
      end

      def linux_parts = LINUX_IDS.filter_map { |path| (value = first_line(path)) && "#{path}:#{value}" }

      def mac_parts
        line = command_output(["/usr/sbin/ioreg", "-rd1", "-c", "IOPlatformExpertDevice"], 5).lines.grep(/IOPlatformUUID/).first
        value = line.to_s.split("=", 2)[1].to_s.strip.delete_prefix('"').delete_suffix('"')
        value.empty? ? [] : ["mac:#{value}"]
      end

      # MAC address of a network card, where Linux shows it. The names are sorted, so it is the same one every time.
      def network_card
        addresses = Dir.glob("/sys/class/net/*/address").sort.filter_map { |path| first_line(path) }
        address = addresses.map { |text| text.downcase.delete(":") }.find { |text| text.match?(/\A(?!0{12})[0-9a-f]{12}\z/) }
        address ? ["node:#{address}"] : []
      end

      # The trimmed ASCII text of a small file, or nil.
      def first_line(path)
        text = File.binread(path, 4096).to_s.gsub(/[^\x00-\x7f]/n, "").strip
        text.empty? ? nil : text
      rescue SystemCallError, IOError
        nil
      end

      # Bytes this user can still write in the folder, or nil when the system does not say.
      def free_space(folder)
        return Windows.free_space(folder) if system == :windows

        # Ruby has no function for this. POSIX fixes the form of this output: blocks, used, available, percent.
        numbers = command_output(["df", "-Pk", folder], 5).lines.last.to_s.match(/\s\d+\s+\d+\s+(-?\d+)\s+\d+%/)
        numbers && (numbers[1].to_i * 1024)
      end

      # What a small tool of the system prints, or "" when it is missing or takes too long. No shell is involved.
      def command_output(command, seconds)
        give_up = Clock.monotonic + seconds
        IO.popen(command, "rb", err: File::NULL) do |pipe|
          text = "".b
          loop do
            unless pipe.wait_readable([give_up - Clock.monotonic, 0].max)
              Process.kill(:KILL, pipe.pid)
              return ""
            end
            block = pipe.read_nonblock(65_536, exception: false)
            return text if block.nil?

            text << block if block.is_a?(String)
            return "" if text.bytesize > 1_048_576
          end
        end
      rescue SystemCallError, IOError
        ""
      end

      # SHA-256 of the program file, or nil when there is none (irb, ruby -e, a changed process title).
      def program_hash
        path = $PROGRAM_NAME
        File.file?(path) ? Files.digest(path)[1] : nil
      rescue SystemCallError, IOError, ArgumentError # a title can contain a zero byte
        nil
      end
    end
  end
end
