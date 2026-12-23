# frozen_string_literal: true

module Wardfix
  module Internal
    # What only Windows has. Every method answers with nothing when Windows says no; none of them raises.
    # "win32/registry" and "fiddle" come with Ruby for Windows (with Bundler on Ruby 4.0 and later, "fiddle" has to be in the Gemfile).
    module Windows
      KEY_WOW64_64KEY = 0x0100
      CRYPT_E_NOT_FOUND = 0x80092004
      SERVER_AUTHENTICATION = "1.3.6.1.5.5.7.3.1"

      module_function

      # One value of the registry in the 64-bit view, or nil.
      def registry(root, path, name)
        require "win32/registry"
        value = Win32::Registry.const_get(root).open(path, Win32::Registry::KEY_READ | KEY_WOW64_64KEY) { |key| key[name] }
        value.is_a?(String) ? value[/\A[^\0]*/] : value # text ends at the first zero, as everywhere in Windows
      rescue StandardError, LoadError
        nil
      end

      # Serial number of the system drive as 8 hex digits, or nil.
      def volume_serial
        call = function("kernel32.dll", "int GetVolumeInformationW(void *, void *, long, void *, void *, void *, void *, long)")
        serial = "\0".b * 4
        done = call.call(wide("#{ENV.fetch('SystemDrive', 'C:')}\\"), nil, 0, serial, nil, nil, nil, 0)
        done.zero? ? nil : format("%08x", serial.unpack1("V"))
      rescue StandardError, LoadError
        nil
      end

      # Bytes this user can still write in the folder, or nil.
      def free_space(folder)
        call = function("kernel32.dll", "int GetDiskFreeSpaceExW(void *, void *, void *, void *)")
        free = "\0".b * 8
        call.call(wide(folder), free, nil, nil).zero? ? nil : free.unpack1("Q<")
      rescue StandardError, LoadError
        nil
      end

      # The proxy set for this user, as text "host:port" or an address, or nil. An automatic configuration script is not read.
      def proxy(host)
        path = 'Software\Microsoft\Windows\CurrentVersion\Internet Settings'
        return nil unless registry(:HKEY_CURRENT_USER, path, "ProxyEnable") == 1

        around = registry(:HKEY_CURRENT_USER, path, "ProxyOverride").to_s.split(";").map(&:strip)
        return nil if around.include?("<local>") && !host.include?(".")
        return nil if around.any? { |pattern| File.fnmatch?(pattern, host, File::FNM_CASEFOLD) }

        choose_proxy(registry(:HKEY_CURRENT_USER, path, "ProxyServer").to_s)
      end

      # "proxy:8080" is for everything, "http=a:80;https=b:81" names one for each protocol. Ours is always https.
      def choose_proxy(text)
        return text.strip.empty? ? nil : text.strip unless text.include?("=")

        text.split(";").map { |part| part.strip.split("=", 2) }.to_h { |name, server| [name.to_s.downcase, server] }["https"]
      end

      # The certificates Windows trusts for servers, which include those of a company's own network (DER).
      def certificates
        api = {
          open: function("crypt32.dll", "void *CertOpenSystemStoreW(void *, void *)"),
          each: function("crypt32.dll", "void *CertEnumCertificatesInStore(void *, void *)"),
          usage: function("crypt32.dll", "int CertGetEnhancedKeyUsage(void *, long, void *, void *)"),
          close: function("crypt32.dll", "int CertCloseStore(void *, long)")
        }
        %w[ROOT CA].flat_map { |name| certificates_in(api, name) }
      rescue StandardError, LoadError
        []
      end

      def certificates_in(api, name)
        found = []
        store = api[:open].call(nil, wide(name))
        return found if store.null?

        begin
          context = nil
          # Each call gives the previous context back to Windows.
          until (context = api[:each].call(store, context)).null?
            found << certificate(context) if for_servers?(api, context)
          end
        ensure
          api[:close].call(store, 0)
        end
        found
      end

      # CERT_CONTEXT: a DWORD (padded), a pointer to the encoded certificate, its length as a DWORD.
      def certificate(context)
        word = Fiddle::SIZEOF_VOIDP
        address = context[word, word].unpack1("J")
        length = context[2 * word, 4].unpack1("V")
        Fiddle::Pointer.new(address)[0, length]
      end

      # An administrator, or Microsoft, can limit what a certificate may be used for.
      def for_servers?(api, context)
        size = "\0".b * 4
        return false if api[:usage].call(context, 0, nil, size).zero?

        usage = "\0".b * size.unpack1("V")
        return false if api[:usage].call(context, 0, usage, size).zero?

        # Read at once: the next call into Windows changes it. An empty list means that every use is allowed, or none.
        error = Fiddle.win32_last_error.to_i & 0xffffffff
        return error == CRYPT_E_NOT_FOUND if usage.unpack1("V").zero?

        usage.include?("#{SERVER_AUTHENTICATION}\0") # the names stand in the same block of memory, each with a zero at its end
      end

      def function(library, signature)
        require "fiddle/import"
        importer = Module.new { extend Fiddle::Importer }
        importer.dlload(library)
        importer.extern(signature, :stdcall)
      end

      def wide(text) = "#{text}\0".encode(Encoding::UTF_16LE)
    end
  end
end
