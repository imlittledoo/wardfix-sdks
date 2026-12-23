# frozen_string_literal: true

require "net/http"
require "openssl"
require "uri"
require_relative "windows"

module Wardfix
  module Internal
    # HTTP with Net::HTTP. It never repeats a request, follows no redirect, and every wait has an end.
    module Network
      SMALL = 4 * 1024 * 1024 # bytes of an ordinary answer
      # An answer to the handshake is read before anybody knows who sent it, and a number with millions of digits would keep Ruby
      # busy for a long time.
      HANDSHAKE = 256 * 1024
      LARGE = 700 * 1024 * 1024 # an answer that carries a payload
      HEADERS = 256 * 1024 # status line and headers
      STALL = 30 # seconds a download may bring nothing
      SLOWEST = 16 * 1024 # bytes a second a download must reach on average, after 10 minutes of grace

      class AnswerTooLarge < StandardError; end
      class UnusableProxy < StandardError; end

      # Counts what arrives. Net::HTTP before 0.11 reads a header line without end into memory.
      module Budget
        attr_accessor :bytes_left

        def read_nonblock(*arguments, **options)
          data = super
          if data.is_a?(String) && bytes_left
            self.bytes_left -= data.bytesize
            raise AnswerTooLarge if bytes_left.negative?
          end
          data
        end
      end

      # One connection for one request.
      class Connection < Net::HTTP
        def bytes_left=(number)
          @bytes_left = number
          @socket&.io&.bytes_left = number
        end

        private

        # Net::HTTP calls this when the connection is there, before it sends the request.
        def on_connect
          super
          @socket.io.extend(Budget)
          @socket.io.bytes_left = @bytes_left
        end
      end

      # One request, in a thread of its own.
      #
      # The time limits of Net::HTTP count single waits. They do not cover a name lookup that hangs or a server that sends one
      # byte now and then. So the caller waits on a queue, as long as it likes, and then lets go. The thread shares nothing with
      # the caller but this queue; that is why it can be ended from outside without harm.
      class Transfer
        attr_reader :status, :headers

        # `wait`: seconds for one wait, `first`: seconds until the headers must be there, `limit`: bytes of the content.
        def initialize(method, address, headers, body, wait:, first:, limit:, tls:, proxy:)
          @queue = Thread::SizedQueue.new(8)
          request = [method, URI.parse(address), headers, body]
          @thread = start(request, wait, limit, tls, proxy)
          _, @status, @headers = take(first)
        ensure
          close if @status.nil? # also when somebody interrupts the program
        end

        # What has arrived, or nil at the end.
        def next_block(seconds)
          return nil if @done

          kind, block = take(seconds)
          @done = kind == :end
          block
        end

        def content_length = @headers.fetch("content-length", "")[/\A[0-9]{1,18}\z/]&.to_i

        def close
          @queue.close # a thread that has something to say ends with ClosedQueueError
          @thread&.kill # one that waits for the network closes its connection and ends
          nil
        end

        def inspect = "#<Wardfix transfer status=#{@status.inspect}>"
        alias to_s inspect

        private

        def take(seconds)
          message = @queue.pop(timeout: [seconds, 0].max)
          raise NetworkError.new("Timeout"), cause: nil if message.nil?
          raise NetworkError.new(message[1]), cause: nil if message[0] == :error

          message
        end

        def start(request, wait, limit, tls, proxy)
          thread = Thread.new(@queue) do |queue|
            Thread.current.report_on_exception = false
            Transfer.run(queue, request, wait, limit, tls, proxy)
          end
          thread.name = "wardfix-request"
          thread
        rescue ThreadError => e
          raise NetworkError.new(e.class.name), cause: nil
        end

        # Everything below runs in the thread. The text of an error can contain an address with a token in it: only its type is
        # passed on.
        def self.run(queue, request, wait, limit, tls, proxy)
          method, uri, headers, body = request
          connection = Network.connection(uri, wait, tls, proxy)
          connection.bytes_left = HEADERS
          connection.start do |http|
            http.request(build(method, uri, headers, body)) do |response|
              queue.push([:head, response.code.to_i, response.each_header.to_h])
              http.bytes_left = limit + (limit / 8) + HEADERS # chunks have a frame around them
              response.read_body { |block| queue.push([:block, block]) unless block.empty? }
            end
          end
          queue.push([:end])
        rescue ClosedQueueError
          nil
        rescue StandardError, ScriptError, SystemStackError, NoMemoryError => e
          tell(queue, e)
        end

        def self.build(method, uri, headers, body)
          type = method == "POST" ? Net::HTTP::Post : Net::HTTP::Get
          # With "identity" given here Net::HTTP unpacks nothing.
          request = type.new(uri, { "Accept-Encoding" => "identity", "Connection" => "close",
                                    "User-Agent" => "wardfix-ruby/#{VERSION}" }.merge(headers))
          request.body = body if body
          request
        end

        def self.tell(queue, error)
          queue.push([:error, error.class.name.to_s])
        rescue ClosedQueueError
          nil
        end
        private_class_method :build, :tell
      end

      module_function

      def connection(uri, wait, tls, proxy)
        via = proxy_for(uri, proxy)
        http = Connection.new(uri.hostname, uri.port, via&.hostname, via&.port, via&.user && URI.decode_uri_component(via.user),
                              via&.password && URI.decode_uri_component(via.password))
        http.open_timeout = http.read_timeout = http.write_timeout = wait
        http.max_retries = 0 # Net::HTTP sends a GET a second time by itself otherwise
        http.ignore_eof = false # an answer that is cut short is an error
        if uri.scheme == "https"
          http.use_ssl = true
          http.verify_mode = OpenSSL::SSL::VERIFY_PEER
          http.min_version = OpenSSL::SSL::TLS1_2_VERSION
          http.cert_store = tls
        end
        http
      end

      # `setting` is :system, nil (none) or the URI of a proxy. This computer is never reached through one.
      def proxy_for(uri, setting)
        return nil if setting.nil? || Protocol.local?(uri.hostname)
        return setting unless setting == :system

        found = uri.find_proxy || windows_proxy(uri)
        return nil if found.nil?
        raise UnusableProxy unless found.scheme == "http" && !found.hostname.to_s.empty?

        found
      end

      # Settings in the environment win over those of Windows, also when they say "no proxy for this address".
      def windows_proxy(uri)
        return nil unless Files::WINDOWS && [ENV["https_proxy"], ENV["HTTPS_PROXY"]].all? { |value| value.to_s.empty? }

        text = Windows.proxy(uri.hostname)
        text && URI.parse(text.include?("://") ? text : "http://#{text}")
      end

      # The proxy the program names. SDKError when it is not an address of one.
      def parse_proxy(text)
        proxy = URI.parse(text)
        return proxy if proxy.scheme == "http" && !proxy.hostname.to_s.empty?

        raise SDKError, "proxy must look like http://proxy.example:8080"
      rescue URI::Error
        raise SDKError, "proxy must look like http://proxy.example:8080", cause: nil
      end

      # Certificates to trust: those Ruby finds on this system, on Windows also those of Windows, and the file the program names.
      def trusted_certificates(ca_file)
        store = OpenSSL::X509::Store.new
        store.set_default_paths
        Windows.certificates.each { |certificate| add_certificate(store, certificate) } if Files::WINDOWS
        store.add_file(ca_file) if ca_file
        store
      rescue OpenSSL::X509::StoreError
        raise SDKError, "ca_file is not a readable file with certificates", cause: nil
      end

      def add_certificate(store, encoded)
        store.add_cert(OpenSSL::X509::Certificate.new(encoded))
      rescue OpenSSL::OpenSSLError
        nil # one that OpenSSL cannot read is simply not trusted
      end
    end
  end
end
