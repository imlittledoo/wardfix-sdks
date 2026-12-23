# frozen_string_literal: true

require "fileutils"
require "openssl"

module Wardfix
  module Internal
    # Small pieces for work with files.
    module Files
      WINDOWS = File::ALT_SEPARATOR == "\\"
      # Ruby has this name only where the system has the flag: never write through a symbolic link.
      NO_LINK = File.const_defined?(:NOFOLLOW) ? File::NOFOLLOW : 0

      module_function

      # On Windows a virus scanner or a second copy can hold a file for a moment.
      def patiently
        pauses = WINDOWS ? [0.02, 0.05, 0.1, 0.2, 0.4] : []
        begin
          yield
        rescue Errno::EACCES
          pause = pauses.shift
          raise if pause.nil?

          sleep(pause)
          retry
        end
      end

      def delete(path)
        patiently { File.unlink(path) }
        nil
      rescue SystemCallError
        nil
      end

      def size(path)
        File.lstat(path).size
      rescue SystemCallError
        0
      end

      # [number of bytes, SHA-256 as hex]. Stops reading behind `limit` bytes.
      def digest(path, limit = nil)
        digest = OpenSSL::Digest.new("SHA256")
        size = 0
        File.open(path, "rb") do |file|
          while (block = file.read(1_048_576))
            size += block.bytesize
            break if limit && size > limit

            digest << block
          end
        end
        [size, digest.hexdigest]
      end

      # nil when the file on the disk is the signed one. Reads it from the disk, not from what was sent.
      def problem(path, manifest)
        size, sha256 = digest(path, manifest["size"])
        return "WRONG_SIZE" unless size == manifest["size"]

        sha256 == manifest["sha256"] ? nil : "WRONG_HASH"
      rescue SystemCallError, IOError
        "WRONG_SIZE"
      end

      # Runs the block and turns a problem with the disk into an UpdateError.
      def disk
        yield
      rescue Errno::ENOSPC, Errno::EDQUOT
        raise UpdateError.new("DISK_FULL"), cause: nil
      rescue SystemCallError, IOError
        raise UpdateError.new("CANNOT_WRITE"), cause: nil
      end

      # Removes what earlier updates left behind. Only names this SDK makes.
      def tidy(folder, keep)
        Dir.children(folder).each do |name|
          next unless name.b.match?(/\A[0-9]{1,10}-[0-9a-f]{16}(?:\.part)?\z/) && name.delete_suffix(".part") != keep

          path = File.join(folder, name)
          name.end_with?(".part") ? delete(path) : FileUtils.rm_rf(path)
        end
      rescue SystemCallError, ArgumentError
        nil
      end

      # Holds a lock between processes while the block runs. The system gives it back when a process dies. The block gets
      # false when the lock was not free within `wait` seconds, and nil when the file could not be opened.
      def with_lock(path, wait)
        file = open_lock(path)
        held = file ? lock(file, wait) : nil
        yield held
      ensure
        release(file, held) if file
      end

      def open_lock(path)
        File.open(path, File::RDWR | File::CREAT | NO_LINK, 0o600)
      rescue SystemCallError
        nil
      end

      def lock(file, wait)
        give_up = Clock.monotonic + wait
        loop do
          return true if try_lock(file)
          return false if Clock.monotonic >= give_up

          sleep(0.05)
        end
      end

      def try_lock(file)
        file.flock(File::LOCK_EX | File::LOCK_NB) == 0
      rescue SystemCallError
        false # some network drives have no locks
      end

      def release(file, held)
        file.flock(File::LOCK_UN) if held # Windows gives a lock back some time after closing, unless it is told
        file.close
      rescue SystemCallError, IOError
        nil
      end
    end
  end
end
