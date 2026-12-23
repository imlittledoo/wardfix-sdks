# frozen_string_literal: true

# All unit tests:  ruby test/all.rb
Dir[File.join(__dir__, "*_test.rb")].sort.each { |path| require path }
