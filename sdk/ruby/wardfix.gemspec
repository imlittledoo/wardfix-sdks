# frozen_string_literal: true

require_relative "lib/wardfix/version"

# So that a Gemfile can point at this folder: gem "wardfix", path: "vendor/wardfix"
#
# It names no other gems on purpose. Everything the SDK needs comes with Ruby, and a dependency here would make Bundler fetch
# and compile newer copies. Wardfix::Client checks at the start whether the "openssl" library of this Ruby can do what is needed.
Gem::Specification.new do |spec|
  spec.name = "wardfix"
  spec.version = Wardfix::VERSION
  spec.summary = "Wardfix SDK: sign-in, offline use, updates and security notices"
  spec.license = "MIT"
  spec.homepage = "https://github.com/imlittledoo/wardfix-sdks"
  spec.authors = ["Wardfix"]
  spec.required_ruby_version = ">= 3.3"
  spec.files = Dir.chdir(__dir__) { Dir["lib/**/*.rb", "README.md", "example.rb"] }
end
