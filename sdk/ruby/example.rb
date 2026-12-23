# frozen_string_literal: true

# A complete, runnable program: sign in, keep access while it is valid, sign out at the end.
#
#   ruby example.rb                    with the sdk-config.json from the dashboard in this folder or in the one above
#   ruby example.rb path/to/sdk-config.json
#
# Worth copying into your own program: one `rescue` for each kind of error (a person can act on "your subscription expired",
# not on "error 7"), `on_invalid`, and `close` in an `ensure`.

require "io/console"
require_relative "lib/wardfix"

VERSION = "1.0.0" # the version of YOUR program; compared with "Minimum version" in the dashboard

# Access ended while the program was running: banned, expired, too long offline. This is called from a background thread, so it ends
# the process. `exit` would end only that thread.
ON_INVALID = lambda do |reason|
  puts "\nAccess withdrawn: #{reason}"
  $stdout.flush
  Process.exit!(1)
end

def ask(question)
  print question
  $stdin.gets.to_s.strip
end

def ask_password(question)
  return ask(question) unless $stdin.tty?

  print question
  password = $stdin.noecho(&:gets).to_s.chomp
  puts
  password
end

# The key alone is the simplest way. Ask for a name and a password only if you use accounts.
def sign_in(client)
  key = ask("License key (leave empty to use a username and password): ")
  return client.license(key) unless key.empty?

  client.login(ask("Username: "), ask_password("Password: "))
end

def welcome(client)
  user = client.user
  puts "\nWelcome, #{user.username} - access level #{user.level}"
  puts "  No connection. This works for another #{client.offline_status.seconds_left / 86_400} days." if user.offline?
  user.tiers.each do |tier|
    ends = tier.expires_at ? Time.at(tier.expires_at).strftime("until %Y-%m-%d %H:%M") : "without end"
    puts "  #{tier.name} (level #{tier.level}): #{ends}#{'  [expired]' unless tier.active?}"
  end
end

# Security notices from you. They are plain text: never show them as HTML.
def show_notices(client)
  client.notices("en").each do |notice|
    puts "\n*** #{notice.subject} ***\n#{notice.body}"
    client.notice_shown(notice)
  end
rescue Wardfix::IntegrityError
  puts "The answer about notices did not come from the real license server."
rescue Wardfix::SDKError
  nil # no connection: they come again at the next start
end

# Works without a sign-in too, so that a customer whose license ran out still gets a security fix.
def offer_update(client)
  update = client.check_update
  return if update.nil?

  puts "\nVersion #{update.version} is available#{' and closes a security flaw' if update.security?}."
  return unless update.can_download? && ask("Download it now? (y/n) ").downcase == "y"

  # A program with a window calls this from a worker thread: it waits until the file is there.
  path = client.download_update(update)
  # The file is the one you signed. Starting it is up to your program: the SDK never does that.
  puts "Downloaded and checked: #{path}"
rescue Wardfix::UpdateError => e
  puts "The update was refused: #{e.message}" unless e.code == "NO_RELEASE_KEY" # you have not set up signed releases yet
rescue Wardfix::IntegrityError
  puts "The answer about updates did not come from the real license server."
rescue Wardfix::SDKError
  nil # no connection, or too many requests: try again another time
end

# Signs in. Returns 0, or the exit status when the program must not go on.
def enter(client)
  sign_in(client)
  0
rescue Wardfix::UpdateRequiredError => e
  puts "Please update. #{e.download_url.empty? ? e.message : e.download_url}"
  offer_update(client)
  2
rescue Wardfix::MaintenanceError => e
  puts e.message
  2
rescue Wardfix::RateLimitedError => e
  puts "#{e.message} Try again in #{e.retry_after} seconds."
  2
rescue Wardfix::AuthError => e
  # Wrong key, expired, banned, another device, ... The text comes from the dashboard.
  puts e.message
  if e.code == "SUBSCRIPTION_EXPIRED"
    show_notices(client)
    offer_update(client)
  end
  1
rescue Wardfix::IntegrityError
  # Not signed with the key of your product: a false server or a changed answer. Never try again by yourself and never let the
  # person in here; that would give up the whole protection.
  puts "The answer did not come from the real license server."
  3
rescue Wardfix::NetworkError => e
  puts "The license server cannot be reached. Check your connection."
  puts "The date of this computer looks wrong as well. Check it." if e.offline == "clock_turned_back"
  3
end

def run(client)
  status = enter(client)
  return status unless status.zero?

  welcome(client)
  unless client.offline?
    show_notices(client)
    offer_update(client)
  end

  # ---------------- your program starts here ----------------
  # The heartbeat asks the server about every 60 seconds in the background and calls ON_INVALID when access ends.
  ask("\nRunning. Press Enter to quit.")
  0
end

def main
  $stdout.sync = true
  path = ARGV[0] || [__dir__, File.dirname(__dir__)].map { |folder| File.join(folder, "sdk-config.json") }.find { |file| File.file?(file) }
  return puts("sdk-config.json is missing. Download it from your product's page in the dashboard.") || 3 if path.nil?

  client = Wardfix::Client.from_file(path, version: VERSION, on_invalid: ON_INVALID)
  begin
    run(client)
  ensure
    client.close # signs out, so that this session does not count until it times out
  end
rescue Wardfix::SDKError => e
  puts e.message # wrong settings, for example a server address without https://
  3
end

exit(main) if $PROGRAM_NAME == __FILE__
