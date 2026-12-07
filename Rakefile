require "bundler/gem_tasks"
require "rspec/core/rake_task"

RSpec::Core::RakeTask.new(:spec)

desc "Open an irb session preloaded with ssl-test"
task :console do
  sh "irb -rubygems -I lib -r ssl_test.rb"
end

task default: :spec
# Live certs are short-lived (expired fixtures make test_cert fail with "certificate has expired")
desc "Refresh the test_cert fixtures (leaf + verified chain) from live servers"
task :fixtures do
  require "openssl"
  require "socket"
  {
    "www_apple_com" => "www.apple.com",
    "www_ssl_com" => "www.ssl.com",
    "www_github_com" => "github.com",
    "www_demarches-simplifiees_fr" => "www.demarches-simplifiees.fr",
    "revoked_rsa_ev" => "revoked-rsa-ev.ssl.com",
    "revoked_badssl" => "revoked.badssl.com",
  }.each do |name, host|
    ssl = OpenSSL::SSL::SSLSocket.new(TCPSocket.new(host, 443), OpenSSL::SSL::SSLContext.new.tap(&:set_params))
    ssl.hostname = host
    ssl.connect
    store = OpenSSL::X509::Store.new.tap(&:set_default_paths)
    context = OpenSSL::X509::StoreContext.new(store, ssl.peer_cert, ssl.peer_cert_chain[1..])
    context.verify or abort "#{host}: #{context.error_string}"
    File.write("spec/fixtures/#{name}_client.pem", ssl.peer_cert.to_pem)
    File.write("spec/fixtures/#{name}_ca_bundle.pem", context.chain.map(&:to_pem).join)
    puts "#{name}: #{host} until #{ssl.peer_cert.not_after}"
  ensure
    ssl&.close
  end
end
