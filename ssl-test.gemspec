# coding: utf-8
lib = File.expand_path('../lib', __FILE__)
$LOAD_PATH.unshift(lib) unless $LOAD_PATH.include?(lib)
require 'ssl-test'

Gem::Specification.new do |spec|
  spec.name          = "ssl-test"
  spec.version       = SSLTest::VERSION
  spec.authors       = ["Adrien Rey-Jarthon"]
  spec.email         = ["jobs@adrienjarthon.com"]
  spec.summary       = %q{Test website SSL certificate validity}
  spec.homepage      = "https://github.com/jarthod/ssl-test"
  spec.license       = "MIT"

  spec.required_ruby_version = ">= 3.1"

  spec.files         = Dir["lib/**/*.rb", "README.md", "LICENSE.txt"]
  spec.require_paths = ["lib"]
end
