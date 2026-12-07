# Homebrew formula for the tap repository abe238/homebrew-tap (Formula/fastsecrets.rb).
# This file is a template: the release workflow (scripts/render-formula.sh) fills in the
# version and the four sha256 placeholders from the release's SHA256SUMS and publishes
# the result. Install: brew install abe238/tap/fastsecrets
class Fastsecrets < Formula
  desc "Encrypted secrets for people and AI agents, with a millisecond read path"
  homepage "https://github.com/abe238/fastsecrets"
  version "@VERSION@"
  license "Apache-2.0"

  on_macos do
    on_arm do
      url "https://github.com/abe238/fastsecrets/releases/download/v#{version}/fastsecrets-aarch64-apple-darwin.tar.gz"
      sha256 "@SHA256_AARCH64_APPLE_DARWIN@"
    end
    on_intel do
      url "https://github.com/abe238/fastsecrets/releases/download/v#{version}/fastsecrets-x86_64-apple-darwin.tar.gz"
      sha256 "@SHA256_X86_64_APPLE_DARWIN@"
    end
  end

  on_linux do
    on_arm do
      url "https://github.com/abe238/fastsecrets/releases/download/v#{version}/fastsecrets-aarch64-unknown-linux-musl.tar.gz"
      sha256 "@SHA256_AARCH64_UNKNOWN_LINUX_MUSL@"
    end
    on_intel do
      url "https://github.com/abe238/fastsecrets/releases/download/v#{version}/fastsecrets-x86_64-unknown-linux-musl.tar.gz"
      sha256 "@SHA256_X86_64_UNKNOWN_LINUX_MUSL@"
    end
  end

  depends_on "age"

  def install
    # The binary finds its helper scripts at <its own folder>/../libexec/fastsecrets/<version>;
    # the tarball holds one folder named for the version.
    bin.install "bin/fastsecrets"
    (libexec/"fastsecrets").install Dir["libexec/fastsecrets/*"]
  end

  def caveats
    <<~EOS
      Start with: fastsecrets init
      On a Mac, for a key kept in the Secure Enclave: brew install age-plugin-se
      (before the first init).
    EOS
  end

  test do
    assert_equal "fastsecrets #{version}", shell_output("#{bin}/fastsecrets version").strip
    assert_match "fastsecrets init", shell_output("#{bin}/fastsecrets help")
  end
end
