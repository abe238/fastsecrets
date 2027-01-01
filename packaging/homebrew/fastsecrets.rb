# Homebrew formula for the tap repository abe238/homebrew-tap (Formula/fastsecrets.rb).
# This file is a template: the release workflow (scripts/render-formula.sh) fills in the
# version and the four sha256 placeholders from the release's SHA256SUMS and publishes
# the result. Install: brew install abe238/tap/fastsecrets
class Fastsecrets < Formula
  desc "Post-quantum encrypted secrets for people and AI agents"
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

  def install
    # The binary finds its helper scripts at <its own folder>/../libexec/fastsecrets/<version>;
    # the tarball holds one folder named for the version.
    bin.install "bin/fastsecrets"
    (libexec/"fastsecrets").install Dir["libexec/fastsecrets/*"]
    # The hourly job of 0.6.0 runs <opt>/libexec/fastsecrets/fastsecrets-sync, a path this
    # layout no longer has: a stand-in there hands the hour to `fastsecrets sync run` until
    # `fastsecrets sync install` replaces the job.
    cp libexec/"fastsecrets/#{version}/_fastsecrets-old-job", libexec/"fastsecrets/fastsecrets-sync"
    chmod 0755, libexec/"fastsecrets/fastsecrets-sync"
  end

  def caveats
    <<~EOS
      Start with: fastsecrets init
      On a Mac that runs the hourly sync since 1.1.0 or earlier, once after upgrading:
        fastsecrets sync install
    EOS
  end

  test do
    assert_equal "fastsecrets #{version}", shell_output("#{bin}/fastsecrets version").strip
    assert_match "fastsecrets init", shell_output("#{bin}/fastsecrets help")
  end
end
