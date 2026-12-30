class Envkeep < Formula
  desc "Age-encrypted secrets vault with a CLI for coding agents and a Mac app"
  homepage "https://github.com/jackofshadowz/envkeep"
  url "https://github.com/jackofshadowz/envkeep/archive/refs/tags/v1.2.0.tar.gz"
  # filled in by scripts/release.sh once the tag exists
  sha256 "0000000000000000000000000000000000000000000000000000000000000000"
  license "MIT"
  head "https://github.com/jackofshadowz/envkeep.git", branch: "main"

  depends_on "age"
  uses_from_macos "python"

  def install
    bin.install "envkeep"
  end

  test do
    assert_match version.to_s, shell_output("#{bin}/envkeep --version")
  end
end
