class Tlk < Formula
  desc "Encrypt and edit text files in place from the terminal"
  homepage "https://github.com/0xprasanth/tlk"
  url "https://github.com/0xprasanth/tlk/archive/refs/tags/v0.1.0.tar.gz"
  sha256 "4436c8de0b7ac195f6af18985b849b20b673b865b4310c62f070eeef0326e8e1"
  license "ISC"

  depends_on "openssl@3"

  def install
    system "make", "install", "PREFIX=#{prefix}", "OPENSSL_PREFIX=#{Formula["openssl@3"].opt_prefix}"
  end

  test do
    assert_equal "tlk #{version}", shell_output("#{bin}/tlk --version").strip
  end
end
