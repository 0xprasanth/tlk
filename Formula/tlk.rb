class Tlk < Formula
  desc "Encrypt and edit text files in place from the terminal"
  homepage "https://github.com/0xprasanth/tlk"
  url "https://github.com/0xprasanth/tlk/releases/download/v0.5.0/tlk-0.5.0.tar.gz"
  sha256 "10210344fb26d127e104e5effdf0a8a0211cc3bd51ceebb7220a24a3ec19fde6"
  license "ISC"

  depends_on "openssl@3"

  def install
    system "make", "install", "PREFIX=#{prefix}", "OPENSSL_PREFIX=#{Formula["openssl@3"].opt_prefix}"
  end

  test do
    assert_equal "tlk #{version}", shell_output("#{bin}/tlk --version").strip
  end
end
