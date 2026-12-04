class Anpu < Formula
  desc "Web security intelligence engine"
  homepage "https://github.com/Marwanmorsy999/anpu"
  version "0.5.11"
  license "Apache-2.0"

  on_macos do
    if Hardware::CPU.arm?
      url "https://github.com/Marwanmorsy999/anpu/releases/download/v0.5.11/anpu_0.5.11_darwin_arm64.tar.gz"
      sha256 "f1f8ef6edcc76dac6fda923db21a32cddc8fe793779f36e7f4d382777926ac18"
    else
      url "https://github.com/Marwanmorsy999/anpu/releases/download/v0.5.11/anpu_0.5.11_darwin_amd64.tar.gz"
      sha256 "72b81e87d59c69423189d7565347ffb2a0666fe69a61aff0b5cf3373e6dd095a"
    end
  end

  on_linux do
    if Hardware::CPU.arm?
      url "https://github.com/Marwanmorsy999/anpu/releases/download/v0.5.11/anpu_0.5.11_linux_arm64.tar.gz"
      sha256 "fcf00fde7cc80d724ceb84c435e2316e3eced2a78180220e68d9912feb7769f8"
    else
      url "https://github.com/Marwanmorsy999/anpu/releases/download/v0.5.11/anpu_0.5.11_linux_amd64.tar.gz"
      sha256 "9a501ebff453bab7454e60d1f457e27945aab2cec39feb1b95ecfa7dbc0a5f83"
    end
  end

  def install
    bin.install "anpu"
  end

  test do
    system "#{bin}/anpu", "--version"
  end
end