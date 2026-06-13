pkgname=insecure-src
pkgver=1.0
pkgrel=1
arch=('x86_64')
source=("http://downloads.example.com/insecure-src-$pkgver.tar.gz"
        "git+https://github.com/example/insecure-src.git")
sha256sums=('SKIP'
            'SKIP')

build() {
  cd "$srcdir"
  make
}

package() {
  cd "$srcdir"
  make DESTDIR="$pkgdir" install
}
