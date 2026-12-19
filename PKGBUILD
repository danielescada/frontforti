# Local source tree package. Run makepkg in this checkout.
pkgname=frontforti
_version=$(python3 -IB "$startdir/frontforti/__init__.py") || return 1
pkgver=${_version%-*}
pkgrel=${_version##*-}
pkgdesc='Lightweight Qt desktop and tray client for OpenFortiVPN'
arch=('any')
url='https://github.com/danielescada/frontforti'
license=('MIT')
depends=('python' 'pyside6' 'qt6-svg' "openfortivpn>=$pkgver" 'ppp' 'polkit')
optdepends=('pinentry: use external secret prompts')
options=('!debug')

check() {
    make -C "$startdir" test
}

package() {
    make -C "$startdir" VERSION="$pkgver-$pkgrel" DESTDIR="$pkgdir" install
}
