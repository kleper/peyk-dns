# Arch Linux (AUR) package

`peyk-bin/` holds the PKGBUILD and .SRCINFO for the `peyk-bin` AUR package,
which installs the release binary, man page and systemd unit.

To publish it, from an AUR account with an SSH key:

    git clone ssh://aur@aur.archlinux.org/peyk-bin.git
    cp packaging/aur/peyk-bin/PKGBUILD packaging/aur/peyk-bin/.SRCINFO peyk-bin/
    cd peyk-bin && git add PKGBUILD .SRCINFO && git commit -m "peyk-bin 0.1.0" && git push

For a new release, update `pkgver` and both `sha256sums` lines from the
release's `SHA256SUMS`, regenerate `.SRCINFO` with
`makepkg --printsrcinfo > .SRCINFO`, and push again.
