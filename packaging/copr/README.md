# Fedora Copr publishing

Copr is the RPM route available while AUR registration is closed.

## One-time setup

1. Sign in at https://copr.fedorainfracloud.org/.
2. Create project `siliconsig` under your Fedora account.
3. Enable the Fedora and EPEL release options you support.
4. Choose **SCM (Git)** as the package source.
5. Set:
   - Clone URL: `https://github.com/asaadzx/siliconsig.git`
   - Committish: `v0.1.0`
   - Spec file: `packaging/rpm/siliconsig.spec`
6. Download an API config from the Copr account page only if you plan to build
   through the Copr CLI.

## Install the RPM

After the project builds successfully:

```bash
dnf copr enable asaadzx/siliconsig
dnf install siliconsig
```

Replace `asaadzx` with the exact Copr owner name shown by Copr.

## Arch/Pacman note

Copr packages are RPM packages. They are not pacman packages and should not be
added directly to `/etc/pacman.conf`. For Arch, use the deferred AUR package or
create a separate pacman repository containing native Arch packages.
