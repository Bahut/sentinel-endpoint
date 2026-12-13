# SENTINEL RPM for Fedora x86_64. Repackages the release binaries from the portable archive so that the RPM and the
# archive carry byte-identical programs. Debug info and stripping are disabled for that reason.
%global debug_package %{nil}
%global __os_install_post %{nil}
%global _build_id_links none

Name:           sentinel
Version:        0.9.0
Release:        1%{?dist}
Summary:        Local endpoint monitoring, privacy and incident investigation
License:        MIT AND Apache-2.0 AND BSD-3-Clause AND ISC AND MPL-2.0 AND Unicode-3.0 AND Zlib AND Unlicense AND 0BSD AND CC0-1.0 AND BSL-1.0
URL:            https://github.com/Bahut/sentinel-endpoint
Source0:        sentinel-%{version}-linux-x86_64.tar.gz
ExclusiveArch:  x86_64

BuildRequires:  systemd-rpm-macros
# Shared-library dependencies of the binaries (GTK, WebKitGTK, libc ...) are generated automatically from the ELF files.
Requires:       systemd
Requires:       iproute
Requires:       rpm
Requires:       hicolor-icon-theme
Recommends:     clamd
Recommends:     curl
Suggests:       firewalld

%description
SENTINEL observes a Linux desktop for integrity changes, antivirus findings, camera and microphone use, network
exposure and system health, and supports incident investigation with evidence stored locally. It is an observation and
triage tool, not complete protection.

Installing this package does not enable or start any service and does not create or modify user data. Enable the
collector yourself with: systemctl --user enable --now sentinel.service

%prep
%setup -q -n sentinel-%{version}-linux-x86_64

%install
install -D -m 0755 bin/sentinel %{buildroot}%{_bindir}/sentinel
install -D -m 0755 bin/sentinel-desktop %{buildroot}%{_bindir}/sentinel-desktop
# The packaged units run the system binary instead of the user-level path used by the portable archive.
install -d %{buildroot}%{_userunitdir} %{buildroot}%{_unitdir}
sed 's#^ExecStart=%%h/.local/lib/sentinel/sentinel#ExecStart=%{_bindir}/sentinel#' \
    share/sentinel/sentinel.service > %{buildroot}%{_userunitdir}/sentinel.service
chmod 0644 %{buildroot}%{_userunitdir}/sentinel.service
sed 's#^ExecStart=/usr/local/libexec/sentinel#ExecStart=%{_bindir}/sentinel#' \
    share/sentinel/examples/sentinel-system.service > %{buildroot}%{_unitdir}/sentinel-system.service
install -m 0644 share/sentinel/examples/sentinel-system.timer %{buildroot}%{_unitdir}/sentinel-system.timer
install -D -m 0644 share/applications/sentinel-desktop.desktop %{buildroot}%{_datadir}/applications/sentinel-desktop.desktop
install -D -m 0644 share/icons/sentinel-desktop.png %{buildroot}%{_datadir}/icons/hicolor/128x128/apps/sentinel-desktop.png
install -D -m 0644 share/metainfo/io.github.bahut.sentinel.metainfo.xml %{buildroot}%{_metainfodir}/io.github.bahut.sentinel.metainfo.xml
install -d %{buildroot}%{_datadir}/sentinel/examples
install -m 0644 share/sentinel/examples/trusted-apps.example.txt share/sentinel/examples/clamd-scan.example.conf \
    %{buildroot}%{_datadir}/sentinel/examples/
sed 's#%%h/.local/lib/sentinel/sentinel#%{_bindir}/sentinel#' share/sentinel/examples/sentinel.service.d-example.conf \
    > %{buildroot}%{_datadir}/sentinel/examples/sentinel.service.d-example.conf
chmod 0644 %{buildroot}%{_datadir}/sentinel/examples/sentinel.service.d-example.conf
# Helper that removes a leftover user-level (portable or v0.7.0) install; run by the user, never by a scriptlet.
install -D -m 0755 uninstall.sh %{buildroot}%{_libexecdir}/sentinel/uninstall-user-install.sh
install -m 0644 sentinel-lib.sh %{buildroot}%{_libexecdir}/sentinel/sentinel-lib.sh
install -d %{buildroot}%{_licensedir}/%{name} %{buildroot}%{_docdir}/%{name}
install -m 0644 share/licenses/sentinel/LICENSE share/licenses/sentinel/THIRD_PARTY_LICENSES.txt %{buildroot}%{_licensedir}/%{name}/
install -m 0644 share/doc/sentinel/* %{buildroot}%{_docdir}/%{name}/

%files
%license %{_licensedir}/%{name}/LICENSE
%license %{_licensedir}/%{name}/THIRD_PARTY_LICENSES.txt
%doc %{_docdir}/%{name}
%{_bindir}/sentinel
%{_bindir}/sentinel-desktop
%{_userunitdir}/sentinel.service
%{_unitdir}/sentinel-system.service
%{_unitdir}/sentinel-system.timer
%{_datadir}/applications/sentinel-desktop.desktop
%{_datadir}/icons/hicolor/128x128/apps/sentinel-desktop.png
%{_metainfodir}/io.github.bahut.sentinel.metainfo.xml
%{_datadir}/sentinel
%dir %{_libexecdir}/sentinel
%{_libexecdir}/sentinel/uninstall-user-install.sh
%{_libexecdir}/sentinel/sentinel-lib.sh

# Only the optional system diagnostics timer is touched, and only if an administrator enabled it: it is stopped and
# disabled when the package is removed. User services and all user data are never touched.
%preun
%systemd_preun sentinel-system.timer

%postun
%systemd_postun sentinel-system.timer

%changelog
* Mon Dec 14 2026 SENTINEL contributors - 0.9.0-1
- Security audit and protection hardening (see CHANGELOG)

* Tue Dec 08 2026 SENTINEL contributors - 0.8.0-1
- First RPM: CLI, desktop application, launcher, AppStream metadata, user collector unit and optional system sampler units (all disabled)
