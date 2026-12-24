Name:           siliconsig
Version:        0.2.0
Release:        1%{?dist}
Summary:        TPM 2.0-backed digital signature CLI

License:        MIT
URL:            https://github.com/asaadzx/siliconsig
Source0:        %{name}-%{version}.tar.gz
BuildArch:      noarch

BuildRequires:  python3-devel
BuildRequires:  python3-setuptools
BuildRequires:  python3-wheel
BuildRequires:  python3-pip
Requires:       tpm2-tools
Requires:       python3-cryptography

%description
Create an ECC P-256 signing key inside a TPM, sign file digests, and verify
signatures with a public key on any machine, with no TPM required.

%prep
%autosetup -n %{name}-%{version}

%build
%{__python3} -m pip wheel --no-build-isolation --no-deps --progress-bar off -w dist .

%install
%{__python3} -m pip install --no-deps --progress-bar off --root %{buildroot} dist/*.whl

%files
%license LICENSE
%doc README.md
%{_bindir}/siliconsig
%{python3_sitelib}/siliconsig*

%changelog
* Sat Dec 19 2026 asaadzx <asaadzx@users.noreply.github.com> - 0.1.0-1
- Initial package
