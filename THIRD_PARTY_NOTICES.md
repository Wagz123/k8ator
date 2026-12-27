# Third-party notices for K8ator 0.2.1-beta.1

The project distributes its own source under the [Mozilla Public License 2.0](LICENSE). The independent components below retain their own licenses, copyrights and warranty disclaimers. The project license does not change the terms of those components.

## Obtain the source

- [K8ator source for v0.2.1-beta.1](https://github.com/Wagz123/k8ator/tree/v0.2.1-beta.1) includes the application, scanner, Helm templates, build instructions and dependency locks.
- [Download the corresponding third-party sources](https://github.com/Wagz123/k8ator/releases/download/v0.2.1-beta.1/k8ator-0.2.1-beta.1-third-party-sources.tar.gz) free of charge. The archive contains upstream sources, distribution recipes and patches for the GNU runtime components, XZ, CA data and other components. Read its README.md and verify the files against SHA256SUMS inside the archive. The [release page](https://github.com/Wagz123/k8ator/releases/tag/v0.2.1-beta.1) lists the digest of the outer archive.
- [Inventory](third_party/inventory.json) lists the packages for Linux AMD64 and ARM64, original package licenses and digests, source and recipe references, Python wheels, Go modules and Rust dependencies. [License texts](third_party/licenses/) contain upstream notices. For a copy detached from the repository, see the [versioned notice directory](https://github.com/Wagz123/k8ator/tree/v0.2.1-beta.1/third_party).

If a source link fails, report the affected release, component and image digest in the [issue tracker](https://github.com/Wagz123/k8ator/issues). Do not include credentials or cluster data.

## Image composition

| Image or archive | Components |
| --- | --- |
| Core, AMD64 and ARM64 | Wolfi packages, rebuilt SQLite, CPython and the K8ator scanner compiled with Go |
| SMB worker, AMD64 and ARM64 | Core plus five Python packages and their native dependencies |
| SMB coordinator, AMD64 | SMB worker plus a separately built kubectl client |
| Helm chart | K8ator templates and configuration. The chart refers to container images. Helm and Kubernetes are installed separately. |

## Linux userspace

The inventory preserves the original package metadata. A package can declare licenses for a larger source tree than the particular library in the image. Review its upstream files for the applicable terms.

| Component | License and implementation notes |
| --- | --- |
| [GNU C Library](third_party/licenses/glibc/) 2.44 | LGPL-2.1-or-later with additional notices in LICENSES.txt. Includes the dynamic loader and POSIX locale. |
| [GCC runtime libraries](third_party/licenses/gcc/) 16.2.0 | libgcc and libstdc++ use GPL-3.0-or-later with GCC Runtime Library Exception 3.1. |
| [GNU dbm](third_party/licenses/gdbm/) 1.26 and [GNU Readline](third_party/licenses/readline/) 8.3 | GPL-3.0-or-later. The corresponding sources include upstream source trees and build recipes. |
| [XZ Utils](third_party/licenses/xz/) 5.8.5 | Includes liblzma. COPYING.txt distinguishes 0BSD library code, the command line tools and scripts covered by other licenses. |
| [CPython](third_party/licenses/python/) 3.13.18 | Python Software Foundation and component notices. The image omits ensurepip and the pip wheel. The package database retains a wheel record. |
| [OpenSSL](third_party/licenses/openssl/) | Apache-2.0. Includes libcrypto, libssl and the separate legacy-allowed provider. The inventory identifies the distinct upstream revisions. |
| [CA bundle](third_party/licenses/ca-certificates/) | Mozilla certificate data and Alpine tooling. The bundle uses Wolfi's patches to the Alpine source. |
| [libuuid](third_party/licenses/libuuid/) | The libuuid component of util-linux 2.42.4 uses the modified BSD license. See its source notices and the BSD terms. |
| [Brotli](third_party/licenses/brotli/), [Expat](third_party/licenses/expat/), [libffi](third_party/licenses/libffi/), [ncurses](third_party/licenses/ncurses/) | See the individual permissive license texts and copyright notices. |
| [bzip2](third_party/licenses/bzip2/), [mpdecimal](third_party/licenses/mpdecimal/), [zlib](third_party/licenses/zlib/), [time zone data](third_party/licenses/tzdata/) | Each ships under its upstream terms. The inventory also records the distributor's license declarations. |
| [SQLite](https://sqlite.org/copyright.html) 3.55.0 | The upstream public-domain amalgamation replaces the distribution library. The K8ator build omits FTS and session support. The original sqlite-libs package entry remains in the database. |
| [Wolfi](third_party/licenses/wolfi/) | The distribution provides the base filesystem layout and build recipes. The package inventory includes standards metadata packages. Those records do not establish certification. |

The shared libraries are dynamically loaded. The build recipes allow replacement with a compatible modified library and rebuilding the image. K8ator imposes no restriction on replacing LGPL libraries for your own use or on reverse engineering to debug such modifications. Keep the corresponding source and instructions available wherever you redistribute the affected binaries.

## Scanner and coordinator

The scanner uses the [Go 1.26.12 runtime and standard library](third_party/licenses/go/). The coordinator's [kubectl client](third_party/licenses/kubectl/LICENSE.txt) is a K8ator rebuild of Kubernetes client code using Go 1.26.12 and the v0.36.8 Kubernetes modules. Its version is v1.36.8+k8ator.1. The inventory lists the rebuilt client digest and the module versions and checksums recorded in its binary. [Module notices](third_party/licenses/kubectl/GO-MODULES.txt) preserve notices from all 80 component modules.

## SMB packages

| Package | Version | License |
| --- | --- | --- |
| [cffi](third_party/licenses/cffi/) | 2.1.1 | MIT-0 |
| [cryptography](third_party/licenses/cryptography/) | 51.0.1 | Apache-2.0 or BSD-3-Clause |
| [pycparser](third_party/licenses/pycparser/) | 3.12 | BSD-3-Clause |
| [pyspnego](third_party/licenses/pyspnego/) | 0.13.0 | MIT |
| [smbprotocol](third_party/licenses/smbprotocol/) | 1.17.0 | MIT |

The [Rust notices](third_party/licenses/cryptography/RUST-CRATES.txt) cover the registry packages identified in the cryptography source distribution's Cargo.lock, including build dependencies. This list is broader than the set linked into an individual wheel. The [OpenSSL license](third_party/licenses/openssl/LICENSE.txt) also applies to the OpenSSL code supplied with the cryptography wheels.
