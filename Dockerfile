ARG TLSTYPE=nss
FROM debian:bookworm-slim AS wget_build
ARG TLSTYPE
ENV LC_ALL=C
RUN set -eux \
 && case $TLSTYPE in \
      openssl) SSLPKG='libssl-dev' ;; \
      gnutls) SSLPKG='libgnutls28-dev' ;; \
      nss) SSLPKG='gyp libsqlite3-dev nss-plugin-pem ninja-build' ;; \
      *) echo "Unknown TLSTYPE ${TLSTYPE}"; exit 1 ;; \
    esac \
 && DEBIAN_FRONTEND=noninteractive DEBIAN_PRIORITY=critical apt-get -qqy --no-install-recommends -o Dpkg::Options::=--force-confdef -o Dpkg::Options::=--force-confold -o Dpkg::Options::=--force-unsafe-io update \
 && DEBIAN_FRONTEND=noninteractive DEBIAN_PRIORITY=critical apt-get -qqy --no-install-recommends -o Dpkg::Options::=--force-confdef -o Dpkg::Options::=--force-confold -o Dpkg::Options::=--force-unsafe-io install ${SSLPKG} build-essential bzip2 bash rsync zlib1g-dev cmake autoconf autoconf-archive flex automake gettext libidn-dev autopoint texinfo gperf ca-certificates wget git pkg-config libpsl-dev libidn2-dev libgpgme-dev libpcre2-dev
COPY patches/nss-3.134/ /tmp/nss-patches/
RUN set -eux \
 && cd /tmp \
 && if [ $TLSTYPE = nss ]; then \
      wget https://archive.mozilla.org/pub/security/nss/releases/NSS_3_134_RTM/src/nss-3.134-with-nspr-4.41.tar.gz; \
      echo 'd37c4871ec83d72f5b98450458d09eb57e068a0b148a7f7cf5f6fa928af9664f  nss-3.134-with-nspr-4.41.tar.gz' | sha256sum --check; \
      tar xf nss-3.134-with-nspr-4.41.tar.gz; \
      cd nss-3.134/nss; \
      for patch_file in /tmp/nss-patches/*.patch; do \
        patch -p1 < "$patch_file" || exit 1; \
      done; \
      ./build.sh -o --disable-tests --system-sqlite; \
      mkdir -p /usr/local/include/nss /usr/local/include/nspr; \
      cp -a ../dist/public/nss/. /usr/local/include/nss/; \
      cp -a ../dist/Release/include/nspr/. /usr/local/include/nspr/; \
      rm -f ../dist/Release/lib/*.TOC; \
      cp -a ../dist/Release/lib/lib* /usr/local/lib/; \
      cp -a /usr/lib/x86_64-linux-gnu/nss/libnsspem.so* /usr/local/lib/; \
    fi
RUN cd /tmp \
 && wget https://github.com/google/brotli/archive/refs/tags/v1.2.1.tar.gz -O brotli-1.2.1.tar.gz \
 && echo '98d35d11a78dc453aebb7d10c3748f3f73ff78c8267c0dc697b8631f67bf7e8f  brotli-1.2.1.tar.gz' | sha256sum --check \
 && tar xf brotli-1.2.1.tar.gz \
 && cmake -S brotli-1.2.1 -B brotli-build -DCMAKE_BUILD_TYPE=Release -DCMAKE_INSTALL_PREFIX=/usr/local -DCMAKE_INSTALL_LIBDIR=lib -DBUILD_SHARED_LIBS=ON -DBROTLI_BUILD_TOOLS=OFF -DBROTLI_DISABLE_TESTS=ON \
 && cmake --build brotli-build --parallel $(nproc) \
 && cmake --install brotli-build
RUN cd /tmp \
 && wget https://github.com/vapier/ncompress/archive/c576364d691df490ec1841d028c7bece2b523c58.tar.gz -O ncompress.tar.gz \
 && echo '4ffc3de25ac0ba2e76684e0b300502db8bba931de99a8a0d9dc0533d1efd4f2a  ncompress.tar.gz' | sha256sum --check \
 && tar xf ncompress.tar.gz \
 && cd ncompress-c576364d691df490ec1841d028c7bece2b523c58 \
 && echo 'WGET_AT_NCOMPRESS { global: ncompress_compress_fd; ncompress_uncompress_fd; local: *; };' > ncompress.map \
 && gcc -fPIC -shared -Dcompress=ncompress_compress_fd -Ddecompress=ncompress_uncompress_fd -Dstatic= -Wl,--version-script=ncompress.map -o /usr/local/lib/libncompress.so compress.c
RUN cd /tmp \
 && wget https://github.com/facebook/zstd/releases/download/v1.4.4/zstd-1.4.4.tar.gz \
 && echo '59ef70ebb757ffe74a7b3fe9c305e2ba3350021a918d168a046c6300aeea9315  zstd-1.4.4.tar.gz' | sha256sum --check \
 && tar xf zstd-1.4.4.tar.gz \
 && cd zstd-1.4.4 \
 && make \
 && make install
COPY patches/c-ares-1.34.9/ /tmp/c-ares-patches/
RUN cd /tmp \
 && wget https://github.com/c-ares/c-ares/releases/download/v1.34.9/c-ares-1.34.9.tar.gz \
 && echo '9364b70a12eb59a06830fb488d9357f90100dff0d98b23ea3593a183d43e6f2f  c-ares-1.34.9.tar.gz' | sha256sum --check \
 && tar xf c-ares-1.34.9.tar.gz \
 && cd c-ares-1.34.9 \
 && for patch_file in /tmp/c-ares-patches/*.patch; do \
      patch -p1 < "$patch_file" || exit 1; \
    done \
 && ./configure --disable-tests \
 && make \
 && make install
RUN cd /tmp \
 && wget https://github.com/LuaJIT/LuaJIT/archive/b82d612fe6d4d9901e63cb9fb9d7ddd201b03180.tar.gz -O luajit.tar.gz \
 && echo 'f3d3ac2702e8fac5e7db30d8ac8092e5180113f769d6f5ae0ac88d1f79c2ae9e  luajit.tar.gz' | sha256sum --check \
 && tar xf luajit.tar.gz \
 && cd LuaJIT-b82d612fe6d4d9901e63cb9fb9d7ddd201b03180 \
 && make install PREFIX=/usr INSTALL_LJLIBD=/usr/local/lib/luajit-2.1 \
 && cp -a /usr/lib/libluajit-5.1.so* /usr/local/lib/
RUN ldconfig
COPY . /tmp/wget
ARG GNULIB_URL=https://github.com/coreutils/gnulib.git
RUN cd /tmp/wget \
 && case $TLSTYPE in \
      nss) CONFOPT='--with-libnss-prefix=/usr/local' ;; \
      *) CONFOPT= ;; \
    esac \
 && git config --global "url.${GNULIB_URL}.insteadOf" https://git.savannah.gnu.org/git/gnulib.git \
 && ./bootstrap \
 && ./configure --with-ssl=$TLSTYPE $CONFOPT --with-cares --disable-nls \
 && make -j $(nproc) \
 && src/wget --help | grep -iE "gnu|warc|lua|dns|host|resolv|impersonate"
FROM debian:trixie-slim AS new_certs
ARG TLSTYPE
RUN DEBIAN_FRONTEND=noninteractive DEBIAN_PRIORITY=critical apt-get -qqy --no-install-recommends -o Dpkg::Options::=--force-confdef -o Dpkg::Options::=--force-confold -o Dpkg::Options::=--force-unsafe-io update \
 && DEBIAN_FRONTEND=noninteractive DEBIAN_PRIORITY=critical apt-get -qqy --no-install-recommends -o Dpkg::Options::=--force-confdef -o Dpkg::Options::=--force-confold -o Dpkg::Options::=--force-unsafe-io install ca-certificates \
 && mkdir -p /usr/local/etc \
 && if [ $TLSTYPE = nss ]; \
    then \
      echo 'ca_certificate = /etc/ssl/certs/ca-certificates.crt' > /usr/local/etc/wgetrc; \
    else \
      touch /usr/local/etc/wgetrc; \
    fi
FROM scratch
COPY --from=wget_build /tmp/wget/src/wget /wget
COPY --from=wget_build /usr/local/lib /usr/local/lib
COPY --from=new_certs /etc/ssl/certs /etc/ssl/certs
COPY --from=new_certs /usr/local/etc/wgetrc /usr/local/etc/wgetrc
