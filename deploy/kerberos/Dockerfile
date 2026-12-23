# Supply a verified public Debian 12 or 13 base digest matching the target PHP ABI. No site-specific image is required.
ARG BASE
FROM ${BASE} AS build
USER root
RUN apt-get update && DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends ca-certificates curl gnupg gcc make libc6-dev bison flex autoconf automake gettext pkg-config libssl-dev libkeyutils-dev comerr-dev python3 perl
WORKDIR /src
COPY SOURCE-LOCK.sha256 /src/
# The detached signature must be valid under an MIT release signing key pinned by full primary fingerprint.
RUN curl --fail --show-error --silent --location --proto '=https' --proto-redir '=https' --max-time 120 -o krb5-1.22.4.tar.gz https://kerberos.org/dist/krb5/1.22/krb5-1.22.4.tar.gz \
 && curl --fail --show-error --silent --location --proto '=https' --proto-redir '=https' --max-time 60 -o krb5-1.22.4.tar.gz.asc https://kerberos.org/dist/krb5/1.22/krb5-1.22.4.tar.gz.asc \
 && sha256sum -c SOURCE-LOCK.sha256 \
 && export GNUPGHOME=/tmp/sd-gnupg && mkdir -m 0700 "$GNUPGHOME" \
 && gpg --batch --keyserver hkps://keyserver.ubuntu.com --recv-keys C4493CB739F4A89F9852CBC20CBA08575F8372DF C1BD1C744EA66EA2DDF11B43CFE28FC7253AAB87 \
 && gpg --batch --status-fd 1 --verify krb5-1.22.4.tar.gz.asc krb5-1.22.4.tar.gz > /src/signature.status \
 && awk '$2=="VALIDSIG" && ($NF=="C4493CB739F4A89F9852CBC20CBA08575F8372DF" || $NF=="C1BD1C744EA66EA2DDF11B43CFE28FC7253AAB87") {ok=1} END{exit !ok}' /src/signature.status \
 && tar -xzf krb5-1.22.4.tar.gz
WORKDIR /src/krb5-1.22.4/src
RUN if [ ! -x ./configure ]; then autoreconf -fi; fi \
 && ./configure --enable-option-checking=fatal --prefix=/opt/servicedesk-krb5 --without-system-verto --without-ldap --disable-pkinit \
 && make -j2 && make install \
 && test "$(/opt/servicedesk-krb5/bin/krb5-config --version)" = 'Kerberos 5 release 1.22.4' \
 && printf '%s\n' 'MIT krb5 source 1.22.4 (upstream signed release)' > /opt/servicedesk-krb5/SOURCE-VERSION \
 && cp /src/krb5-1.22.4/NOTICE /opt/servicedesk-krb5/NOTICE \
 && cp /src/signature.status /opt/servicedesk-krb5/SOURCE-SIGNATURE \
 && cp /src/SOURCE-LOCK.sha256 /opt/servicedesk-krb5/SOURCE-LOCK.sha256 \
 && dpkg-query -W > /opt/servicedesk-krb5/BUILD-PACKAGES
COPY gss-check.c pac-test.c cbt-test.c test-cbt-build.sh /tmp/
RUN gcc -std=c11 -O2 -Wall -Wextra -Werror -fstack-protector-strong -D_FORTIFY_SOURCE=2 \
 -I/opt/servicedesk-krb5/include -L/opt/servicedesk-krb5/lib -Wl,--disable-new-dtags,-rpath,/opt/servicedesk-krb5/lib -Wl,-z,relro,-z,now \
 -o /tmp/gss-check /tmp/gss-check.c -lgssapi_krb5 \
 && gcc -std=c11 -O2 -Wall -Wextra -Werror -I/opt/servicedesk-krb5/include -L/opt/servicedesk-krb5/lib -Wl,--disable-new-dtags,-rpath,/opt/servicedesk-krb5/lib -o /tmp/pac-test /tmp/pac-test.c -lgssapi_krb5 \
 && /tmp/pac-test \
 && gcc -std=c11 -O2 -Wall -Wextra -Werror -I/opt/servicedesk-krb5/include -L/opt/servicedesk-krb5/lib -Wl,--disable-new-dtags,-rpath,/opt/servicedesk-krb5/lib -o /tmp/cbt-test /tmp/cbt-test.c -lgssapi_krb5 \
 && sh /tmp/test-cbt-build.sh
FROM ${BASE} AS runtime
RUN . /etc/os-release \
 && test "$ID" = debian \
 && case "$VERSION_ID" in 12) ssl=libssl3 ;; 13) ssl=libssl3t64 ;; *) echo "Unsupported Debian release: $VERSION_ID" >&2; exit 1 ;; esac \
 && apt-get update && DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends "$ssl" libkeyutils1 libcom-err2 krb5-user ca-certificates && rm -rf /var/lib/apt/lists/*
COPY --from=build /opt/servicedesk-krb5/lib /opt/servicedesk-krb5/lib
COPY --from=build /opt/servicedesk-krb5/SOURCE-VERSION /opt/servicedesk-krb5/SOURCE-VERSION
COPY --from=build /opt/servicedesk-krb5/NOTICE /opt/servicedesk-krb5/NOTICE
COPY --from=build /opt/servicedesk-krb5/BUILD-PACKAGES /opt/servicedesk-krb5/BUILD-PACKAGES
COPY --from=build /opt/servicedesk-krb5/SOURCE-SIGNATURE /opt/servicedesk-krb5/SOURCE-SIGNATURE
COPY --from=build /opt/servicedesk-krb5/SOURCE-LOCK.sha256 /opt/servicedesk-krb5/SOURCE-LOCK.sha256
COPY --from=build /tmp/gss-check /usr/local/bin/sd-gss-check
RUN chown -R root:root /opt/servicedesk-krb5 /usr/local/bin/sd-gss-check \
 && chmod -R go-w /opt/servicedesk-krb5 && chmod 0755 /usr/local/bin/sd-gss-check \
 && rm -f /opt/servicedesk-krb5/lib/krb5/plugins/preauth/otp.so \
 && test -z "$(find /opt/servicedesk-krb5/lib -name otp.so -print)" \
 && find /opt/servicedesk-krb5/lib -type f -printf '%P\n' | LC_ALL=C sort > /opt/servicedesk-krb5/LIB-INVENTORY \
 && { LC_ALL=C ldd -r /usr/local/bin/sd-gss-check > /tmp/sd-ldd 2>&1 || { cat /tmp/sd-ldd; exit 1; }; } \
 && cat /tmp/sd-ldd \
 && ! grep -Ei 'not found|undefined symbol|cannot open shared object|not a dynamic executable|statically linked' /tmp/sd-ldd \
 && for lib in libgssapi_krb5 libkrb5 libk5crypto libkrb5support; do grep -Eq "^[[:space:]]*${lib}[.]so[.][0-9]+ => /opt/servicedesk-krb5/lib/" /tmp/sd-ldd || exit 1; done \
 && rm /tmp/sd-ldd
USER 33:33
RUN rc=0; msg=$(env -i LC_ALL=C /usr/local/bin/sd-gss-check 2>&1) || rc=$?; \
    printf '%s\n' "$msg"; test "$rc" = 2 && printf '%s\n' "$msg" | grep -q '^usage: gss-check accept|'
USER root
