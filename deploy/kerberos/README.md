# Сборка модуля Kerberos для Linux

Для локальных учётных записей и LDAP-входа по паролю модуль не нужен. Он требуется только для интегрированного входа через Windows и Kerberos в API. Используется отдельная сборка MIT Kerberos 1.22.4; системные библиотеки не заменяются.

## Сборка непосредственно на Linux

Используйте чистую отдельную виртуальную машину Debian 12 или 13 той же основной версии и архитектуры, что и целевая среда PHP. Не запускайте сборку и её проверки на действующем сервере: проверка поднимает временный лабораторный KDC, а сборка устанавливает файлы в фиксированные пути. PHP 8.4 на Debian 12 необходимо подготовить отдельно.

Следующий блок сохраните через `mcedit /root/build-sd-krb5.sh` как отдельный сценарий, а не вставляйте в действующий сеанс оболочки. Запустите `bash /root/build-sd-krb5.sh /root/servicedesk-1.1.0/deploy/kerberos`. Сценарий прекращает работу при любой ошибке; при повторной сборке используйте чистую машину.

```bash
#!/bin/bash
set -euo pipefail
test "$(id -u)" = 0
src=$(realpath "$1")
test ! -e /opt/servicedesk-krb5
apt-get update
apt-get install -y --no-install-recommends ca-certificates curl gnupg gcc make libc6-dev bison flex autoconf automake gettext pkg-config libssl-dev libkeyutils-dev comerr-dev python3 perl
work=$(mktemp -d)
cd "$work"
cp "$src/SOURCE-LOCK.sha256" .
curl --fail --show-error --silent --location --proto '=https' --proto-redir '=https' --max-time 120 -O https://kerberos.org/dist/krb5/1.22/krb5-1.22.4.tar.gz
curl --fail --show-error --silent --location --proto '=https' --proto-redir '=https' --max-time 60 -O https://kerberos.org/dist/krb5/1.22/krb5-1.22.4.tar.gz.asc
sha256sum -c SOURCE-LOCK.sha256
export GNUPGHOME="$work/gnupg"
mkdir -m 0700 "$GNUPGHOME"
gpg --batch --keyserver hkps://keyserver.ubuntu.com --recv-keys C4493CB739F4A89F9852CBC20CBA08575F8372DF C1BD1C744EA66EA2DDF11B43CFE28FC7253AAB87
gpg --batch --status-fd 1 --verify krb5-1.22.4.tar.gz.asc krb5-1.22.4.tar.gz > signature.status
awk '$2=="VALIDSIG" && ($NF=="C4493CB739F4A89F9852CBC20CBA08575F8372DF" || $NF=="C1BD1C744EA66EA2DDF11B43CFE28FC7253AAB87") {ok=1} END{exit !ok}' signature.status
tar -xzf krb5-1.22.4.tar.gz
cd krb5-1.22.4/src
if [ ! -x ./configure ]; then autoreconf -fi; fi
prefix=/opt/servicedesk-krb5
./configure --enable-option-checking=fatal --prefix="$prefix" --without-system-verto --without-ldap --disable-pkinit
make -j2
make install
test "$("$prefix/bin/krb5-config" --version)" = 'Kerberos 5 release 1.22.4'
printf '%s\n' 'MIT krb5 source 1.22.4 (upstream signed release)' > "$prefix/SOURCE-VERSION"
cp "$work/krb5-1.22.4/NOTICE" "$prefix/"
cp "$work/signature.status" "$prefix/SOURCE-SIGNATURE"
cp "$work/SOURCE-LOCK.sha256" "$prefix/"
dpkg-query -W > "$prefix/BUILD-PACKAGES"
flags=(-std=c11 -O2 -Wall -Wextra -Werror -I"$prefix/include" -L"$prefix/lib" -Wl,--disable-new-dtags,-rpath,"$prefix/lib")
gcc "${flags[@]}" -fstack-protector-strong -D_FORTIFY_SOURCE=2 -Wl,-z,relro,-z,now -o /tmp/gss-check "$src/gss-check.c" -lgssapi_krb5
gcc "${flags[@]}" -o /tmp/pac-test "$src/pac-test.c" -lgssapi_krb5
/tmp/pac-test
gcc "${flags[@]}" -o /tmp/cbt-test "$src/cbt-test.c" -lgssapi_krb5
sh "$src/test-cbt-build.sh"
rm -f "$prefix/lib/krb5/plugins/preauth/otp.so"
test -z "$(find "$prefix/lib" -name otp.so -print)"
find "$prefix/lib" -type f -printf '%P\n' | LC_ALL=C sort > "$prefix/LIB-INVENTORY"
install -o root -g root -m 0755 /tmp/gss-check /usr/local/bin/sd-gss-check
chown -R root:root "$prefix"
chmod -R go-w "$prefix"
LC_ALL=C ldd -r /usr/local/bin/sd-gss-check > "$work/ldd.log" 2>&1
cat "$work/ldd.log"
if grep -Ei 'not found|undefined symbol|cannot open shared object|not a dynamic executable|statically linked' "$work/ldd.log"; then exit 1; fi
for lib in libgssapi_krb5 libkrb5 libk5crypto libkrb5support; do
    grep -Eq "^[[:space:]]*${lib}[.]so[.][0-9]+ => /opt/servicedesk-krb5/lib/" "$work/ldd.log"
done
rc=0
msg=$(runuser -u www-data -- env -i LC_ALL=C /usr/local/bin/sd-gss-check 2>&1) || rc=$?
printf '%s\n' "$msg"
test "$rc" = 2
printf '%s\n' "$msg" | grep -q '^usage: gss-check accept|'
tar -C / -czf /root/servicedesk-krb5-runtime.tar.gz \
    opt/servicedesk-krb5/lib opt/servicedesk-krb5/SOURCE-VERSION \
    opt/servicedesk-krb5/NOTICE opt/servicedesk-krb5/BUILD-PACKAGES \
    opt/servicedesk-krb5/SOURCE-SIGNATURE opt/servicedesk-krb5/SOURCE-LOCK.sha256 \
    opt/servicedesk-krb5/LIB-INVENTORY usr/local/bin/sd-gss-check
cd /root
sha256sum servicedesk-krb5-runtime.tar.gz > servicedesk-krb5-runtime.tar.gz.sha256
```

Контрольная сумма и подпись источника обязательны. Сверяйте полные отпечатки ключей издателя с [официальной страницей MIT](https://web.mit.edu/kerberos/dist/). Не изменяйте маркер версии для обхода контроля. Сборка исключает модуль otp.so самого KDC; это не отключает TOTP ServiceDesk. Сборочные проверки PAC и CBT необходимы, но не подтверждают вход с настоящим AD: в лабораторном KDC нет PAC AD. Не переносите временные ключи, проверочные программы и KDC на рабочий сервер. Состав и версии пакетов сохраняются, побайтное воспроизведение при других версиях пакетов не обещается.

## Установка собранных файлов

На сервере Debian 13 установите `libssl3t64 libkeyutils1 libcom-err2 krb5-user ca-certificates`; для Debian 12 вместо libssl3t64 используйте libssl3. Перенесите архив сборки и контрольную сумму доверенным способом. Перед первой установкой убедитесь, что целевые пути ещё не существуют. При обновлении сначала предусмотрите возврат прежней сборки и отключите доступ к SSO. Не распаковывайте неизвестный архив от root.

```bash
cd /root &&
sha256sum -c servicedesk-krb5-runtime.tar.gz.sha256 &&
test ! -e /opt/servicedesk-krb5 &&
test ! -e /usr/local/bin/sd-gss-check &&
tar -C / -xzf servicedesk-krb5-runtime.tar.gz
LC_ALL=C ldd -r /usr/local/bin/sd-gss-check
runuser -u www-data -- env -i LC_ALL=C /usr/local/bin/sd-gss-check
printf 'Код завершения: %s\n' "$?"
```

Четыре библиотеки libgssapi_krb5, libkrb5, libk5crypto и libkrb5support должны загружаться из /opt/servicedesk-krb5/lib; никаких not found, undefined symbol и ошибок версий GLIBC. Последняя проверка без аргументов должна вывести usage и код 2. Проверяйте именно на целевом сервере, а не только на сборочном. Файлы должны принадлежать root и не быть доступны PHP для записи.

## Постоянное хранение ключей и защиты от повторов

Приложение использует фиксированные пути в /run. На Linux этот каталог обычно очищается при перезагрузке. Создайте постоянные отдельные каталоги и подключите их по фиксированным путям (предварительно проверьте, что там нет рабочей конфигурации другой установки):

```bash
install -d -o root -g www-data -m 0750 /etc/servicedesk-kerberos
install -d -o www-data -g www-data -m 0700 /var/lib/servicedesk-kerberos-replay
install -d -o root -g root -m 0755 /run/servicedesk-kerberos /run/servicedesk-kerberos-replay
mcedit /etc/fstab
```

Добавьте в fstab отдельные строки, если они ещё не существуют:

```text
/etc/servicedesk-kerberos /run/servicedesk-kerberos none bind,ro 0 0
/var/lib/servicedesk-kerberos-replay /run/servicedesk-kerberos-replay none bind 0 0
```

Подготовьте в /etc/servicedesk-kerberos `http.keytab`, `krb5.conf` (адаптируйте поставляемый пример) и `tls-server-end-point` по [руководству AD](../../docs/ACTIVE-DIRECTORY.md). Все три файла — root:www-data 0440. Не переносите хранилище билетов выдающей стороны.

```bash
systemctl daemon-reload
mount /run/servicedesk-kerberos
mount /run/servicedesk-kerberos-replay
findmnt /run/servicedesk-kerberos
findmnt /run/servicedesk-kerberos-replay
stat -c '%U:%G %a %n' /run/servicedesk-kerberos/* /run/servicedesk-kerberos-replay
```

Убедитесь, что точки монтирования создаются при запуске системы и готовы до PHP-FPM (при необходимости добавьте зависимость службы RequiresMountsFor от обоих путей через systemd). Проверьте после перезагрузки. Каталог защиты от повторов общий для всех процессов PHP данного экземпляра, владелец UID/GID 33, режим 0700. Не удаляйте его содержимое при работе службы или обычном обновлении.

Серверу приложения не требуется подключаться к порту KDC 88 для проверки HTTP-билета. Рабочим станциям доступ к KDC необходим. Не публикуйте keytab и токены. Перед включением SSO проверьте успешный вход с AD, взаимную аутентификацию, сертификат CBT, запрет повторного билета после замены рабочих процессов и отказ при недоступности AD.

## Необязательная сборка через Docker

Вместо отдельной сборочной машины можно использовать Dockerfile из этого каталога. Выберите проверенный официальный образ той же основной версии Debian и архитектуры, что и окружение PHP:

```bash
docker pull debian:13-slim
docker image inspect debian:13-slim --format '{{index .RepoDigests 0}}'
# Подставьте проверенный полный digest:
docker build --build-arg BASE=debian@sha256:REVIEWED_DIGEST -t servicedesk-krb5:1.22.4 .
```

Переносите только содержимое финального слоя (приватные библиотеки, сведения о сборке и /usr/local/bin/sd-gss-check). Для контейнерного PHP подключайте постоянные каталоги ключей (только чтение) и защиты от повторов (запись UID 33) к тем же путям /run. Проверяйте реальные зависимости и права внутри фактической среды PHP.
