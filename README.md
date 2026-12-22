<!--
Бланк звіту до лабораторної роботи «TLS та сертифікати».
Скопіювати цей файл у власний публічний репозиторій звіту як README.md і заповнити.
Вивід команд вставляти текстом у блоки коду, а не знімками екрана.
Порожні поля не допускаються: якщо щось не вдалося, записати, що саме і чому.
-->

# Лабораторна робота 2. TLS та сертифікати

| Поле | Значення |
|---|---|
| ПІБ |Рублевська Поліна Євгенівна |
| Група |F5 2.02 |
| Ідентифікатор |cs-202-22 |
| Дата виконання |21.12.26 |
| Середовище | GitHub Codespaces, власний контейнер стенда |
| Версія OpenSSL |OpenSSL 3.5.8 25 Aug 2026 (Library: OpenSSL 3.5.8 25 Aug 2026) |

## Параметри варіанта

<!-- Переписати з картки stand/cards/<id>.md. -->

| Параметр | Значення |
|---|---|
| Віддалений сервер |`front.cs-202-22.lab` |
| Імена для сертифіката |`www.cs-202-22.lab`, `shop.cs-202-22.lab` |
| Ваш сервер (IP) |`10.53.1.1` |

<!-- Якщо стенд перезапускався під час роботи, вказати, після якого завдання. -->

## Завдання 1. HTTP і HTTPS у дампі трафіку

Вивід кроку 1.1:

```text
[1] 37
tcpdump: verbose output suppressed, use -v[v]... for full protocol decode
listening on eth0, link-type EN10MB (Ethernet), snapshot length 262144 bytes
server: web
Host: front.cs-202-22.lab
SNI: 
protocol: HTTP/1.1 
client: 10.53.1.1
10 packets captured
10 packets received by filter
0 packets dropped by kernel
[1]+  Exit 124                timeout 8 tcpdump -ni eth0 -A -s0 -l 'host 10.53.0.80 and tcp port 80' > t1-http.txt
23:24:57.309357 IP 10.53.1.1.51994 > 10.53.0.80.80: Flags [P.], seq 1:83, ack 1, win 502, options [nop,nop,TS val 3566300261 ecr 2262886628], length 82: HTTP: GET / HTTP/1.1
..le....GET / HTTP/1.1
Host: front.cs-202-22.lab
server: web
Host: front.cs-202-22.lab
```

Додаткова перевірка кількості входжень доменного імені:

```bash
grep -a -o 'front.cs-202-22.lab' /lab/work/t1-http.txt | wc -l
```

Результат:

```text
2
```

Вивід кроку 1.2:

```text
[1] 43
tcpdump: verbose output suppressed, use -v[v]... for full protocol decode
listening on eth0, link-type EN10MB (Ethernet), snapshot length 262144 bytes
server: web
Host: front.cs-202-22.lab
SNI: front.cs-202-22.lab
protocol: HTTP/2.0 TLSv1.3
client: 10.53.1.1
21 packets captured
21 packets received by filter
0 packets dropped by kernel
[1]+  Exit 124                timeout 8 tcpdump -ni eth0 -A -s0 -l 'host 10.53.0.80 and tcp port 443' > t1-https.txt
0
1

```

| Що шукали в дампі | HTTP | HTTPS |
|---|---|---|
| рядок запиту `GET /` |є (`GET / HTTP/1.1`) |`0` (не знайдено у відкритому виводі) |
| заголовок `Host` |є (`Host: front.cs-202-22.lab`) |не знайдено |
| тіло відповіді (`server: web`) |є (`server: web`) |`0` (зашифровано) |
| ім'я віддаленого сервера (кількість входжень) |`2` |`1` |

1. У якому повідомленні і в якому полі передається ім'я сервера, яке видно в дампі HTTPS?

У повідомленні TLS ClientHello у розширенні SNI (`server_name`), яке передається відкритим текстом до початку шифрування даних (у відповіді сервера це видно як `SNI: front.cs-202-22.lab`).

2. Чому рядок `SNI:` у відповіді сервера порожній для HTTP і заповнений для HTTPS?

Звичайний HTTP не використовує TLS, тому там немає етапу TLS-рукостискання і поля SNI. У HTTPS перед обміном HTTP-запитами відбувається TLS-рукостискання, де клієнт указує домен у SNI.

3. Рядок `protocol:` показує HTTP/1.1 для запиту по HTTP і HTTP/2.0 для запиту по HTTPS, хоча обидва запити виконано однією командою `curl` без додаткових ключів. Що визначило версію HTTP у другому випадку?

Версію HTTP (`HTTP/2.0`) визначило узгодження протоколу ALPN (Application-Layer Protocol Negotiation) під час TLS-рукостискання (клієнт `curl` пропонує `h2` та `http/1.1`, сервер обирає `h2`). Для чистого HTTP етапу TLS немає, тому узгодити HTTP/2 за замовчуванням неможливо і запит іде як `HTTP/1.1`.

## Завдання 2. Рукостискання по записах

Вивід кроку 2.1 (TLS 1.3):

```text
Sent Record
  Content Type = Handshake (22)
    ClientHello, Length=330
Received Record
  Content Type = Handshake (22)
    ServerHello, Length=118
Received Record
  Content Type = ChangeCipherSpec (20)
Received Record
  Content Type = ApplicationData (23)
  Inner Content Type = Handshake (22)
    EncryptedExtensions, Length=15
Received Record
  Content Type = ApplicationData (23)
  Inner Content Type = Handshake (22)
    Certificate, Length=987
Received Record
  Content Type = ApplicationData (23)
  Inner Content Type = Handshake (22)
    CertificateVerify, Length=76
Received Record
  Content Type = ApplicationData (23)
  Inner Content Type = Handshake (22)
    Finished, Length=48
Sent Record
  Content Type = ChangeCipherSpec (20)
Sent Record
  Content Type = ApplicationData (23)
  Inner Content Type = Handshake (22)
    Finished, Length=48
Sent Record
  Content Type = ApplicationData (23)
  Inner Content Type = Alert (21)
New, TLSv1.3, Cipher is TLS_AES_256_GCM_SHA384
ALPN protocol: h2
Verify return code: 0 (ok)

```

Вивід кроку 2.2 (TLS 1.2):

```text
Sent Record
  Content Type = Handshake (22)
    ClientHello, Length=225
Received Record
  Content Type = Handshake (22)
    ServerHello, Length=74
Received Record
  Content Type = Handshake (22)
    Certificate, Length=982
Received Record
  Content Type = Handshake (22)
    ServerKeyExchange, Length=111
Received Record
  Content Type = Handshake (22)
    ServerHelloDone, Length=0
Sent Record
  Content Type = Handshake (22)
    ClientKeyExchange, Length=33
Sent Record
  Content Type = ChangeCipherSpec (20)
Sent Record
  Content Type = Handshake (22)
    Finished, Length=12
Received Record
  Content Type = Handshake (22)
    NewSessionTicket, Length=214
Received Record
  Content Type = ChangeCipherSpec (20)
Received Record
  Content Type = Handshake (22)
    Finished, Length=12
Received Record
  Content Type = ApplicationData (23)
Sent Record
  Content Type = Alert (21)
New, TLSv1.2, Cipher is ECDHE-ECDSA-AES256-GCM-SHA384
ALPN protocol: h2
    Verify return code: 0 (ok)

```

<!-- Один рядок на кожен запис з виводу 2.1, у тому самому порядку. Напрям: К→С або С→К. -->

| № | Напрям | `Content Type` | `Inner Content Type` | Повідомлення | `Length` |
|---|---|---|---|---|---|
| 1 |К→С |`Handshake (22)` |- |`ClientHello` |`330` |
| 2 |С→К |`Handshake (22)` |- |`ServerHello` |`118` |
| 3 |С→К |`ChangeCipherSpec (20)` |- |- |- |
| 4 |С→К |`ApplicationData (23)` |`Handshake (22)` |`EncryptedExtensions` |`15` |
| 5 |С→К |`ApplicationData (23)` |`Handshake (22)` |`Certificate` |`987` |
| 6 |С→К |`ApplicationData (23)` |`Handshake (22)` |`CertificateVerify` |`76` |
| 7 |С→К |`ApplicationData (23)` |`Handshake (22)` |`Finished` |`48` |
| 8 |К→С |`ChangeCipherSpec (20)` |- |- |- |
| 9 |К→С |`ApplicationData (23)` |`Handshake (22)` |`Finished` |`48` |
| 10 |К→С |`ApplicationData (23)` |`Alert (21)` |- |- |

Вивід кроків 2.3 і 2.4:

```text
        extension_type=server_name(0), length=24
          0000 - 00 16 00 00 13 66 72 6f-6e 74 2e 63 73 2d 32   .....front.cs-2
          000f - 30 32 2d 32 32 2e 6c 61-62                     02-22.lab
        extension_type=ec_point_formats(11), length=4
[1] 61
tcpdump: verbose output suppressed, use -v[v]... for full protocol decode
listening on eth0, link-type EN10MB (Ethernet), snapshot length 262144 bytes
21 packets captured
21 packets received by filter
0 packets dropped by kernel
[1]+  Exit 124                timeout 6 tcpdump -ni eth0 -A -s0 -l 'host 10.53.0.80 and tcp port 443' > t2-dump-$v.txt
TLS 1.3: 0
[1] 67
tcpdump: verbose output suppressed, use -v[v]... for full protocol decode
listening on eth0, link-type EN10MB (Ethernet), snapshot length 262144 bytes
21 packets captured
21 packets received by filter
0 packets dropped by kernel
[1]+  Exit 124                timeout 6 tcpdump -ni eth0 -A -s0 -l 'host 10.53.0.80 and tcp port 443' > t2-dump-$v.txt
TLS 1.2: 2

```

| Показник | TLS 1.3 | TLS 1.2 |
|---|---|---|
| Довжина ClientHello, байт |`330` |`225` |
| Номер першого запису, тип якого спостерігач не бачить |`4` (зовнішній тип уже `ApplicationData (23)`, справжній тип — усередині) |`12` (перший `ApplicationData (23)`; `Handshake (22)` у TLS 1.2 не ховається за `ApplicationData`) |
| Кількість RTT від ClientHello до першого HTTP-запиту |`1` |`2` |
| Чи видно сертифікат у дампі (результат 2.4) |Ні (`0`) |Так (`2`) |
| Обраний протокол ALPN |`h2` |`h2` |

1. За якими рядками виводу 2.1 визначено, з якого запису починається шифрування? Що бачить спостерігач замість типу кожного наступного запису?

Починаючи із запису № 4 з'являються рядки `Content Type = ApplicationData (23)` та `Inner Content Type = Handshake (22)` (а для запису № 10 — `Inner Content Type = Alert (21)`). Замість реального типу повідомлення спостерігач на рівні заголовка запису бачить `ApplicationData (23)` (і лише у розшифрованому/внутрішньому трасуванні `openssl -trace` видно `Inner Content Type`).

2. Чому ClientHello у TLS 1.3 довший, ніж у TLS 1.2? Назвіть розширення, яке за рахунок цього скорочує рукостискання на один RTT.

У TLS 1.3 `ClientHello` одразу містить параметри для узгодження криптографії та ключового обміну (зокрема `supported_versions`, списки груп/алгоритмів і готовий ключ), що дозволяє серверу відповісти ключем уже в першому `ServerHello`. За це відповідає розширення `key_share` (разом із `supported_versions`).

3. Довжина розширення `server_name` у виводі 2.3 становить 17 байт для імені з 12 символів. З яких частин складається це значення і яким воно буде для вашого імені?

У форматі `server_name` (SNI) є службові поля довжини/типу списку та запису (`ServerNameList length` — 2 байти, `NameType` — 1 байт, `HostName length` — 2 байти; разом 5 байт накладних витрат до самого рядка, плюс у виводі `openssl` враховується обгортка розширення). Для імені `front.cs-202-22.lab` (19 символів, `0x13` байт) у виводі 2.3 зазначено `length=24` (бо `5 + 19 = 24` байти разом із заголовками списку/запису SNI).

4. Навіщо в TLS 1.3 передається запис ChangeCipherSpec, якщо в рукостисканні він нічого не змінює?

Для сумісності з деякими пристроями (старі фаєрволи, проксі, DPI), які за правилами TLS 1.2 очікують побачити `ChangeCipherSpec` перед переходом до зашифрованого трафіку і можуть заблокувати або розірвати з'єднання, якщо його немає.

## Завдання 3. Сертифікат для власного сервера

Вивід кроків 3.1 і 3.2:

```text
збережено /lab/tls/acme-root.crt
subject=CN = Pebble Root CA 31305b
notBefore=Dec 21 23:16:13 2026 GMT
notAfter=Dec 21 23:16:13 2056 GMT
curl: (60) SSL certificate problem: self-signed certificate
More details here: https://curl.se/docs/sslcerts.html

curl failed to verify the legitimacy of the server and therefore could not
establish a secure connection to it. To learn more about this situation and
how to fix it, please visit the web page mentioned above.

```

Вивід кроку 3.3 (останні рядки `lego` і рядки журналу nginx):

```text
2026/12/22 00:32:23 No key found for account admin@cs-202-22.lab. Generating a P256 key.
2026/12/22 00:32:23 Saved key to /lab/work/lego/accounts/ca.lab_14000/admin@cs-202-22.lab/keys/admin@cs-202-22.lab.key
2026/12/22 00:32:23 [INFO] acme: Registering account for admin@cs-202-22.lab
!!!! HEADS UP !!!!

Your account credentials have been saved in your Let's Encrypt
configuration directory at "/lab/work/lego/accounts".

You should make a secure backup of this folder now. This
configuration directory will also contain certificates and
private keys obtained from Let's Encrypt so making regular
backups of this folder is ideal.
2026/12/22 00:32:23 [INFO] [www.cs-202-22.lab, shop.cs-202-22.lab] acme: Obtaining SAN certificate
2026/12/22 00:32:24 [INFO] [www.cs-202-22.lab] AuthURL: https://ca.lab:14000/authZ/a-Ze-Y_0Q3xriTb-JKZP4umb2Y866tXAVkkEiIXTZNE
2026/12/22 00:32:24 [INFO] [shop.cs-202-22.lab] AuthURL: https://ca.lab:14000/authZ/U3eJ59Q_c7NnQuoVEMu4oz8O4vTDQapzDmdsIm3R598
2026/12/22 00:32:24 [INFO] [shop.cs-202-22.lab] acme: Could not find solver for: tls-alpn-01
2026/12/22 00:32:24 [INFO] [shop.cs-202-22.lab] acme: use http-01 solver
2026/12/22 00:32:24 [INFO] [www.cs-202-22.lab] acme: Could not find solver for: tls-alpn-01
2026/12/22 00:32:24 [INFO] [www.cs-202-22.lab] acme: use http-01 solver
2026/12/22 00:32:24 [INFO] [shop.cs-202-22.lab] acme: Trying to solve HTTP-01
2026/12/22 00:32:31 [INFO] [shop.cs-202-22.lab] The server validated our request
2026/12/22 00:32:31 [INFO] [www.cs-202-22.lab] acme: Trying to solve HTTP-01
2026/12/22 00:32:35 [INFO] [www.cs-202-22.lab] The server validated our request
2026/12/22 00:32:35 [INFO] [www.cs-202-22.lab, shop.cs-202-22.lab] acme: Validations succeeded; requesting certificates
2026/12/22 00:32:35 [INFO] Wait for certificate [timeout: 30s, interval: 500ms]
2026/12/22 00:32:35 [INFO] [www.cs-202-22.lab] Server responded with a certificate.
10.53.0.10 - - [22/Dec/2026:00:32:24 +0000] "GET /.well-known/acme-challenge/xBFqCdS-zVxkQ_ReM7M29BQOxW-gxO-Sd0ljmJIrVno HTTP/1.1" 200 87 "-" "LetsEncrypt-Pebble-VA (linux; amd64)"
10.53.0.10 - - [22/Dec/2026:00:32:24 +0000] "GET /.well-known/acme-challenge/xBFqCdS-zVxkQ_ReM7M29BQOxW-gxO-Sd0ljmJIrVno HTTP/1.1" 200 87 "-" "LetsEncrypt-Pebble-VA (linux; amd64)"
10.53.0.10 - - [22/Dec/2026:00:32:24 +0000] "GET /.well-known/acme-challenge/xBFqCdS-zVxkQ_ReM7M29BQOxW-gxO-Sd0ljmJIrVno HTTP/1.1" 200 87 "-" "LetsEncrypt-Pebble-VA (linux; amd64)"
10.53.0.10 - - [22/Dec/2026:00:32:31 +0000] "GET /.well-known/acme-challenge/XaBqSWZvFU3zRT7uXGdBF1ufyG0kDtogwt4cYa_ydps HTTP/1.1" 200 87 "-" "LetsEncrypt-Pebble-VA (linux; amd64)"
10.53.0.10 - - [22/Dec/2026:00:32:31 +0000] "GET /.well-known/acme-challenge/XaBqSWZvFU3zRT7uXGdBF1ufyG0kDtogwt4cYa_ydps HTTP/1.1" 200 87 "-" "LetsEncrypt-Pebble-VA (linux; amd64)"
10.53.0.10 - - [22/Dec/2026:00:32:31 +0000] "GET /.well-known/acme-challenge/XaBqSWZvFU3zRT7uXGdBF1ufyG0kDtogwt4cYa_ydps HTTP/1.1" 200 87 "-" "LetsEncrypt-Pebble-VA (linux; amd64)"

```

Вивід кроку 3.4:

```text
subject=CN = www.cs-202-22.lab
issuer=CN = Pebble Intermediate CA 744b3b
notBefore=Dec 22 00:32:35 2026 GMT
notAfter=Dec 22 00:32:34 2031 GMT
serial=5A824D41EA1B1682
X509v3 Subject Alternative Name: 
    DNS:www.cs-202-22.lab, DNS:shop.cs-202-22.lab
subject=CN = Pebble Intermediate CA 744b3b
issuer=CN = Pebble Root CA 31305b

```

Вивід кроку 3.5:

```text
nginx: the configuration file /lab/nginx.conf syntax is ok
nginx: configuration file /lab/nginx.conf test is successful
2026/12/22 00:34:55 [notice] 89#89: signal process started
curl: (60) SSL certificate problem: unable to get local issuer certificate
More details here: https://curl.se/docs/sslcerts.html

curl failed to verify the legitimacy of the server and therefore could not
establish a secure connection to it. To learn more about this situation and
how to fix it, please visit the web page mentioned above.
Certificate chain
 0 s:CN = www.cs-202-22.lab
   i:CN = Pebble Intermediate CA 744b3b
   a:PKEY: id-ecPublicKey, 256 (bit); sigalg: RSA-SHA256
   v:NotBefore: Dec 22 00:32:35 2026 GMT; NotAfter: Dec 22 00:32:34 2031 GMT
---
Verify return code: 21 (unable to verify the first certificate)

```

Вивід кроку 3.6:

```text
nginx: the configuration file /lab/nginx.conf syntax is ok
nginx: configuration file /lab/nginx.conf test is successful
2026/12/22 00:37:06 [notice] 97#97: signal process started
server: cs-202-22 (https)
Host: www.cs-202-22.lab
SNI: www.cs-202-22.lab
protocol: TLSv1.3
Certificate chain
 0 s:CN = www.cs-202-22.lab
   i:CN = Pebble Intermediate CA 744b3b
   a:PKEY: id-ecPublicKey, 256 (bit); sigalg: RSA-SHA256
   v:NotBefore: Dec 22 00:32:35 2026 GMT; NotAfter: Dec 22 00:32:34 2031 GMT
 1 s:CN = Pebble Intermediate CA 744b3b
   i:CN = Pebble Root CA 31305b
   a:PKEY: rsaEncryption, 2048 (bit); sigalg: RSA-SHA256
   v:NotBefore: Dec 21 23:16:13 2026 GMT; NotAfter: Dec 21 23:16:13 2056 GMT
---
Verify return code: 0 (ok)
server: cs-202-22 (https)
Host: shop.cs-202-22.lab
SNI: shop.cs-202-22.lab
protocol: TLSv1.3

```

| Параметр | Значення |
|---|---|
| Видавець сертифіката сервера |`CN = Pebble Intermediate CA 744b3b` |
| Видавець сертифіката видавця |`CN = Pebble Root CA 31305b` |
| Імена в SAN |`DNS:www.cs-202-22.lab, DNS:shop.cs-202-22.lab` |
| Строк дії (від – до) |`Dec 22 00:32:35 2026 GMT – Dec 22 00:32:34 2031 GMT` |
| Тип ключа сервера і алгоритм підпису |Ключ: `id-ecPublicKey`, 256 біт (ECDSA P-256); алгоритм підпису: `RSA-SHA256` |
| Кількість сертифікатів, які надсилає сервер, у кроці 3.5 і в кроці 3.6 |У кроці 3.5: `1`; у кроці 3.6: `2` |

1. Хто і як перевірив, що ви контролюєте обидва імена? Вкажіть рядки виводу, які це підтверджують.

Перевірку виконав ACME-сервер (`Pebble`) за схемою HTTP-01: він звернувся до HTTP-сервера за обома іменами (`www.cs-202-22.lab` і `shop.cs-202-22.lab`) за шляхом `/.well-known/acme-challenge/...` і переконався, що файли перевірки доступні. Підтвердження у виводі:
- `The server validated our request` для обох доменів (`shop.cs-202-22.lab` та `www.cs-202-22.lab`);
- `Validations succeeded; requesting certificates`;
- у журналі nginx: `GET /.well-known/acme-challenge/... 200 ... "LetsEncrypt-Pebble-VA (linux; amd64)"`.

2. Чому в кроці 3.5 перевірка не пройшла, хоча корінь центру сертифікації вказано в `--cacert`, а сертифікат виданий правильно?

Сертифікат сервера підписаний проміжним центром (`Pebble Intermediate CA 744b3b`), а в `--cacert` передано лише кореневий сертифікат (`Pebble Root CA 31305b`). Оскільки в кроці 3.5 сервер не надіслав проміжний сертифікат у ланцюжку, клієнт не зміг з'єднати кінцевий сертифікат із коренем довіри (`Verify return code: 21 (unable to verify the first certificate) / unable to get local issuer certificate`).

3. У виводі ланцюжка для сертифіката сервера вказано `id-ecPublicKey` і `RSA-SHA256`. Що означає кожне з цих значень і чому вони не суперечать одне одному?

- `id-ecPublicKey` — тип і алгоритм відкритого ключа самого сервера.
- `RSA-SHA256` — алгоритм підпису сертифіката, яким центр сертифікації (видавець) засвідчив цей сертифікат. Вони не суперечать одне одному, бо ключ сервера й підпис видавця належать різним сутностям і різним операціям: CA може мати ключ RSA і підписувати сертифікати з EC-ключами клієнтів/серверів.

4. Що станеться з перевіркою вашого сервера після перезапуску стенда і чому? Що в реальній інфраструктурі відповідає цій ситуації?

Після перезапуску стенда перевірка сертифіката знову не пройде (покаже помилку недовіри). Це станеться тому, що контейнер відкотиться до початкового стану: або видалиться новий сертифікат і повернеться старий самопідписаний, або зміниться корінь тестового центру сертифікації (`Pebble`), і клієнт перестане йому довіряти.

У реальному житті це схоже на ситуацію, коли сервер або контейнер перезапускається, а файли сертифікатів не збережені на постійному диску (або центр сертифікації змінив свої кореневі ключі), через що сайт раптово перестає відкриватися по HTTPS до нового налаштування.

## Завдання 4. Діагностика несправностей

Вивід кроку 4.1:

```text
=== f1.cs-202-22.lab
curl: (60) SSL certificate problem: unable to get local issuer certificate
Certificate chain
 0 s:CN = f1.cs-202-22.lab
   i:O = Foreign Org, CN = Foreign Intermediate CA
   v:NotBefore: Dec 21 23:16:12 2026 GMT; NotAfter: Mar 21 23:16:12 2027 GMT
 1 s:O = Foreign Org, CN = Foreign Intermediate CA
   i:O = Foreign Org, CN = Foreign Root CA
   v:NotBefore: Dec 21 23:16:12 2026 GMT; NotAfter: Dec 20 23:16:12 2031 GMT
---
Verify return code: 20 (unable to get local issuer certificate)
=== f2.cs-202-22.lab
server: web, f2
Certificate chain
 0 s:CN = f2.cs-202-22.lab
   i:O = OPISM Lab, CN = OPISM Stand Intermediate CA
   v:NotBefore: Dec 21 23:16:12 2026 GMT; NotAfter: Mar 21 23:16:12 2027 GMT
 1 s:O = OPISM Lab, CN = OPISM Stand Intermediate CA
   i:O = OPISM Lab, CN = OPISM Stand Root CA
   v:NotBefore: Dec 21 23:16:12 2026 GMT; NotAfter: Dec 20 23:16:12 2031 GMT
---
Verify return code: 0 (ok)
=== f3.cs-202-22.lab
curl: (60) SSL: no alternative certificate subject name matches target host name 'f3.cs-202-22.lab'
Certificate chain
 0 s:CN = old.cs-202-22.lab
   i:O = OPISM Lab, CN = OPISM Stand Intermediate CA
   v:NotBefore: Dec 21 23:16:12 2026 GMT; NotAfter: Mar 21 23:16:12 2027 GMT
 1 s:O = OPISM Lab, CN = OPISM Stand Intermediate CA
   i:O = OPISM Lab, CN = OPISM Stand Root CA
   v:NotBefore: Dec 21 23:16:12 2026 GMT; NotAfter: Dec 20 23:16:12 2031 GMT
---
Verify return code: 0 (ok)
=== f4.cs-202-22.lab
curl: (60) SSL certificate problem: unable to get local issuer certificate
Certificate chain
 0 s:CN = f4.cs-202-22.lab
   i:O = OPISM Lab, CN = OPISM Stand Intermediate CA
   v:NotBefore: Dec 21 23:16:12 2026 GMT; NotAfter: Mar 21 23:16:12 2027 GMT
---
Verify return code: 21 (unable to verify the first certificate)
=== f5.cs-202-22.lab
curl: (60) SSL certificate problem: self-signed certificate
Certificate chain
 0 s:CN = f5.cs-202-22.lab
   i:CN = f5.cs-202-22.lab
   v:NotBefore: Dec 21 23:16:12 2026 GMT; NotAfter: Mar 21 23:16:12 2027 GMT
---
Verify return code: 18 (self-signed certificate)

```

| Сервер | Помилка `curl` | `Verify return code` | Яка перевірка не пройшла | Рядок виводу, що це доводить | Що має змінити власник сервера |
|---|---|---|---|---|---|
| f1 |`SSL certificate problem: unable to get local issuer certificate` |`20 (unable to get local issuer certificate)` |Сертифікат виданий центром, якому клієнт не довіряє |`1 s:O = Foreign Org, CN = Foreign Intermediate CA` / `i:O = Foreign Org, CN = Foreign Root CA` |Отримати сертифікат у довіреного центру сертифікації стенда (`OPISM Stand` / `ACME`) замість `Foreign Org` |
| f2 |Немає (успішно: `server: web, f2`) |`0 (ok)` |Немає (усі перевірки пройшли) |`Verify return code: 0 (ok)` та відповідь `server: web, f2` |Нічого, конфігурація коректна |
| f3 |`SSL: no alternative certificate subject name matches target host name 'f3.cs-202-22.lab'` |`0 (ok)`|Ім'я відсутнє в SAN |`0 s:CN = old.cs-202-22.lab` (при `Verify return code: 0 (ok)`) |Перевипустити сертифікат, додавши `f3.cs-202-22.lab` до `Subject Alternative Name` (SAN), або оновити DNS/конфігурацію віртуального хосту |
| f4 |`SSL certificate problem: unable to get local issuer certificate` |`21 (unable to verify the first certificate)` |Сервер не надсилає проміжний сертифікат |У `Certificate chain` лише запис `0`, відсутній `1 s:CN = OPISM Stand Intermediate CA` |Додати проміжний сертифікат (`OPISM Stand Intermediate CA`) у файл ланцюжка сервера після сертифіката сервера (`fullchain`) і перезавантажити вебсервер |
| f5 |`SSL certificate problem: self-signed certificate` |`18 (self-signed certificate)` |Самопідписаний сертифікат |`0 s:CN = f5.cs-202-22.lab` та `i:CN = f5.cs-202-22.lab` |Замінити самопідписаний сертифікат на виданий та підписаний довіреним центром сертифікації |

1. Для сервера з помилкою `unable to get local issuer certificate` визначте, яка це несправність: сервер не надсилає проміжний сертифікат чи сертифікат виданий центром, якому клієнт не довіряє. Чим ці дві несправності відрізняються у виводі `openssl s_client`?

У даному випадку така помилка є і в f1, і в f4, але причини різні:

- f4 — сервер не надсилає проміжний сертифікат (`Certificate chain` містить лише елемент `0`, `Verify return code: 21 (unable to verify the first certificate)`).
- f1 — сертифікат виданий центром, якому клієнт не довіряє (`Foreign Org`), при цьому сервер ланцюжок надсилає (`0` і `1`), але `Verify return code: 20 (unable to get local issuer certificate)`. Різниця у виводі `openssl s_client`: у складі ланцюжка (наявність/відсутність проміжного сертифіката), у `issuer` верхнього елемента ланцюжка та в тексті `Verify return code` (`21` при неповному ланцюжку проти `20` при недовіреному корені).

2. Якщо серед ваших серверів є сервер з невідповідним ім'ям, чому `openssl s_client` повертає для нього `Verify return code: 0 (ok)`, а `curl` повідомляє про помилку? Якщо такого сервера немає, дайте відповідь для загального випадку.

Так, це сервер `f3` (`CN = old.cs-202-22.lab`). `Verify return code` у `openssl s_client` перевіряє лише криптографічний ланцюжок сертифікатів (підписи, строки дії та довіру до кореня CA), а не те, чи збігається доменне ім'я з `SAN`/`CN`. Натомість `curl` додатково виконує перевірку імені хоста і блокує з'єднання, якщо `f3.cs-202-22.lab` немає в SAN.

3. Які з п'яти серверів відповіли б на запит `curl -k`? Що при цьому втрачається порівняно з `--cacert`?

Відповіли б усі п'ять (`f1`, `f2`, `f3`, `f4`, `f5`), оскільки ключ `-k` вимикає перевірку сертифіката сервера та його ланцюжка. Порівняно з `--cacert` втрачається автентифікація сервера і захист від MitM-атак: клієнт не може гарантувати, що з'єднався саме з легітимним вузлом, а не з атакером, який підсунув власний або чужий сертифікат.

## Завдання 5. Ціна нового з'єднання

**Прогноз** (записати до вимірювання). Скільки RTT мине до завершення кожного етапу:

| Етап | TLS 1.3, нове з'єднання | TLS 1.2, нове з'єднання | Повторне використання з'єднання |
|---|---|---|---|
| `time_connect` |`1 RTT` |`1 RTT` |`0 RTT` |
| `time_appconnect` |`2 RTT` (+1 на TLS 1.3) |`3 RTT` (+2 на TLS 1.2) |`0 RTT` |
| `time_starttransfer` |`3 RTT` (+1 на HTTP-запит) |`4 RTT` (+1 на HTTP-запит) |`1 RTT` |

Вивід кроків 5.2 і 5.3:

```text
0.091433 0.136698 0.185148 0.230475 0.230519 2 1
0.045456 0.090724 0.139381 0.184897 0.184947 2 1
0.045476 0.090659 0.140073 0.187195 0.187254 2 1
0.046738 0.091913 0.186615 0.231984 0.232051 2 1
0.045537 0.090665 0.184574 0.229877 0.229945 2 1
0.045425 0.090521 0.183824 0.229151 0.229207 2 1
0.045433 0.090578 0.139251 0.184664 0.184711 2 1
0.000016 0.000000 0.000000 0.045237 0.045293 2 0
0.000017 0.000000 0.000000 0.045362 0.045427 2 0

```

Медіани для нових з'єднань (у мс)
- TLS 1.3, нове з'єднання (рядки 1–3, беремо медіану — 2-й замір):
`namelookup` = `45.5`, `connect` = `90.7`, `appconnect` = `139.4`, `starttransfer` = `184.9`, `total` = `184.9`, `num_connects` = `1`.
- TLS 1.2, нове з'єднання (рядки 4–6, медіана — 5-й замір):
`namelookup` = `45.5`, `connect` = `90.7`, `appconnect` = `184.6`, `starttransfer` = `229.9`, `total` = `229.9`, `num_connects` = `1`.

| Запит | `namelookup` | `connect` | `appconnect` | `starttransfer` | `total` | `num_connects` |
|---|---|---|---|---|---|---|
| TLS 1.3, нове |`45.5` |`90.7` |`139.4` |`184.9` |`184.9` |`1` |
| TLS 1.2, нове |`45.5` |`90.7` |`184.6` |`229.9` |`229.9` |`1` |
| 5.3, перший запит |`45.4` |`90.6` |`139.3` |`184.7` |`184.7` |`1` |
| 5.3, другий запит |`0.0` |`0.0` |`0.0` |`45.2` |`45.3` |`0` |
| 5.3, третій запит |`0.0` |`0.0` |`0.0` |`45.4` |`45.4` |`0` |

RTT, визначений вимірюванням, і з якого значення його визначено: RTT ≈ 45.3 мс (визначено з різниці `time_starttransfer` - `time_appconnect` для нових з'єднань: `184.9` - `139.4` = `45.5` мс у TLS 1.3 та `229.9` - `184.6` = `45.3` мс у TLS 1.2, а також із часу відповіді повторних запитів без нового з'єднання: `45.2` і `45.4` мс).

1. Виразіть кожне виміряне значення через RTT. Де вимірювання відрізняється від цілого числа RTT і чим це пояснюється?

- TLS 1.3, нове: `namelookup` ≈ `1 RTT`, `connect` ≈ `2 RTT`, `appconnect` ≈ `3 RTT`, `starttransfer` ≈ `4 RTT` (тобто приріст `connect - namelookup` ≈ `1 RTT`, `appconnect - connect` ≈ `1 RTT`, `starttransfer - appconnect` ≈ `1 RTT`).

- TLS 1.2, нове: `namelookup` ≈ `1 RTT`, `connect` ≈ `2 RTT`, `appconnect` ≈ `4 RTT`, `starttransfer` ≈ `5 RTT` (приріст `appconnect - connect` ≈ `2 RTT`, `starttransfer - appconnect` ≈ `1 RTT`).

- 5.3 (повторне використання): 1-й запит — як нове TLS 1.3 (`1 / 2 / 3 / 4 RTT`); 2-й і 3-й запити — `0 / 0 / 0 / 1 RTT`. Відмінності від цілого числа RTT виникають через локальну обробку та джиттер (перший замір мав «холодний» старт `namelookup` ≈ `91.4` мс, крім того є затримки на DNS-запит до резолвера, процесорні витрати на криптографію/TLS і генерацію відповіді на сервері).

2. Чому `time_namelookup` не близький до нуля, хоча резолвер уже має ім'я в кеші? За яких умов він був би приблизно вдвічі більшим?

`time_namelookup` вимірює не лише влучання в кеш, а й мережевий обмін із DNS-резолвером (якщо запит іде до локального/віддаленого резолвера по мережі), плюс системні виклики та накладні витрати `curl`. Він був би приблизно вдвічі більшим, наприклад, при кеш-місі (резолверу доводиться робити рекурсивний запит до авторитетного сервера), при затримках/втратах пакетів до DNS-сервера або при подвійному запиті.

3. Сервіс виконує 200 послідовних запитів до цього сервера. Розрахуйте, скільки часу займе лише очікування мережі, якщо кожен запит встановлює нове з'єднання TLS 1.3, нове з'єднання TLS 1.2 і якщо всі запити йдуть через одне з'єднання.

Беремо RTT = 45.3 мс (і для нових з'єднань враховуємо time_starttransfer без namelookup, тобто мережеве очікування з'єднання + TLS + HTTP-запит/відповідь, або starttransfer як повний час до першого байта):

- Одне з'єднання (повторне використання): `200 × 1 RTT` ≈ `200 × 45.3 мс` ≈ 9.06 с (якщо ще додати перше встановлення ~`139.4` мс, буде ~`9.2 с`).
- Нове з'єднання TLS 1.3 на кожен запит: `200 × (184.9 - 45.5)` ≈ `200 × 139.4 мс` ≈ `27.88 с` (якщо рахувати від `0` з `namelookup` у кожному запиті: `200 × 184.9` ≈ 36.98 с).
- Нове з'єднання TLS 1.2 на кожен запит: `200 × (229.9 - 45.5)` ≈ `200 × 184.4 мс` ≈ 36.88 с (з `namelookup`: `200 × 229.9` ≈ 45.98 с).

## Висновки

**Що виявилося несподіваним.** Результат, який не збігся з очікуванням, і рядок виводу, де це видно: Сервери `f1.cs-202-22.lab` і `f4.cs-202-22.lab` повернули однакову помилку `curl` (`unable to get local issuer certificate`), але різні коди перевірки `openssl s_client` (`Verify return code: 20` у `f1` проти `Verify return code: 21` у `f4`), що вказує на різні причини.

**Яке питання залишилося без відповіді.** Що саме не вдалося пояснити; до якого рядка виводу це стосується; що вже перевірено і що з'ясувати не вдалося:

## Декларація використання ШІ

Використовувалися інструменти ШІ: так

<!-- Якщо так, заповнити таблицю: один рядок на кожне звернення, що вплинуло на звіт. Промпт наводити дослівно. -->

| № | Інструмент | Промпт (дослівно) | Що використано у звіті і що змінено самостійно |
|---|---|---|---|
| 1 |Gemini |Як перевірити ім'я віддаленого сервера (кількість входжень) для http, якщо у виводі воно не вказано? и чи потрібно взагалі? |Використано команду `grep -a -o 'front.cs-202-22.lab' /lab/work/t1-http.txt | wc -l` і знайдено точну кількість входжень |
| 2 |Gemini |Дивлячись на мої виводи та таблицю 4, скажи, Що має змінити власник сервера? |Використано відповідь |
| 3 |Gemini |Надай відповіді на запитання: 1.Виразіть кожне виміряне значення через RTT. Де вимірювання відрізняється від цілого числа RTT і чим це пояснюється?2.Чому time_namelookup не близький до нуля, хоча резолвер уже має ім'я в кеші? За яких умов він був би приблизно вдвічі більшим?3.Сервіс виконує 200 послідовних запитів до цього сервера. Розрахуйте, скільки часу займе лише очікування мережі, якщо кожен запит встановлює нове з'єднання TLS 1.3, нове з'єднання TLS 1.2 і якщо всі запити йдуть через одне з'єднання. |Винесено суть, змінено формулювання|

