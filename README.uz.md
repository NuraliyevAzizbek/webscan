# WebScan

[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)

[English](README.md) · **O‘zbekcha**

WebScan v1.1.1 ruxsat berilgan HTTP(S) sahifalarning konfiguratsiyasini baholaydi. CLI bir yoki bir nechta sahifadagi kuzatuvlarni manba va dalillari bilan saqlaydi. Ixtiyoriy Django paneli tekshiruv tarixini jamoa bilan ko‘rib chiqishga yordam beradi.

## Talablar va o‘rnatish

Python 3.10 yoki yangiroq va pip kerak. Quyidagi misollar macOS/Linux uchun. Windows PowerShell’da muhitni `.venv\Scripts\Activate.ps1` bilan faollashtiring.

```sh
python3 -m venv .venv
source .venv/bin/activate
python -m pip install ".[workspace,pdf]"
webscan version
webscan doctor
webscan modules
```

Faqat CLI uchun `python -m pip install .` yetadi. Chromium va SSLyze kerak bo‘lsa `python -m pip install ".[browser,tls-lab]"` va `python -m playwright install chromium` bajaring. ZAP, Nuclei va WhatWeb alohida o‘rnatiladi.

## Tez boshlash

Birinchi terminalda faqat sinov uchun ochiq fayllar joylangan katalogni ulashing. Loyiha ildizini server orqali tarqatmang.

```sh
demo=$(mktemp -d)
printf '%s' '<title>Local</title>' > "$demo/index.html"
mkdir "$demo/about"
cp "$demo/index.html" "$demo/about/index.html"
python -m http.server 8000 --bind 127.0.0.1 --directory "$demo"
```

Ikkinchi terminalda virtual muhitni faollashtiring. Natijalar uchun yangi katalog ishlating.

```sh
mkdir -p reports
webscan scan --help
webscan scan http://127.0.0.1:8000/ --profile quick --parallel --format json -o reports/scan.json
webscan report reports/scan.json --format html -o reports/scan.html
webscan report reports/scan.json --format csv -o reports/scan.csv
webscan report reports/scan.json --format pdf -o reports/scan.pdf
```

## Arxitektura va modul chegaralari

Typer komandalarini `cli.py` qabul qiladi. `core/` URL, ruxsat doirasi, transport va ijroni, `modules/` tahlilni, `integrations/` adapterlarni, `reporting/` eksportni boshqaradi. `workspace/` Django va REST API qismini ajratib turadi. [Arxitektura](ARCHITECTURE.md) oqimlar va ma’lumotlar modelini tushuntiradi.

| Rejim | Amaliy chegarasi |
| --- | --- |
| Direct URL | HTTP GET va HTTPS uchun TLS diagnostikasi. SSLyze va bir sahifali WhatWeb qo‘shimcha ulanishlar ochadi. Ular uchun `--confirm-authorized` va `--no-follow-redirects` kerak. |
| Passiv | Olingan javobdan header, cookie, HTML va cache siyosati o‘qiladi. Playwright, ZAP va Nuclei tanlansa, lokal nusxa tahlil qilinadi. |
| Offline | `discover`, `inspect-html`, `inspect-browser` va inventar importi berilgan fayllar bilan ishlaydi. |
| Import-only | `report --source-format` mavjud tashqi hisobotni o‘qiydi. Nmap XML, Nikto JSON va SQLMap CSV importida vositalar ishga tushmaydi. |
| Local-lab | Alohida `*-lab` buyruqlari belgilangan lokal muhit va vositalarga bog‘liq. Bajarilmagan tekshiruv muvaffaqiyat dalili bo‘la olmaydi. |

`--parallel` bitta javobni ko‘pi bilan uch ishchi bilan tahlil qiladi. Uni `--deadline` bilan birga berib bo‘lmaydi. Korrelyatsiya bir muammo bo‘yicha mos kuzatuvlarni guruhlaydi. Guruh soni va har sahifadagi kuzatuvlar soni turlicha bo‘lishi mumkin.

## Bir origindagi sahifalarni tekshirish

Faqat tekshirishga ruxsat berilgan manzillarni kiriting. Quyidagi misolda lokal HTTP server 8000-portda ishlashi kerak.

```sh
printf '%s\n' http://127.0.0.1:8000/ http://127.0.0.1:8000/about/ > pages.txt
webscan scan http://127.0.0.1:8000 --pages-file pages.txt
webscan scan http://127.0.0.1:8000 --pages-file pages.txt -sh --html --format json -o pages.json
webscan scan http://127.0.0.1:8000 --pages-file pages.txt --format html -o pages.html
```

Asosiy URL originni belgilaydi. Faqat ro‘yxatdagi sahifalar tartib bilan GET orqali olinadi. UTF-8 fayl 64 KiB gacha, har qatorda bitta to‘liq HTTP(S) URL, jami 1–20 ta. Bo‘sh va `#` bilan boshlangan qatorlar tashlab ketiladi. 20 qatorlik limit takroriy manzillarni ham hisoblaydi. Bir xil origin, path va query uchun GET bir marta bajariladi, fragment hisobga olinmaydi. Sxema, host, port va konfiguratsiyadagi ruxsatlar barcha qatorlar uchun oldindan tekshiriladi. Havolalar avtomatik ochilmaydi.

Kamida bitta HTTP moduli kerak. `--timeout` ulanishga, `--deadline` butun tekshiruvga tegishli. `--parallel` bitta javob tahlilchilariga taalluqli. TLS va alohida tanlangan `--sslyze --confirm-authorized` origin uchun bir martadan ishlaydi. SSLyze qo‘shimcha TLS ulanishlari ochadi. Faqat GET uchun `-sh --cookies --html --response-policy` tanlang. Tashqi vositalar bilan redirect o‘chirilgan bo‘lishi kerak.

Progress va statistika stderr oqimiga yoziladi. JSON ichida `origin`, `pages`, `unattempted`, `statistics`, `module_seconds` va `correlations` mavjud. Indekslar noldan boshlanadi. Modul vaqtiga sahifani yuklash kirmaydi. Xatoda qisman hisobot saqlanadi va chiqish kodi 1 bo‘ladi. HTTP 404 ham kuzatilgan javob hisoblanadi. URL va dalillar hisobotda qoladi, maxfiy qiymatlarni URL ga kiritmang.

Ko‘p sahifali rejim terminal, HTML, JSON, CSV va PDF bilan ishlaydi. PDF uchun ReportLab va `-o` kerak. HTML da xavf darajasi va modul filtrlarini ishlating. JSON sahifalar va guruhlarni saqlaydi. CSV, PDF va `--history` sahifa kuzatuvlarini umumiy ro‘yxatga chiqaradi. Saqlangan `webscan-pages-v1` JSONni `webscan report` bilan qayta eksport qilish yoki `webscan compare` orqali taqqoslash mumkin. Qamrov yetarli bo‘lmasa yo‘qolgan topilma tuzatilgan hisoblanmaydi.

WhatWeb, tashqi hisobotlarni scan ichiga qo‘shish, `--strict-deadline`, `--workspace-target` va `--show-headers` bir sahifali rejimda qoladi. Yig‘ma JSONni workspace ga alohida import qilish mumkin.

## Sahifalarni oldindan ko‘rib chiqish

Saqlangan UTF-8 HTML yoki XML sitemapdan foydalaning. Har bir fayl 1 MiB gacha, har manbada 2000 tagacha havola, yakuniy ro‘yxatda 20 tagacha URL qabul qilinadi. Buyruq tarmoqqa chiqmaydi. Misolda lokal fayllar va ko‘rsatilgan sahifalar oldindan mavjud bo‘lishi kerak.

```sh
webscan discover http://127.0.0.1:8000/ --html-file index.html --sitemap sitemap.xml
webscan discover http://127.0.0.1:8000/ --html-file index.html --sitemap sitemap.xml \
  --approve http://127.0.0.1:8000/about -o approved.txt
webscan scan http://127.0.0.1:8000 --pages-file approved.txt --profile quick
```

`--approve` ni har bir ko‘rib chiqilgan URL uchun takrorlang. Faqat topilgan aniq manzillar yangi faylga yoziladi. Mavjud fayl almashtirilmaydi. Boshqa origin, query, download, template va ayrim holat o‘zgartiruvchi yo‘llar chiqarib tashlanadi. Yo‘l nomi orqali server xatti-harakatini kafolatlab bo‘lmaydi. Foydalanuvchi URLlarning xavfsizligini va vakolatini tekshiradi. `discovered` va `approved` tahlil natijasi hisoblanmaydi.

## Profillar va lokal dalillar

| Profil | Nimalar ishga tushadi |
| --- | --- |
| `quick` | headers, cookies, response-policy |
| `standard` | Besh native modul, shu jumladan TLS |
| `passive` | To‘rt HTTP moduli, lokal Playwright, ZAP va Nuclei. Tashqi vositalar o‘rnatilgan bo‘lishi kerak |

Profilni native modullar ro‘yxati bilan birga bermang. Hech qaysi profil SSLyze yoki WhatWeb ni o‘zidan-o‘zi tanlamaydi. `webscan doctor` va `webscan modules` paket yoki executable mavjudligini ko‘rsatadi. Ishlash holatini tegishli test bilan tekshiring. URL adapterlari uchun `WEBSCAN_ZAP_BIN`, `WEBSCAN_NUCLEI_BIN`, `WEBSCAN_BUNDLE_BIN` va `WEBSCAN_WHATWEB_DIR` orqali ishonchli mutlaq yo‘lni ko‘rsating.

```sh
webscan dependencies --origin http://127.0.0.1:8000 --requirements requirements.txt
webscan dependencies --origin http://127.0.0.1:8000 --pipfile-lock Pipfile.lock
webscan dependencies --origin http://127.0.0.1:8000 --sbom bom.json
```

Mos ravishda `name==version`, Pipfile.lock ichidagi `default` aniq versiyalari va CycloneDX JSON `library` yozuvlari o‘qiladi. Import paketlarni o‘rnatmaydi, tashqi advisory xizmatiga murojaat qilmaydi. Lokal inventar masofaviy joylashtirishni isbotlamaydi.

## Passiv tekshiruvlar va modul vaqti

```sh
webscan scan http://127.0.0.1:8000 -sh -ck -html -rp
webscan scan http://127.0.0.1:8000 --pages-file pages.txt -sh -ck -html -rp -z -nu --no-follow-redirects --format json -o passive.json
```

Ikkinchi buyruq uchun ZAP va Nuclei lokal o‘rnatilgan bo‘lishi kerak. ZAP olingan javobning HAR nusxasini so‘rovni takrorlamasdan tahlil qiladi. Nuclei HTTP 200 javobi uchun 11 tagacha qat’iy offline qoidani ishlatadi. Nosniff qiymati, HTML/XHTML uchun CSP, Referrer-Policy, Permissions-Policy va tegishli framing hamda HTTPS DNS uchun HSTS sarlavhalari yo‘qligi tekshiriladi. COOP, COEP, CORP, Cache-Control mavjudligi va alohida cookie atributidagi SameSite=None kuzatuvdir. Moslik qaytmasa SKIPPED chiqadi. Import qilingan natijalar alohida qoladi.

Cookie nomi uning ehtimoliy vazifasini bildiradi. CSRF cookie uchun JavaScript orqali o‘qish zarur bo‘lishi mumkin. HttpOnly yo‘qligi bunday holatda kuzatuv sifatida beriladi. Forma manzili, meta referrer, resurs siyosati va kesh deklaratsiyalari statik tahlil qilinadi. Forma yuborilmaydi.

Terminal va HTML modul vaqtlarini soniyalarda ko‘rsatadi. JSON dagi `module_seconds` faqat boshlangan modullarni qamraydi. Ko‘p sahifali hisobotning yuqori darajasida vaqtlar modul bo‘yicha yig‘iladi. Parallel modullar vaqtlari yig‘indisi umumiy davomiylikdan oshishi mumkin.

## Konfiguratsiya va scope

`webscan config` standart qiymatlarni ko‘rsatadi. `webscan config --file scope.json` faylni validatsiya qiladi. `--target URL` target doirasini ulanishsiz tekshiradi. Quyidagi namunani ishlatish mumkin.

```json
{
  "require_scope": true,
  "allowed_origins": ["http://127.0.0.1:8000"],
  "modules": ["headers", "cookies", "response-policy", "html"],
  "timeout": 5,
  "follow_redirects": true,
  "max_redirects": 3,
  "max_response_size": 5242880,
  "connect_retries": 1,
  "request_interval": 0.5
}
```

- `allowed_origins` sxema, host va portni solishtiradi. Doiradan tashqaridagi manzil ulanishdan oldin rad etiladi. Bo‘sh ro‘yxat qo‘shimcha origin cheklovisiz bitta targetni qabul qiladi. Takrorlangan JSON maydonlari xato hisoblanadi. `require_scope: true` bo‘sh allowlistni rad etadi. Ekvivalent IPv6 yozuvlari bitta origin sifatida taqqoslanadi.
- Redirectlar faqat bir xil origin doirasida kuzatiladi. Kuzatiladigan redirect tanasi o‘qilmaydi, yakuniy javob tanasiga hajm chegarasi qo‘llanadi.
- `timeout` HTTP va TLS socketlariga uzatiladi. `--deadline 5` yoki JSON `"deadline": 5` ixtiyoriy kooperativ umumiy budjet beradi. HTTP so‘rovi, TLS connect va handshake timeout’lari qolgan budjetga qisqaradi. Oddiy rejim kooperativ qoladi. Ixtiyoriy process-isolated rejim uchun `--deadline 10 --strict-deadline` bering. Unda worker startup ham budjetga kiradi; parent ishni tugatadi, tugallangan checkpointlarni saqlaydi. Process cleanup va eksport qo‘shimcha vaqt olishi mumkin. `--show-headers` strict rejimda mavjud emas.
- `connect_retries` GET va HEAD ulanish timeoutidan keyingi takroriy urinishlar soni. Standart qiymat `0`. `request_interval` bitta HTTP klientidagi ketma-ket so‘rovlar boshlanishi orasidagi minimal soniyalarni belgilaydi.
- CLI’dagi `--timeout`, `--module`, `--max-response-bytes`, `--follow-redirects` va `--no-follow-redirects` konfiguratsiyadagi mos qiymatdan ustun turadi.

## Mahalliy tarix va taqqoslash

```sh
webscan scan http://127.0.0.1:8000 --history ./reports
webscan history ./reports --limit 10
webscan compare ./reports/BEFORE.json ./reports/AFTER.json --json
```

`--history` ixtiyoriy. Yangi fayl har bir skanning filtrlanmagan nusxasini saqlaydi, jumladan skan xatolari va qamrovni. Katalogga saqlangan haqiqiy fayl nomlarini `webscan history` orqali oling. Tarix fayllarida URL va tahlil dalillari bo‘lishi mumkin.

`compare` bir xil target va mos yakuniy URL uchun xavf, status va confidence o‘zgarishini ko‘rsatadi. Takroriy HTML dalillari va cookie tartibining o‘zgarishi topilmaning sun’iy ko‘payishiga olib kelmasligi uchun resurs yoki cookie scope’i hisobga olinadi. `NO_LONGER_OBSERVED` shu skanda dalil qayta kuzatilmaganini bildiradi. Module tekshirilmagan yoki eski/filtrlangan hisobotda dalil yetarli bo‘lmasa, natija `UNVERIFIED_*` bo‘ladi.

## Ixtiyoriy mahalliy workspace

```sh
webscan workspace init
webscan workspace create-user analyst
webscan workspace serve
```

Boshqa terminalda `webscan workspace work` ishga tushiring. Brauzerda `http://127.0.0.1:8766/` ni oching. Dashboard’da project a’zoligi, asset inventari, finding review va CVSS 3.1 Base, standartlar matritsasi, audit, scan taqqoslash va portfel hisobotlari mavjud. Panelda tuzatish muddati, shaxsiy xabarnomalar, 30 kunlik kuzatuv dinamikasi, oflayn profillar va inglizcha/o‘zbekcha navigatsiya qo‘shildi. **Offline jobs** bo‘limida saqlangan target uchun mahalliy HTML faylni yuboring. Tahlil HTML deklaratsiyalari bilan cheklangan va natija scan tarixiga tushadi.

`serve` mahalliy ishlanma va tekshiruv serveridir. Gunicorn va Compose konfiguratsiyasi, zaxira olish hamda xavfsiz restore komandalari [DEPLOYMENT.md](DEPLOYMENT.md) da. Retention uchun `webscan workspace retention-plan --project 1` rejasini ko‘ring. O‘chirish uchun alohida buyruq, yangilanmagan qisqa muddatli tasdiq va loyiha egasining paroli kerak. API rollari va endpointlar [API_DOCUMENTATION.md](API_DOCUMENTATION.md) da.

REST API manzili `http://127.0.0.1:8766/api/`. Django sessiyasi, yozish uchun CSRF va loyiha ruxsatlari talab qilinadi. Workspace importida loyiha va target mosligini tekshiring. API orqali ixtiyoriy URL skaneri ishga tushirilmaydi.

## Sinov va paket

```sh
python -m pip install ".[dev,workspace,pdf,quality]" build
python -m pip check
python -m pytest -q -rs
python -m coverage run -m pytest -q -rs
python -m coverage report
python -m build
```

[Sinov qo‘llanmasi](TESTING.md) ixtiyoriy vositalar va loopback sinovlarini ajratadi. [Reliz tekshiruvi](RELEASE_VERIFICATION.md) joriy natijalarni, [PENDING](PENDING.md) ochiq masalalarni ko‘rsatadi.

## Xavfsizlik va mas’uliyat

Faqat egasi aniq ruxsat bergan URL va vositalarni ishlating. GET ham server holatini o‘zgartirishi mumkin. Origin tekshiruvi DNS yoki tarmoq izolyatsiyasini kafolatlamaydi. Port, versiya yoki header kuzatuvi zaiflikni o‘zi tasdiqlamaydi. URL, HAR, tarix, baza va eksportlarni maxfiy saqlang. Avtomatik niqoblash erkin matndagi barcha sirlarni aniqlay olmaydi. [Xavfsizlik siyosati](SECURITY.md) va [o‘zgarishlar](CHANGELOG.md) bilan tanishing.

## Litsenziya

WebScan [MIT litsenziyasi](LICENSE) asosida tarqatiladi. Copyright (c) 2026 Azizbek Nuraliyev. Uchinchi tomon kutubxonalari o‘z litsenziyalarini saqlaydi.
