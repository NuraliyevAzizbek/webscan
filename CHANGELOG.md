# O‘zgarishlar

## Unreleased

- WebScan uchun MIT litsenziyasi tanlandi. LICENSE wheel, sdist va Docker yig‘ilishiga kiritildi. Uchinchi tomon litsenziyalari o‘zgarmadi.

- [GitHub Actions 51659384389](https://github.com/NuraliyevAzizbek/webscan/actions/runs/51659384389) · `e97b05b` · 9/9. Ubuntu, macOS, Windows, Python 3.10/3.13, Chromium, SSLyze va Docker sinovlari o‘tdi.
- Inglizcha README, o‘zbekcha README.uz, beshta lokal ekran tasviri va yangilangan yo‘l xaritasi tayyorlandi. PDF dependency bo‘yicha ochiq advisory [SECURITY.md](SECURITY.md#pillow-1300) da.

- Python 3.10 da katta HTML topshirig‘i worker stdin oqimida qolib ketmasligi uchun uzatish bir marta bajariladi. Bekor qilish va deadline saqlandi.
- Ubuntu CI Chromium sandboxini oldindan tekshiradi. AppArmor cheklovi aniqlansa, faqat sinov brauzeriga vaqtinchalik user namespace ruxsati beriladi.

- Takroriy importda faol hisob va loyiha ruxsati qayta tekshiriladi. HTTP transporti dastlabki URL va kutish muddatini tekshiradi.
- XML sitemap tuzilishiga chegara qo‘yildi. Eksport, diagnostika va tarixda maxfiy qiymatlarni yashirish kuchaytirildi.
- CI’da Django migratsiyalari va alohida Chromium hamda SSLyze sinovlari tekshiriladi.

- Lokal HTML/sitemap ko‘rigi, aniq URL tasdig‘i, takroriy GETni cheklash, quick/standard/passive profillari va vosita diagnostikasi.
- HTTP va modul vaqtlari, offline ZAP batch, Nuclei deklaratsiya qoidalari, Chromium va HAR inventari, cookie muddati va iframe sandbox kuzatuvlari.
- JSON topilma indeksi va sahifa guruhlari, HTML filtrlari, yig‘ma CSV/PDF va tarix, minimallashtirilgan workspace importi.
- requirements, Pipfile.lock hamda CycloneDX kutubxona inventari. Tashqi vosita yo‘llarini muhit orqali boshqarish.

- Sessiya va CSRF cookie belgilari ajratildi. CORP, meta referrer, parolli forma manzili va kesh deklaratsiyalari tahlili kengaydi.
- Nuclei offline qoidalari, bitta javob bo‘yicha native/ZAP/Nuclei korrelyatsiyasi va individual modul vaqtlari qo‘shildi.

- `scan --pages-file` bir origindagi 20 tagacha sahifani tekshiradi. Modul vaqtlari, sahifa dalillari, bog‘langan topilmalar va umumiy statistika HTML hamda JSON hisobotlarda saqlanadi.

### 1.1.0

- SSLyze fixed loopback TLS inventory, real local certificate/protocol integration test.
- Opt-in mediated offline Chromium lab, bounded anonymous local GET, DOM va SRI byte evidence; browser runtime acceptance alohida.
- Joriy Python package inventory, consent-gated pip-audit launcher va pip-audit/Trivy JSON normalization.
- Dashboard multipart batch va CLI mixed-source manifest; per-file failure, dedup, explicit permission.
- Sanitized local lab provenance, nested PDF metadata, comparison empty state, scrollable table headers.
- Extended integration va non-root container smoke CI configuration, runtime status alohida.

### 1.0.0

- Explicit opt-in local lab dashboard: fixed loopback root origin, RBAC, explicit scope, no redirects/proxy, isolated deadline, sanitized automatic storage.
- Oflayn DOM/HAR orqali aniq base64 resource baytlarining SRI taqqoslanishi va passiv CORS capture kuzatuvlari.
- Authenticated `workspace import-batch`: 1–20 ta bir xil manba formatidagi report, dedup va per-file partial failure.
- Katta target inventarida offline job formasi uchun boshqa target ID kiritish imkoniyati.
- Release artefaktlari, sinov va yangilash yo‘riqnomalari.


### 0.10.0

- Native `scan` va `tls` uchun ixtiyoriy process-isolated `--strict-deadline`; atomar JSON checkpoint, child termination va qisman qamrov.
- Native CLI natijasini `--workspace-target` va `--username` orqali avtomatik import qilish; exact target tekshiruvi, autentifikatsiya va privacy-aware importer.
- Workspace CLI importida deaktivatsiyalangan account va database busy holatlari tekshirildi.
- Projects jadvalida scope tahriri va Scan history jadvalida JSON yuklab olish.
- Jonli loopback HTTP/HTTPS hamda haqiqiy spawned-process timeout fixture’lari.

### 0.9.0

- Faqat aniq loopback laboratoriya portlari uchun `nmap-lab` CLI inventari, timeout, XML saqlash va ixtiyoriy autentifikatsiyalangan workspace importi. Nmap runtime sinovi hali ochiq.
- `workspace import-report` orqali mavjud barcha import formatlarini CLI’dan autentifikatsiya, role, target scope va dedup bilan qabul qilish.
- Terminalda bo‘sh finding jadvali va hisobot xatolari hisoblagichi tuzatildi.
- SRI noto‘g‘ri digest uzunligini haqiqiy baytlar mos kelmasligidan ajratadi.
- Workspace’da ma’lum native rule’lar uchun statik, maxfiy dalilsiz nomlar kengaytirildi; scope va job profili bo‘yicha izohlar qo‘shildi.

### 0.8.0

- HTTP va TLS connect/handshake uchun umumiy kooperativ budjet. Muddati tugagan TLS fazasi `NOT_TESTED` bo‘ladi va ochilgan socket yopiladi.
- Project owner paroli va qisqa muddatli tasdiq bilan tranzaksion SQLite retention. Nomzodlar o‘zgarsa reja qayta olinadi. O‘chirish va audit bitta tranzaksiyada.
- Compose security option’i YAML parserlarida barqaror o‘qilishi uchun qo‘shtirnoqqa olindi.
- CI build alohida katalogdan yig‘ilgan wheel’ni tanlaydi. Workspace CLI retention help va Windows Chromium fixture’dagi executable yo‘li tekshirildi.

### 0.7.0

- Native CLI uchun ixtiyoriy kooperativ deadline, qisman natijalar va tugallanmagan modul belgilari.
- SQLite import batch yozuvlari, yozuv qulfidan keyin scope va role validatsiyasi, parallel worker sinovlari, cooperative shutdown va stale reaper chegarasi.
- Project owner API’si hamda mahalliy CLI uchun read-only retention preview va backup inventari.
- ZAP importidan target URL path/query qiymatlari olib tashlandi. Import source metadata parser darajasida yoziladi.
- Scan tarixi va stale job qidiruvi indekslari, 2 000/10 000/50 000 yozuvli benchmark, topshirish qo‘llanmasi.

### 0.6.0

- API v1, OpenAPI, bir xil v1 xato formati va eski endpointlar bilan moslik.
- Finding tuzatish muddati va overdue filtri, audit orqali bog‘langan shaxsiy xabarnoma, risk acceptance izohi.
- Project oflayn baholash profillari, 30 kunlik observation trendi, risk-trend hisobot profili va comparison filtrlari.
- O‘zbekcha/inglizcha dashboard navigatsiyasi va asosiy boshqaruvlar, yuklanish indikatori, klaviatura fokusi.
- HTTP uchun avtomatik netrc loginni o‘chirish, Nmap XML struktura chegaralari, tashqi import yozuv limitlari.
- HTML object, video poster va track deklaratsiyalari, katta SRI metama’lumoti chegarasi va o‘rganish qo‘llanmasi.

### Qo‘shildi

- 0.5.0 workspace uchun project rollari, audit jurnali va CSV, asset inventari, finding assignment hamda review tarixi.
- Offline HTML deklaratsiyalari tahlili uchun SQLite navbat, subprocess worker, deadline, cancellation va avtomatik report.
- Qo‘lda CVSS 3.1 Base, OWASP Top 10:2025 va ASVS 5.0.0 qamrov matritsasi.
- Project va asset uchun portfolio profillari hamda JSON, HTML, CSV va PDF eksporti.
- SQLite backup, HMAC/digest tekshiruvi, yangi katalogga restore. Non-root Gunicorn/Compose konfiguratsiyasi.

- macOS Apple Silicon, Linux va Windows uchun GitHub Actions test matritsasi. Ish oqimi sdist va wheel yig‘adi, wheeldan paketni o‘rnatadi va CLI hamda testlarni ishlatadi.
- Arxitektura, xavfsizlik, contributor yo‘riqnomasi, roadmap va PENDING hujjatlari.
- Sdist tarkibiga loyiha hujjatlari va test fixture’lari kiritildi.

### Tuzatildi

- Workspace ortiqcha raw HTML va raw import dalillarini yozmasdan oflayn natija manbasini saqlaydi.
- Qabul qilingan xavf, false positive va hal qilingan findinglar open severity ko‘rsatkichidan chiqariladi.

- CLI banneri va HTTP User-Agent endi o‘rnatilgan paket versiyasini ishlatadi.
- JSON konfiguratsiyasida takrorlangan maydonlar rad etiladi. Ikkinchi `allowed_origins` oldingi scope ro‘yxatini jim almashtira olmaydi.
- `.gitignore` virtual muhit zaxirasi va lokal hisobot katalogini alohida qamrab oladi.

## 0.4.0 mahalliy build

- Optional Django REST workspace, SQLite migratsiya, maxfiylikka mos idempotent import va real dashboard.
- Loyiha scope’i, target, finding review, avtomatik reopened holati, history, compare va hisobot yuklash.
- Qisman saqlanadigan skan cancellation, source attribution, risk va confidence taqsimoti, tasdiqlangan xavfsizlik manbalariga havolalar.
- Cross-origin isolation header kuzatuvi, report JSON duplicate-key himoyasi va qo‘shimcha secret header redaction.
- Workspace auth, CSRF, owner-scope, migratsiya, redaction va packaging uchun testlar va qo‘llanmalar.
- Referrer siyosati Chromium login formasining same-origin CSRF tekshiruviga moslandi.

## 0.3.0 mahalliy build

- Opt-in skan tarixi, modul qamroviga tayangan hisobot taqqoslash, barqarorroq finding identifikatsiyasi va takroriy dalillarni yig‘ish qo‘shildi.
- Mahalliy HTML yoki DOM faylini tahlil qilish va eng kuchli e’lon qilingan SRI algoritmiga qarshi lokal faylni tekshirish qo‘shildi.
- CSP’da disjoint broad source ro‘yxatlari va bo‘sh object directive’lari, cookie nom heuristikasi va shared-cache syntax qoidalari tuzatildi. HTTPS so‘rovini yozish va verifikatsiya qilingan TLS ulanishi natijada alohida ko‘rsatiladi.
- JSON stack izlari, debug headerlari va plaintext Basic challenge dalillari qo‘shildi. HTTP buffer va HTML deklaratsiya chegarasi resurs sarfini kamaytiradi.
- SQLMap CSV importi, eski Nikto yagona host obyektiga moslashuv va WhatWeb’dagi son ko‘rinishidagi versiyalar qo‘shildi.
- Ixcham terminal, HTML/PDF metama’lumotlari, ulanishsiz scope preview va CLI’dan javob hajmini sozlash yaxshilandi.

## 0.2.0 mahalliy build

- HSTS birinchi headerni va IP literal istisnosini hisobga oladi. CSP bir nechta enforced ro‘yxatni birgalikda baholaydi. HTTP 5xx diagnostic markerlari va HTML generator kuzatuvi qo‘shildi.
- Cookie o‘chirish, Domain mosligi, prefiks va Partitioned qoidalari, CORS Vary tekshiruvi, HTML SRI sintaksisi va submit override qamrovi kengaydi.
- TLS SAN turi, server EKU, fingerprint va kelishilgan CBC kuzatuvi bilan kengaydi.
- `module_coverage`, IPv6 origin kanonizatsiyasi va `require_scope` qo‘shildi.
- Nuclei HTTP JSONL, Nikto ko‘p hostli JSON, SSLyze protokol JSON va WhatWeb texnologiya JSON importlari qo‘shildi. Nmap XML umumiy hisobot eksportiga ulandi.
- Xususiy CA va mos/mos kelmaydigan SAN bilan jonli HTTPS regression testlari qo‘shildi.

## 0.1.0

- Typer CLI, Requests HTTP klienti, scope konfiguratsiyasi va Rich hisobot.
- HTTP headers, cookies, TLS va sertifikat, response policy va HTML tahlili.
- JSON, CSV, HTML va ixtiyoriy PDF eksporti.
- Nmap XML inventari va OWASP ZAP Traditional JSON hisoboti importi.
