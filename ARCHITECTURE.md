# WebScan arxitekturasi

`webscan` entry point Typer ilovasini ishga tushiradi. `scan` URL va konfiguratsiyani tekshiradi, modullarni tanlaydi va `core.scanner.run_scan` ga uzatadi. Scope so‘rov oldidan sxema, host va port bo‘yicha tekshiriladi. Agar HTTP moduli tanlangan bo‘lsa, barcha HTTP tahlilchilari bir xil yakuniy javob obyektidan foydalanadi. TLS tahlilchisi alohida TLS ulanishi orqali sertifikat va kelishilgan parametrlarni oladi.

| Qatlam | Vazifasi |
| --- | --- |
| `cli.py` | Argumentlarni o‘qish, modullar registri, progress, Rich natijasi, format tanlash va exit code. |
| `core/config.py`, `utils/url_validator.py` | JSON sozlamalari, URL va origin validatsiyasi, allowlist. |
| `core/http_client.py` | Requests sessiyasi, timeout, chegaralangan o‘qish, same-origin redirect, ulanish timeoutini takrorlash va so‘rov oralig‘i. |
| `core/scanner.py` | Tanlangan modullarni bir martadan ishga tushirish, modul xatosini qayd etish, takrorlangan natijalarni olib tashlash va davomiylikni hisoblash. |
| `core/models.py` | `Finding`, `ScanReport`, severity, confidence va status. |
| `modules/` | Javob, HTML yoki TLS dalilini baholovchi tahlilchilar. |
| `integrations/` | Nmap XML, ZAP Traditional JSON, Nuclei HTTP JSONL, Nikto ko‘p hostli JSON, SSLyze JSON, WhatWeb JSON va SQLMap results CSV adapterlari. |
| `reporting/` | Rich, JSON, CSV, HTML va ixtiyoriy ReportLab PDF eksporti. JSON hisobotini qayta o‘qish ham shu qatlamda. |

## Modullar qanday xulosaga keladi

| Modul | Kirish ma’lumoti va chiqarilgan xulosa |
| --- | --- |
| `headers` | HTTPS headerlari va bir nechta CSP siyosatining kesishuvchi ruxsatlari baholanadi. Server banneri kuzatuv sifatida, tanilgan HTTP 5xx traceback signali esa disclosure topilmasi sifatida qayd etiladi. |
| `cookies` | `Set-Cookie` atributlariga Domain mosligi, prefiks va Partitioned qoidalari qo‘llanadi. Expiration bo‘yicha o‘chirish ko‘rinishidagi cookie alohida belgilanadi. |
| `tls` | Ishonch tekshiruvi SAN identifikatsiyasiga tayangan. Sertifikatda SAN turi, server EKU, fingerprint va kalit dalillari qayd etiladi. Protokol va cipher qamrovi kelishilgan ulanish bilan chegaralangan. |
| `response-policy` | CORS qiymati va cache directive’laridan kuzatuv beradi. `Vary` bilan bog‘liq advisory uchun Origin’ga bog‘liq xatti-harakat mustaqil tasdiqlanmagan. |
| `html` | HTML manbasida generator, resurs sxemasi, integrity sintaksisi va submit override qoidalariga dalil beradi. Brauzer yoki subresource so‘rovi ishlatilmaydi. |
| Nmap importi | Yakunlangan XML hisobotdagi host va `open` port yozuvlarini inventarga o‘tkazadi. Servis usuli va ishonchi XML dalilidan olinadi. |
| ZAP importi | Traditional JSON alertlarining risk hamda confidence qiymatlarini WebScan modeliga moslaydi. Dalil ZAP qayd etgan instansiyalar soniga asoslanadi. |

## Natijalar oqimi

`Finding.status` tekshiruv natijasini, `severity` xavfni, `confidence` dalilga bo‘lgan ishonchni ifodalaydi. `ScanReport` target, kuzatilgan javob, vaqt, modullar, topilmalar, xatolar va qamrov chegaralarini saqlaydi. Severity statistikasi `WARNING` va `MISSING` natijalaridan hisoblanadi. `OBSERVED` inventar va boshqa informatsion kuzatuvlarda ishlatiladi.

Yangi HTTP tahlilchi mavjud `Response` obyektidan `list[Finding]` qaytaradi. CLI registri va modul testlari orqali integratsiya tekshiriladi. Yangi importer manba formatini validatsiya qiladi va mavjud tahlilchi natijasidek ko‘rinadigan mustaqil tasdiq yaratmaydi.

`module_coverage` modullar bo‘yicha bajarilgan, bajarilmagan, qo‘llanmaydigan va xatolik natijalarini saqlaydi. Eski JSON versiyasi bu maydonsiz ham o‘qiladi. Import qilingan hisobotlarda manba scope’i va cheklovlari hisobotga uzatiladi.

## Tarix, mahalliy tahlil va hajm chegarasi

`reporting/history.py` ixtiyoriy snapshot fayllarini saqlaydi va bir xil target URL natijalarini taqqoslaydi. `scanner_key` va `subject` topilmalarni modul va tekshirilgan resurs doirasiga bog‘laydi. `dataset_complete` tashqi yoki filtrlangan hisobotdan dalil yo‘qligi haqida asossiz xulosa chiqarmaslikka yordam beradi. Eski hisobotda bu maydon noma’lum bo‘lishi mumkin.

`inspect-html` HTTP so‘rovisiz avval saqlangan HTML yoki DOM manbasini mavjud HTML tahlilchisiga beradi. `utils/integrity.py` shu tahlilchi bilan SRI metama’lumoti parserini ulashadi va `sri` buyrug‘iga mahalliy baytlarni oqimda tekshirish imkonini beradi.

HTTP klienti javob chunk’larini bitta bufferga yozadi. HTML moduli tahlilga olinadigan deklaratsiyalar sonini cheklaydi va limitga urilganda modul qamrovi qisman bajarilgan deb qayd etiladi. Diagnostika izi tahlili javobning 64 KiB bilan chegaralangan qismiga tayangan.

## Mahalliy workspace

Django va DRF alohida optional qatlam. Mahalliy CLI skaneri workspace importsiz ham ishlaydi. Workspace `reporting/sources.py` orqali mavjud offline parserlardan foydalanadi va `reporting/scan_report.py` orqali xavfsiz snapshotni eksport qiladi. API’da tarmoqqa faol so‘rov yuboradigan scan endpoint yo‘q.

SQLite bog‘lanishi `User → Project → Target → Scan`. `Configuration` project scope’ini, `ScanModule` modul qamrovini, `ScanError` esa xatolar soni va kodini saqlaydi. `FindingRecord` target bo‘yicha review holatini, `FindingOccurrence` va `Evidence` scan bo‘yicha normallashtirilgan dalilni, `Report` esa qayta eksport qilinadigan maxfiylikka mos snapshotni saqlaydi. Tranzaksiya va unique constraint takroriy importni bitta scan bilan chegaralaydi.

Dashboard Django session va CSRF orqali project scope bilan cheklangan API’ni o‘qiydi. SQLite bazasida URL origin, foydalanuvchi bergan label, enumlar va rule katalogidan olingan dalil matni saqlanadi. Target va findingning xom identifikatori o‘rnida workspace key bilan hisoblangan HMAC ishlatiladi.

### 0.5.0 ma’lumot oqimi

- `access.py` loyiha owneri va aniq project a’zoligini tekshiradi. View’lar obyektni umumiy bazadan qidirishdan oldin shu querysetga cheklaydi. `Membership` global rol bermaydi.
- `declarations.py` yuklangan UTF-8 HTML’dan ko‘pi bilan 400 qator strukturaviy deklaratsiya oladi. Matn, kod, credential qiymatlari, xom URL va SRI digesti saqlanmaydi. Tashqi originlar pseudonimlanadi. Workspace origin nisbiy havola uchun asos bo‘ladi.
- `jobs.py` atomar state update orqali navbatdan ish oladi. `job_runner.py` CLI’dagi `inspect-html` ishlatadigan `DocumentSecurityScanner` bilan yangi subprocess’da tahlil qiladi. Tayyor JSON normallashtiriladi va scan, finding hamda report tranzaksiyada yoziladi. Deadline ishga olingan paytdan hisoblanadi, worker yo‘qolgan ish 90 soniyadan keyin aniqlanadi. Limitgacha olingan deklaratsiyalar saqlangan hisobotda qisman qamrov beradi.
- `AuditEvent` akkaunt login/logout’i, project va scope amallari, a’zolik, target, import, review va job o‘tishlarini saqlaydi. Audit qiymatlari tartiblangan enum, ID, miqdor va holatlardan iborat. Akkauntga tegishli login/logout hodisasi shu akkauntga ko‘rinadi, project hodisalari owner va ADMIN’ga ko‘rinadi.
- `core/cvss.py` FIRST CVSS 3.1 Base formulasi bo‘yicha reviewer kiritgan vektorni validatsiya va hisoblaydi. `core/standards.py` OWASP 2025 va ASVS 5.0.0 bog‘lanishini, `core/risk.py` CWE, RFC, W3C, MDN, confidence va remediation prioritizatsiyasini beradi. Mapping mosligi nazorat talabining bajarilganini bildirmaydi.
- `backup.py` SQLite online backup API orqali consistent snapshot oladi, schema/digest va kalit bilan HMAC imzosini tekshiradi. Restore faqat yangi katalogga yozadi, eski sessionlar va faol joblarni tiklangan nusxada tozalaydi.

Standartlar bo‘yicha rasmiy ta’riflar [OWASP Top 10:2025](https://top10.owasp.org/2025/), [ASVS 5.0 web frontend](https://github.com/OWASP/ASVS/blob/master/5.0/en/0x12-V3-Web-Frontend-Security.md), [ASVS 5.0 TLS](https://github.com/OWASP/ASVS/blob/master/5.0/en/0x21-V12-Secure-Communication.md) va [FIRST CVSS 3.1](https://www.first.org/cvss/v3-1/specification-document) hujjatlarida.

## 0.6.0 hardening

API v1 va legacy URL’lari bir xil view’larni ishlatadi. Workspace review tranzaksiyasi majburiy risk acceptance izohini, remediation sanasini, audit yozuvini va tegishli akkauntga xabarnomani birga yozadi. Xabarnomani o‘qish va ro‘yxatlash recipient hamda ayni paytdagi project a’zoligiga bog‘liq.

Risk trend SQLite’dagi finding occurrence yozuvlaridan kun, finding va severity bo‘yicha hisoblanadi. Bu saqlangan kuzatuvlar tarixi. `Configuration.assessment_profiles` faqat oflayn HTML job muddatlarini saqlaydi. Native HTTP timeout, redirect, retry va response limiti o‘z kuchida. Bloklangan DNS va socket chaqiruvlariga qat’iy umumiy deadline alohida qoladi.

## 0.7.0 hardening

Import SQLite writer qulfini olishdan oldin faylni o‘qib normallashtiradi. Qulf ichida scope va ruxsatni qayta tekshirib, scan, finding, occurrence va evidence yozuvlarini batch ko‘rinishda saqlaydi. Job enqueue ham qulf ichida ruxsat, scope, konfiguratsiya, capacity va duplicate constraint’ni ishlatadi. Worker signali flag orqali tekshiriladi. Ishlayotgan child to‘xtatiladi va navbat holati commit qilinadi. Abrupt crash’dan keyin eskirgan RUNNING yozuvlar navbatdagi operator/worker ishida aniqlanadi.

`retention.py` project uchun bitta o‘qish tranzaksiyasida candidate sonini hisoblaydi. Har target/manbaning eng so‘nggi skani va notificationga ulangan audit himoyalanadi. 0004 migratsiyasi yaqindagi scan va stale job qidiruvlariga composite indeks qo‘shadi.

## 0.8.0 yakuniy verifikatsiya

CLI `HTTPClient`, `TLSSecurityScanner` va `run_scan` ga bitta monotonic deadline uzatadi. TLS ulanishi va handshake oldidan qolgan vaqt qayta hisoblanadi. Sinxron resolver yoki bloklangan OS chaqiruvini to‘xtatish uchun alohida protsess chegarasi talab etiladi.

`retention.py` tasdiqni project, owner, UTC cutoff va tanlangan qatorlarning iziga bog‘laydi. CLI parolni tekshiradi. SQLite yozuv qulfi olingach, ruxsat va candidate to‘plami qayta tekshiriladi. Qatorlar hamda `RETENTION_APPLIED` auditi bitta tranzaksiyada yoziladi.

## 0.10.0 process-isolated native tahlil

`core/deadline.py` spawn worker orqali aynan avvalgi bitta javob va TLS
modullarini bajaradi. `run_scan` bosqich boshida va tugagach immutable
hisobot snapshot beradi. Worker himoyalangan vaqtinchalik katalogga
atomar JSON checkpoint yozadi. Parent raw Response yoki credential
obyektini IPC orqali qabul qilmaydi; worker tugamay qolsa so‘nggi to‘liq
checkpointni o‘qiydi va dataset_complete=false qiladi. Startup, cleanup
va eksportdagi OS kechikishi sababli butun CLI uchun qat’iy vaqt kafolati yo‘q.

CLI ixtiyoriy workspace importi so‘rovdan oldin account, rol va exact
target HMAC’ini tekshiradi. Report ayni import servisida qayta validatsiya,
redaction va idempotent saqlashdan o‘tadi. Yangi HTTP endpoint, tarmoq
scope’i yoki DB migratsiyasi yo‘q.


## 1.0.0

1.0.0: Local lab API → permission + registered root identity + explicit scope → serialized process-isolated native assessment → sanitized existing report importer. Standart rejim va WSGI’da faol emas. Browser capture moduli offline DOM/HARni mavjud ScanReport modeliga map qiladi; batch CLI har bir file uchun mavjud importer permission/scope nazoratini takrorlaydi.

## 1.1.0 integratsiya oqimi

`integrations/dependency_audit.py` Python distribution metadata yoki bounded advisory JSON'dan Finding hosil qiladi. `integrations/sslyze_lab.py` local HTTPS TLS tool subprocess stdout/file'ini cheklaydi va origin bilan solishtiradi. `integrations/browser_lab.py` spawned temporary worker, request mediator, isolated Chromium context va existing browser_capture parser'dan foydalanadi. Ular yagona ScanReport/renderer/normalized import qatlamini ishlatadi. Workspace batch API va CLI manifest har elementni existing transaction, role/scope va dedup orqali saqlaydi; bir item xatosi boshqa item natijasini yo‘q qilmaydi.

## Ko‘p sahifali CLI

`core/pages.py` barcha URLlarni tekshiradi, origin tekshiruvlari va har bir sahifa uchun `run_scan` ni umumiy muddat bilan chaqiradi. Har bir GET alohida sessiyada bajariladi. Vaqt tahlilchi ichiga kirishda o‘lchanadi. `reporting/pages.py` modul, tekshiruv identifikatori, subyekt, status, xavf va ishonch darajasi bo‘yicha guruhlaydi. Har bir kuzatuv sahifa va topilma indeksiga bog‘lanadi. Bir sahifali ScanReport sxemasi o‘zgarmaydi.

## Bir javob bo‘yicha korrelyatsiya

`core/scanner.py` modul chaqiruvini ishchi oqim ichida o‘lchaydi. Tashqi vosita va import vaqti `integrations/url_assessment.py` da hisoblanadi. `core/models.py` dagi `correlate_captured_headers` importdan oldin ma’lum qoida juftlarini CSP, framing, nosniff va referrer bo‘yicha bog‘laydi. Asosiy topilmaga boshqa manbaning identifikatori, manzili, holati, xavfi, ishonchi, dalili, tavsifi, tavsiyasi va havolasi qo‘shiladi. Bir manbadan bir nechta noaniq moslik bo‘lsa ular alohida saqlanadi.

## Lokal manbalar va tahlil tartibi

`core/discovery.py` HTMLParser va XML urlset orqali nomzodlarni ajratadi. Birinchi base href, relative resolution, normalizatsiya, origin, config va resurs chegaralaridan keyin manba hamda ko‘rib chiqish holati saqlanadi. Tasdiq fayli CLI uchun oddiy URL ro‘yxatidir. Har URL uchun HTTP javobi faqat bir marta olinadi, redirect va ulanishni qayta urinish mavjud transport siyosati bilan boshqariladi.

`core/scanner.py` GET, redirect va javobni o‘qish vaqtini http_seconds ga yozadi. Tahlilchilar ko‘pi bilan uchta ishchi oqimda, natijalar tanlash tartibida yig‘iladi. Umumiy muddat bo‘lganda parallel rejim rad etiladi. TLS origin uchun bir marta bajariladi. HTTP sessiyalar o‘rtasida cookie uzatilmaydi.

Ko‘p sahifada deadline berilmagan bo‘lsa ZAP bir xil origin javoblarini HAR orqali oladi. Bir xil final URL yoki yig‘indi 8 MiB dan oshganda avvalgi guruh yopiladi. Katta alohida javob uchun transport chegarasi amal qiladi. ZAP importi sendRequests=false. Alert URI aynan mos kelmasa sessiya xato bilan tugaydi, boshqa modullar saqlanadi. Sessiya vaqti origin.module_seconds.zap da bir marta yoziladi. Muddat berilganda ZAP har sahifada qolgan vaqt bilan ishlaydi. POSIX da ishga tushirilgan vositalar alohida process group bilan boshqariladi.

`finding_index` JSON topilmalari bilan tartibdosh, importda qayta hisoblanadi. Asl HTML-010, POL-005 va POL-006 HAR qoidalari saqlanadi. Shu kodlar bilan avval chiqarilgan forma va kesh deklaratsiyalari uchun canonical_rule mos ravishda HTML-014, POL-007 va POL-008. TLS va SSLyze, banner va WhatWeb o‘rtasida bog‘lanish alohida kuzatuvlarni va ishonch darajalarini saqlaydi. Global CVSS taxmini kiritilmaydi.
