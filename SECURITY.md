# Xavfsizlik siyosati

## Pillow 13.0.0

2026-12-25 kuni [GHSA-rr9w-vmjp-9cg9](https://github.com/advisories/GHSA-rr9w-vmjp-9cg9) va [CVE-2026-137940](https://www.cve.org/CVERecord?id=CVE-2026-137940) tekshirildi. GitHub 13.0.0 va undan eski versiyalarni ta’sirlangan deb ko‘rsatadi. Tuzatilgan versiya ko‘rsatilmagan. Lokal zanjir `webscan[pdf] → reportlab 4.5.1 → pillow 13.0.0`. Asosiy CLI ushbu qo‘shimchani talab qilmaydi.

Maxsus tasvir ustida ImageMath butun sonli bo‘lish yoki qoldiq amalini bajarganda jarayon to‘xtashi mumkin. WebScan va o‘rnatilgan ReportLab Python kodida shu chaqiruv aniqlanmadi. Lokal PDF eksporti o‘tdi, lekin bu kutubxonadagi nuqsonni bartaraf etmaydi. PDF kerak bo‘lmasa, toza muhitda `pip install .` yoki `pip install ".[workspace]"` ishlating. Ishonchsiz tasvirlarni qayta ishlamang.

O‘rnatilgan 55 ta tashqi paket versiyasi bo‘yicha pip-audit bitta advisory qaytardi. Istisno qo‘shilmadi. Mos tuzatish chiqqanda PDF eksporti, pip check va pip-audit qayta bajariladi. Ommaviy reliz tasdiqlanmagan.

## Zaiflik haqida xabar berish

WebScan’ning o‘zida xavfsizlik muammosi topsangiz, loyiha egasiga avval shaxsiy kanal orqali yuboring. Loyiha GitHub’da joylashtirilgan va private vulnerability reporting yoqilgan bo‘lsa, `Security` bo‘limidagi xususiy xabar shaklidan foydalaning. Ushbu nusxada alohida xavfsizlik email manzili ko‘rsatilmagan.

Xabarga WebScan versiyasi, operatsion tizim, ta’sir doirasi va takrorlash uchun minimal mahalliy fixture kiriting. Token, cookie qiymati, foydalanuvchi ma’lumoti va maxfiy target URL’larini olib tashlang. Maxfiy hisobotlar uchun ommaviy issue ishlatmang.

## Ishlatish va ma’lumotlar

- Faqat baholashga ruxsatingiz bor tizimlarni tekshiring. JSON konfiguratsiyasidagi `allowed_origins` qo‘shimcha scope nazoratini beradi. Ro‘yxat bo‘sh bo‘lsa, qo‘shimcha cheklov qo‘llanmaydi.
- Scope URL originiga asoslangan. DNS pinning yoki IP diapazoni bo‘yicha tarmoq siyosati joriy qilinmagan. Ishonchsiz foydalanuvchilardan URL qabul qiladigan xizmatga CLI’ni bevosita ulash scope modelidan tashqarida.
- HTTP sertifikat verifikatsiyasi yoqilgan. Sertifikat verifikatsiyasi muvaffaqiyatsiz bo‘lsa, TLS moduli diagnostika uchun sertifikatni alohida ulanishda o‘qishi mumkin. Bu ulanishda HTTP so‘rovi yuborilmaydi.
- HTTP sessiyasi Requests muhit sozlamalaridan, jumladan proksi va CA bundle sozlamalaridan foydalanishi mumkin. Native HTTP klienti avtomatik `.netrc` autentifikatsiyasini o‘chiradi. TLS moduli Python SSL kontekstidan foydalanadi.
- `--show-headers` cookie va authorization sarlavhalarini maskalaydi. URL, query, dalil va boshqa headerlarda maxfiy qiymatlar bo‘lishi mumkin. Hisobotni ulashishdan oldin mazmunini tekshiring. Mahalliy konfiguratsiya, muhit va `reports/` natijalarini Git’ga qo‘shmang.
- ZAP importi raw HTTP xabarlari va payloadlarni eksportga ko‘chirmaydi. Nmap importi host va port holatini berilgan XML manbasiga tayangan holda ko‘rsatadi.

Tashqi faol ijro holati [PENDING.md](PENDING.md) da. Hujjatda bajarilgan import adapterlari bilan jonli tekshiruvlar alohida qayd etilgan.

## Mahalliy workspace

Workspace faqat `127.0.0.1` ga bind qiladi. Django session va CSRF, host ro‘yxati, owner-scope querysetlar va 2 MiB upload cheklovi qo‘llanadi. Xususiy workspace katalogi, SQLite bazasi va key fayli mahalliy OS huquqlari bilan himoyalanishi kerak. SQLite shifrlash avtomatik ta’minlanmaydi.

Import raw HTTP, erkin evidence, title, request/response, izoh va error matnini SQLite’ga yozmaydi. Kelgan fayl vaqtinchalik fayl orqali parserga beriladi va parsing yakunlangach tozalanadi. Bu OS darajasida secure erase kafolati bermaydi. Projekt nomlari, label va origin foydalanuvchi kiritgan ochiq ish metama’lumotidir.

Reverse proxy yoki internetga ochish uchun [DEPLOYMENT](DEPLOYMENT.md) va [PENDING](PENDING.md) ga qarang.

## Workspace 0.5.0

Role enforcement obyekt queryseti va yozish amallarida tekshiriladi. Project admin a’zolik rolini o‘zi ko‘tara olmaydi. Session va CSRF oldingi yo‘l orqali ishlaydi. Tahlilga yuborilgan HTML hech qachon dashboard DOM’iga joylanmaydi. DOM dinamik matni `textContent` orqali chiziladi. SQLite ORM parametrli so‘rovlar ishlatadi. Import, report va backup uchun o‘lcham, format va fayl yo‘li chegaralari mavjud.

Job source tarmoqqa chiqmasdan strukturaviy HTML deklaratsiyalaridan foydalanadi va worker subprocess’iga workspace kalitini uzatmaydi. Import parseri tashqi XML entity va custom DTD’larni rad etadi. Standart audit saqlagichi raw request/response, parol, cookie, query yoki exception matnini qabul qilmaydi. Review izohlariga credential va maxfiy dalil kiritmang. Backup SQLite ma’lumotlarini saqlaydi va uni foydalanuvchi huquqi cheklangan katalogga yozish kerak.

Mahalliy session rejimi hostning loopback chegarasiga tayanadi. Internetda authentication throttling, TLS va secure-cookie deployment sinovi hali talab qilinadi.

## 0.6.0 tekshiruv chegaralari

| Yo‘nalish | Himoya yoki sinov |
| --- | --- |
| Authentication, RBAC, isolation | Django session, owner yoki aniq project membership queryseti, reviewer yozish huquqi, xabarnoma recipient ID va projectga qayta kirish tekshiruvi. Regressiyada boshqa akkauntning ID’si va a’zolikni olish sinovdan o‘tadi. |
| CSRF, XSS, session | SessionAuthentication CSRF, SameSite, HttpOnly session cookie, dashboard CSP va DOM `textContent`. HTML/PDF chiqishda matn escape qilinadi. Lokal HTTP rejimi uchun HTTPS reverse-proxy cookie xavfsizligi alohida tasdiq talab qiladi. |
| SSRF va scope | Workspace import va HTML worker oqimida target so‘rovi yo‘q. CLI same-origin redirectni tekshiradi va avtomatik netrc login yubormaydi. DNS pinning va CIDR qoidalari PENDING. |
| SQL injection va path traversal | Django ORM parametrlaridan foydalanadi. Workspace upload fayl nomi disk yo‘li sifatida ishlatilmaydi. Backup yangi katalog, oddiy fayl va kalit imzosini tekshiradi. |
| Import va resurslar | Xom payload saqlanmaydi. Nmap custom XML DTD/entity, chuqur yoki katta element daraxti rad etiladi. Import hajmi, observation soni, multipart va SQLite navbati chegaralangan. |
| Dependency va deploy | Docker smoke va platformalararo CI o‘tdi. Konteyner tarkibining alohida CVE auditi tasdiqlanmagan. |

## 0.7.0 audit chegarasi

Import va oflayn enqueue operatsiyalari writer tranzaksiyasi ichida project ruxsati va scope’ni qayta tekshiradi. ZAP site manzilidagi path va query CLI eksportida origin darajasiga tushiriladi. Retention API faqat ownerga sonlarni ko‘rsatadi. Mahalliy CLI authorization operatsion tizimdagi DB va key fayliga kirish huquqiga tayanadi. Import vaqtinchalik katalogi normal yakun yoki exception’da tozalanadi. Host jarayoni keskin o‘chganidan keyingi global temp katalogni tozalash alohida operatsion siyosatga tegishli.

Ushbu audit mahalliy fixture, real loopback va SQLite tekshiruvlariga tayanadi. Public deployment, uzoq muddatli OS resource quota hamda container image dependency auditi alohida qoladi.

## 0.10.0

Isolated native worker uchun checkpointlar maxsus private temporary
katalogda atomar yozilib, parent tugaganda olib tashlanadi. Raw HTTP
Response IPC orqali saqlanmaydi. JSON natijada avvalgidek URL va dalil
bo‘lishi mumkin; foydalanuvchi eksport fayllarini himoyalashi kerak.
Workspace CLI auto-import exact target va role’ni so‘rovdan oldin, scope
va account holatini import oldidan tekshiradi. API’dagi faol scan endpoint
yo‘q. OS jarayon to‘xtashini tasdiqlamasa hisobotda xato chiqadi.


## 1.0.0

1.0.0: Local lab default disabled; literal loopback, fixed port, root URL, explicit project scope, exact target identity, authorized account, no redirect/proxy/retry, 10s child deadline, 1MiB HTTP response, 2s post-run cooldown. HAR/DOM tahlili tarmoq ishlatmaydi; raw capture maxfiy bo‘lishi mumkin, workspace faqat sanitized report qabul qiladi. Batch import explicit local files va har bir item uchun account/role/scope nazoratini talab qiladi.

## 1.1.0 runtime boundaries

Browser lab faqat explicit loopback root va fixed static path, anonymous GET, qat’iy request/body/time budjet, offline context va browser sandbox bilan. Brauzer OS network namespace orqali izolatsiya qilingan deb hisoblanmaydi; faqat ishonchli o‘z laboratoriyangizda ishlating. SSLyze lab faqat fixed HTTPS loopback. pip-audit online lookup explicit rozilik talab qiladi, paket nomi/versiyasi advisory service'ga uzatiladi; audit hech narsa o‘rnatmaydi yoki tuzatmaydi. Workspace raw dependency nomlari, versiya/dalil va URL path/query'ni saqlamaydi. Batch file count va hajm chegaralari mavjud. Mixed manifest absolute/path traversal/symlink escape'ni rad etadi. Tashqi import manbasi faqat supplied evidence, verified exploit emas.
