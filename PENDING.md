# Qolgan ishlar va qabul mezonlari

## 1.1.1 reliz qarori · 2026-12-25

- **PENDING** PDF muhitida Pillow 13.0.0 uchun GHSA-rr9w-vmjp-9cg9 ochiq. Tuzatilgan versiya chiqqanda pip-audit va PDF testlarini takrorlash yoki qoldiq xavf bo‘yicha qarorni hujjatlashtirish kerak.
- **NOT TESTED** Masofaviy GitHub Actions, boshqa platformalar va ushbu auditda Docker. Bu nusxada Git tarixi va LICENSE yo‘q. Litsenziya bo‘yicha qaror egaga tegishli.
- **PARTIAL** CI Ruff va mypy qamrovi cheklangan. Keng Ruff tekshiruvi 206 signal va formatlash uchun 49 fayl ko‘rsatdi.
- Quyidagi rivojlantirish bandlari tarixiy. Yangi funksiya bu relizga kirmaydi. Joriy test dalili [reliz tekshiruvida](RELEASE_VERIFICATION.md).

**PENDING** amalga oshirilmagan ishni, **PARTIAL** ishlaydigan qismi bor yo‘nalishni, **NOT TESTED** ijro muhiti natijasi olinmagan implementatsiyani bildiradi. **COMPLETED** holati oddiy foydalanish yo‘li, xato boshqaruvi, hujjat va test bilan tasdiqlangan qismlarga qo‘yiladi.

## Native tahlil va import

| Funksiya | Status | Mavjud implementatsiya | Yetishmayotgan qism va sabab | Dependency | Yetishmayotgan sinov va qabul mezoni |
| --- | --- | --- | --- | --- | --- |
| Workspace’dan jonli target tahlili | COMPLETED (fixed local lab) | Explicit opt-in Local lab dashboard, native modules, role/scope, bounded process, avtomatik sanitized report | Umumiy arbitrary remote dashboard runner release scope’dan tashqarida | Core va Django | Haqiqiy loopback HTTP, ruxsatsiz, noto‘g‘ri scope va DB natijasi sinovdan o‘tdi |
| Nmap mahalliy laboratoriya CLI | PARTIAL | `nmap-lab` faqat 127.0.0.1 va oldindan belgilangan TCP portlar, timeout, XML hamda ixtiyoriy workspace importi | 1.0.0 Mac laboratoriyasida foydalanuvchi 8765/tcp ochiq portni topib workspace importini tasdiqladi; servis nomi port-jadvalidagi taxmin | Nmap | 1.1.0 Linux muhitida Nmap binari yo‘q; Mac 1.0.0 real natija mavjud |
| Umumiy Nmap, ZAP, Nuclei, Nikto, SSLyze, WhatWeb va SQLMap faol ijrosi | PENDING | Offlayn import; Nmap uchun alohida cheklangan laboratoriya CLI | Ixtiyoriy targetlarga umumiy faol runner mavjud emas | Tegishli tool runtime’lari | Alohida scope va qabul mezonlari |
| Adapter variantlari | PARTIAL | Yettita format, hajm chegaralari va normalizatsiya | ZAP boshqa shablonlari, Nuclei HTTP’dan boshqa protokollar, SSLyze to‘liq sertifikat deployment, eski Nikto va SQLMap custom formatlar | JSON, JSONL, XML va CSV format namunalari | Har format versiyasi uchun ijobiy va buzilgan fixture, provenance saqlanishi |
| CORS dinamik baholash | PARTIAL | Bitta ko‘rilgan javob va supplied HAR’dagi distinct origin/preflight metadata | Brauzer enforcement, authorization va to‘liq origin/method/header policy tasdiqlanmaydi | HAR | Offline fixture o‘tdi; faol request generatsiyasi mavjud emas |
| Full TLS inventari | PARTIAL | Bitta kelishilgan protokol, cipher va sertifikat, SSLyze importi | 1.1.0 SSLyze fixed local lab TLS versiyalari va cipher inventari jonli sinovdan o‘tdi; full application TLS compliance emas | SSL, cryptography, SSLyze formatlari | Ruxsatli capture’da protokol qamrovi va noma’lum holatlar |
| Dinamik DOM va tarmoq SRI | PARTIAL | Statik HTML, lokal SRI va supplied DOM/HAR exact base64 bytes taqqoslash | 1.1.0 bounded browser-lab implementatsiyasi bor, Chromium runtime NOT TESTED; full enforcement tasdiqlanmaydi | DOM, HAR, hashlib | Match/mismatch/partial/mixed HAR regressiyalari o‘tdi |
| Native umumiy deadline | PARTIAL | Kooperativ deadline va yangi ixtiyoriy process-isolated `--strict-deadline`, atomar checkpoint va child termination | OS startup/cleanup/eksport qat’iy devor-soati kafolati emas; Mac/Windows runtime va maxsus DNS bloklanish sinovi ochiq | Python multiprocessing, Requests/SSL | Linux loopback, bloklangan child va simulyatsiya qilingan resolver fixture o‘tdi; Mac/Windows va real bloklangan resolver sinovi qolgan |
| Tarmoq scope | PARTIAL | Origin allowlist va same-origin redirect | CIDR va DNS pinning qo‘shilmagan | OS resolver va transport | IPv4/IPv6, rezolyutsiya o‘zgarishi va redirect regressiyalari |

## Workspace, hisobot va boshqaruv

| Funksiya | Status | Mavjud implementatsiya | Yetishmayotgan qism va sabab | Dependency | Yetishmayotgan sinov va qabul mezoni |
| --- | --- | --- | --- | --- | --- |
| Backup retention va fizik tozalash | PENDING | SQLite uchun egasi tasdiqlaydigan retention, backup kataloglarini dry-run tekshirish | Backup fayllarini o‘chirish va fizik SQLite sahifalarini tozalash alohida operator siyosatini talab qiladi | SQLite, fayl tizimi va backup siyosati | Alohida tasdiq, recovery testlari, nusxa yaxlitligi va fizik tozalash chegaralarini tasdiqlash |
| Risk trend va remediation chuqurligi | PARTIAL | Saqlangan assessment occurrence trendi, due sanasi va audit | Kundalik open-backlog snapshot, risk acceptance expiry va due reminder scheduler yo‘q | SQLite tarix modeli va worker | Missing-date gap, ko‘p target dedup, expiry va rejalashtirilgan reminder regressiyasi |
| Xabarnoma va profil boshqaruvi | PARTIAL | Assignment/due/status in-app, role-scoped offline deadline profillari | Yetkazish integratsiyalari, concurrent profile PATCH merge va boshqa skan profillari yo‘q | Django, SQLite va notification scheduler | Takroriy yetkazish, cross-project policy, version conflict sinovi |
| Katta inventar va accessibility | PARTIAL | Pagination, tahrirlash formasi, fokus, dark/light, asosiy o‘zbek UI | 100 dan oshgan job targetlari uchun qo‘lda ID kiritish mavjud; qidiriladigan selector, barcha izohlarning tarjimasi va formal accessibility audit qolgan | Chromium va ekran o‘quvchi | Katta project fixture, ikki til bo‘yicha to‘liq form/page va assistive texnologiya sinovi |
| To‘liq OpenAPI javob modellari | PARTIAL | v1 yo‘llari, input/query, pagination va xato sxemasi | Barcha nested report domain modellari hamda tashqi schema validator tekshiruvi yo‘q | OpenAPI 3.0.3 va validator | Sxema validator va amaldagi API javoblariga contract fixture |
| CVSS va standart qamrovi | PARTIAL | CVSS 3.1 Base, NOT_SCORED, qisman OWASP/ASVS va tekshirilmagan holatlar | Temporal/Environmental metrikalar va qo‘shimcha rule mapping yetarli dalil talab qiladi | FIRST, OWASP va turli fixture | Rasmiy vektorlar, manbasi tasdiqlangan ID va qamrov holatlari |
| Bir nechta worker va barqaror yuk | PARTIAL | SQLite atomar claim, ikki parallel worker bilan sinov, abrupt crash va stale recovery | Uzoq davomli ko‘p writer stress, OS xotira kvotasi va cancellation paytida qisman findinglar yo‘q | SQLite, OS worker limiti | Uzoq muddatli ko‘p worker, time/memory stress va holat yaxlitligi |
| Import dalili va dedup variantlari | PARTIAL | CLI batch/manifest va dashboard batch import, manba yorlig‘i, redaction, normallashtirilgan finding ID va idempotent fayl importi | Bayt bo‘yicha farqlangan lekin semantik bir xil ketma-ket reportni bitta baholash deb aniqlash va xom dalil retention siyosati yo‘q | SQLite va manba vaqt provenance’i | Turli timestamp/origin formatlari va noto‘g‘ri birlashtirishga qarshi fixture |

## Deploy va release

| Funksiya | Status | Mavjud implementatsiya | Yetishmayotgan qism va sabab | Dependency | Yetishmayotgan sinov va qabul mezoni |
| --- | --- | --- | --- | --- | --- |
| Docker/Compose | NOT TESTED | Gunicorn WSGI, non-root user, loopback port, volume, health va tarmoqsiz worker | Joriy hostda container engine yo‘q | Docker Engine va Compose | CI container-smoke qo‘shildi; actual build, image audit, non-root, localhost/health, worker, volume restart hali tekshiriladi |
| Linux, Windows va GitHub Actions | NOT TESTED | Linux/macOS/Windows Python 3.10 va 3.13 CI matritsasi | 1.0.0 macOS arm64 foydalanuvchi tomonidan ishlatilgan; 1.1.0 Linux / Python 3.12 sinovi bajarilgan. Windows va Python 3.10 ijrosi NOT TESTED | GitHub Actions va platforma runnerlari | CI’da wheel install, testlar va platformaga xos xatolarni tuzatish |
| Tashqi multi-user deployment | PENDING | Loopback Django session va project RBAC | TLS reverse proxy, auth rate limit, secure cookies, alert, retention va key rotation operational siyosati | WSGI/HTTPS, gateway va monitoring | Tashqi HTTPS, login abuse, upload limit, DB va restore stress sinovi |
| Tashqi paket nashri | PENDING | Tekshirilgan mahalliy sdist va wheel | Tashqi kanal yoki nashrga ruxsat berilmagan | Tanlangan reyestr va release workflow | Tasdiqlangan kanalga test nashri va qayta o‘rnatish |

Dependency inventory: **COMPLETED** (joriy Python muhitini o‘qish va bounded JSON testlari); pip-audit tashqi advisory query **NOT TESTED**, Trivy tool runtime **NOT TESTED** (JSON import sinovdan o‘tgan).

## Master topshiriq bo‘yicha qamrov

| Yo‘nalish | Holat | Qolgan ish va qabul mezoni |
| --- | --- | --- |
| Lokal discovery | PARTIAL | Saqlangan HTML va XML urlset qo‘llanadi. Jonli rekursiv crawling yo‘q. Sitemap index, gzip va ko‘p manbali avtomatik ro‘yxatga olish tekshirilmagan. |
| Dvigatel | PARTIAL | Uch oqim va transport limiti bor. Ko‘p sahifali strict-deadline, global jarayon RAM limiti va Windows child cleanup kafolati yo‘q. Bular uchun izolyatsiya, uzilish va yuk sinovlari kerak. |
| Passiv modullar | PARTIAL | 11 tagacha offline Nuclei qoidasi, ZAP batch va statik DOM mavjud. Cookie vazifasi, dinamik JS, real cache va barcha CSP semantikasi tasdiqlanmagan. Screenshot saqlanmaydi, tasvirdagi maxfiy ma’lumotni kamaytirish hal qilinmagan. |
| ZAP | PARTIAL | Deadline bilan alohida sessiyalar ishlaydi. URI siz yoki mos kelmagan batch dalili sahifaga taxminan biriktirilmaydi. Boshqa eksport variantlari uchun real anonim fixture kerak. |
| WhatWeb va tashqi import | PARTIAL | WhatWeb faqat alohida tasdiqlangan bitta URLga tegishli. Bitta sahifa signaturasini boshqa sahifaga yoyish uchun dalil yetarli emas. Nmap XML, SQLMap CSV, Nikto JSON tashqi URL uchun import-only. Yangi formatlar, xom parameter saqlash va kengroq Nikto/ZAP mosligi yo‘q. |
| Dependency | PARTIAL | Exact requirements, Pipfile.lock default va CycloneDX JSON library qo‘llanadi. Poetry, uv.lock, SPDX, transitive resolution, barcha advisory aliaslari va deployment identity tasdiqlanmagan. |
| Risk | PARTIAL | Moslik allowlist bilan cheklangan. Har qoida uchun to‘liq CWE/OWASP/CVE va mustaqil tasdiq bo‘lmasa CVSS balli berilmaydi. Qo‘shimcha mosliklar uchun ekspert ko‘rigi va qarama-qarshi dalil fixturelari kerak. |
| Yig‘ma hisobot | PARTIAL | Terminal, HTML, JSON, CSV, PDF, umumlashtirilgan history va compare bor. CSV/PDF va importda sahifa bo‘yicha interaktiv ko‘rinish yo‘q. Query yoki erkin matndagi noma’lum sirlarni to‘liq yashirish kafolatlanmaydi. |
| Workspace | PARTIAL | Mavjud API orqali minimallashtirilgan import, RBAC, review, navbat va tarix mavjud. Har bir sahifaning xom viewer’i va masofaviy scanner worker qo‘shilmagan. Asl dalil lokal JSONda qoladi. Katta DB o‘zgarishi oldidan tasdiq talab qilinadi. |
| O‘rnatish | PARTIAL | Joriy macOS va Python 3.13 mahalliy sinovi bor. Barcha vositalarning tashqi sayt runtime, boshqa OS, docker va tashqi paket nashri alohida. |
