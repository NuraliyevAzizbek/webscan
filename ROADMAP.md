# Rivojlantirish rejasi

Statuslar funksiyaning amalga oshirilishi, integratsiyasi, hujjati va tekshiruv natijasiga asoslanadi.

| Bosqich | Status | Natija yoki yopish sharti |
| --- | --- | --- |
| HTTP klient, scope va skan orkestratsiyasi | COMPLETED | Sozlangan bitta target, verifikatsiya, bounded body, redirect, retry va timeout. Unit va loopback integratsiya testlari bor. |
| Veb tahlili | COMPLETED | Headers, cookies, TLS, response policy va HTML’ning hujjatlashtirilgan qoidalari unit testlardan va loopback HTTP/HTTPS integratsiyasidan o‘tgan. |
| CLI, hisobot va offline import | COMPLETED | Besh format, modul qamrovi va yettita tashqi hisobot manbasi CLI orqali sinovdan o‘tgan. |
| Mahalliy tarix va taqqoslash | COMPLETED | Filtrlanmagan snapshot, qamrovga asoslangan diff va CLI integratsiya sinovi. |
| Mahalliy HTML snapshot va SRI | COMPLETED | Mahalliy deklaratsiyalar tahlili va aniq resurs baytlarining SHA digesti. |
| Paket va mahalliy o‘rnatish | COMPLETED | Wheel va sdist yig‘iladi. macOS arm64’da wheel toza virtual muhitga o‘rnatilib, CLI tekshirilgan. |
| SQLite workspace va review | COMPLETED | Versioned migratsiya, scope, idempotent import, finding tracking va maxfiylik regressiyalari. |
| Mahalliy REST API va dashboard | COMPLETED | Owner-scope session API, loyiha va target, filtr, finding tafsiloti, taqqoslash va eksport. Tashqi deployment alohida. |
| GitHub Actions va platformalararo tasdiq | NOT TESTED | Olti runner/Python kombinatsiyasining birinchi GitHub ishlash natijasini tekshirish. |
| Kengaytirilgan tahlil va qolgan integratsiyalar | PENDING | [PENDING.md](PENDING.md) dagi har bir yo‘nalish uchun dalil formati, chegaralar va testlar alohida ko‘rib chiqiladi. |
| 0.5.0 workspace boshqaruvi | COMPLETED | Project RBAC, asset, review, audit, portfolio export va backup/restore. |
| 0.5.0 oflayn HTML worker | COMPLETED | Mahalliy SQLite navbat, subprocess, deadline va natijani saqlash. |
| Docker va Compose | NOT TESTED | Image build, container health, worker va doimiy storage bilan lokal test. |
| 0.6.0 hardening | COMPLETED | API v1, remediation, shaxsiy xabarnoma, asset risk trend, profillar, import limitlari va o‘rganish qo‘llanmasi. |
| 0.7.0 hardening | COMPLETED | Parallel oflayn navbat, batch import, retention dry-run, deadline qamrovi, manba sanitizatsiyasi va handover. |

Keyingi bosqich uchun Linux va Windows CI natijalari, non-root Docker/Compose smoketest, portfel hisobotlari qamrovini kengaytirish hamda navbatning ko‘p workerli resurs chegaralari [PENDING.md](PENDING.md) da belgilangan.

## 1.1.0

Local SSLyze TLS inventory (real loopback), Python dependency inventory/parser, guarded Chromium laboratory implementation (browser runtime ochiq), mixed manifest, dashboard batch va container/extended CI. Keyingi qabul bosqichi: Mac 1.1.0 browser runtime, optional tool actual deployment checks, CI container and Windows matrix. Qolgan scope chegaralari PENDING.md da.
