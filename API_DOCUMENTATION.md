# Mahalliy REST API

Base URL standart sozlamada `http://127.0.0.1:8766/api/`. Django session autentifikatsiyasi ishlatiladi. `/login/` orqali kirgandan so‘ng parallel API so‘rovlari shu session cookie’ni ishlatadi. Mutatsiya uchun CSRF tokenni `X-CSRFToken` headeriga yuboring. API standart holatda JSON qaytaradi.

| Endpoint | Usul | Maqsad |
| --- | --- | --- |
| `/api/health/` | GET | Minimal SQLite tayyorlik holati. Ochiq local endpoint. |
| `/api/overview/` | GET | Joriy akkaunt bo‘yicha loyihalar, targetlar, importlar va risk taqsimoti. |
| `/api/modules/` | GET | Native CLI modullari va ishlaydigan offline importerlar. |
| `/api/projects/` | GET, POST | Loyihalar ro‘yxati va yangi loyiha. Body `name`, ixtiyoriy `allowed_origins`. |
| `/api/projects/{id}/` | GET, PATCH, PUT | O‘z loyihasini ko‘rish va nom/scope tahriri. |
| `/api/targets/` | GET, POST | Targetlar ro‘yxati va ro‘yxatga olish. Body `project`, `label`, `url`. |
| `/api/scans/` | GET | Saqlangan skan tarixi, xatolar soni va modul holatlari. |
| `/api/findings/` | GET | Owner-scope findinglar. `severity`, `confidence`, `state`, `module`, `q`, `sort=severity`. |
| `/api/findings/{id}/` | GET, PATCH | Finding tafsiloti va review holati. Body `state`. |
| `/api/findings/{id}/history/` | GET | Saqlangan kuzatuvlar va normallashtirilgan dalil. |
| `/api/reports/import/` | POST | Multipart `file`, `target`, `source`. Bitta target, 2 MiB, 2000 finding. |
| `/api/scans/{id}/report/` | GET | `format=json\|csv\|html\|pdf`. Ixtiyoriy `before` shu target va manbadagi oldingi scan ID. |
| `/api/compare/` | GET | Shu target va manbadagi `before` va `after` scan ID larini taqqoslash. |

List endpointlari `page` va `page_size` bilan ishlaydi, maksimal hajm 100. Scan va finding ro‘yxatlari `project` va `target` filterlarini, target ro‘yxati `project` filtrini qabul qiladi. API ro‘yxati `count`, `next`, `previous`, `results` maydonlarini qaytaradi.

Yangi import `201` qaytaradi. Takroriy fayl mavjud scan ID va `200` qaytaradi. Noto‘g‘ri input `400`, sessiya yoki CSRF muammosi `403`, boshqa akkaunt obyekti `404`, katta upload `413`, band SQLite `503`. Faol ijro endpointlari **PENDING**.

## 0.5.0 workspace

Ruxsat project bo‘yicha aniqlanadi. Owner barcha project amallarini bajaradi. A’zolik faqat belgilangan projectga taalluqli. Mavjud membership boshqa projectga yoki global admin huquqiga o‘tmaydi.

| Amal | Owner | ADMIN | ANALYST | REVIEWER | VIEWER |
| --- | --- | --- | --- | --- | --- |
| Target, scan, finding va reportni o‘qish | Ha | Ha | Ha | Ha | Ha |
| Scope va loyiha nomini tahrirlash | Ha | Ha |  |  |  |
| Asset metadata, report importi, oflayn job yaratish va bekor qilish | Ha | Ha | Ha |  |  |
| Finding holati, mas’ul, review izohi va qo‘lda CVSS | Ha | Ha |  | Ha |  |
| Project auditini ko‘rish va eksport qilish | Ha | Ha |  |  |  |
| Project a’zolarini ro‘yxatlash | Ha | Ha |  |  |  |
| Mavjud local akkauntga rol berish, o‘zgartirish yoki olish | Ha |  |  |  |  |

| Endpoint | Usul | Shart va natija |
| --- | --- | --- |
| `/api/projects/{id}/members/` | GET, POST | POST `username` va `role` oladi. |
| `/api/projects/{id}/members/{account_id}/` | DELETE | Owner bergan a’zolik olinadi, project findinglaridagi tegishli assignment tozalanadi. |
| `/api/assets/{id}/` | GET, PATCH | Inventar va so‘nggi saqlangan baholash. PATCH faqat `label`, `asset_type`, `tags`, `owner_label` oladi. |
| `/api/jobs/` | GET, POST | GET `project`, `target` filtrlari. POST multipart `target`, `module=html`, `file`, ixtiyoriy `timeout_seconds` (1–30, standart 5). |
| `/api/jobs/{id}/` | GET | Holat, vaqtlar, xato kodi, truncation, tayyor bo‘lganda scan ID. |
| `/api/jobs/{id}/cancel/` | POST | Kutayotgan ish darhol bekor qilinadi. Ishlayotgan ishda worker cancel so‘rovini tekshiradi. |
| `/api/findings/{id}/reviews/` | GET | Review va qayta ochilish tarixi. Auditda avvalgi va keyingi holat hamda ball saqlanadi. |
| `/api/audit/` | GET | `project`, `action`, pagination yoki `format=csv`. CSV ko‘pi bilan 1 000 hodisa, truncation headerda. |
| `/api/standards/` | GET | OWASP Top 10:2025 kategoriyalari, qisman ASVS 5.0.0 mosligi, tekshirilmagan kategoriyalar. |
| `/api/portfolio/{projects\|assets}/{id}/` | GET | `profile=executive\|technical\|remediation\|lifecycle\|standards`, `format=json\|html\|csv\|pdf`. |

Target yaratishda ixtiyoriy `asset_type` (`WEB` yoki `SERVICE`), `tags` va `owner_label` kiritish mumkin. Asset ko‘rinishi oxirgi 10 ta saqlangan baholashdan ko‘pi bilan 50 ta texnologiya va port kuzatuvini chiqaradi. Kuzatuvda manba va scan ID bor, import kuzatuvi `verified: false`.

Finding PATCH holatga qo‘shimcha ravishda `assignee`, `reviewer_note`, `remediation_note` va `cvss_vector` qabul qiladi. Qo‘lda CVSS 3.1 Base vector berilganda review izohi talab qilinadi. Reviewer izohlariga maxfiy ma’lumot kiritmang. API source severity’ni avtomatik ravishda CVSS bilan almashtirmaydi. Yetarli dalilsiz findingda `NOT_SCORED` qaytariladi. Portfolio texnik tafsilotlari 200 qatorgacha. Yig‘indi ko‘rsatkichlar barcha mos yozuvlarni hisoblaydi.

Job qabul qilinganda HTTP `202` qaytadi. 128 KiB’gacha UTF-8 HTML tahlil qilinadi, har targetda bitta faol job va har projectda 20 ta faol job bilan cheklanadi. Faqat minimallashtirilgan HTML deklaratsiyalari saqlanadi. Holatlar `PENDING`, `RUNNING`, `COMPLETED`, `FAILED`, `CANCELLED`. Ishlovchi alohida `webscan workspace work` protsessidir. Target manziliga so‘rov, browser ijrosi va tashqi tool ijrosi **PENDING**.

## API v1

Dashboard `/api/v1/` prefiksi orqali shu view va serializerlardan foydalanadi. Legacy `/api/` yo‘llari va oldingi xato shakli saqlangan. API v1 xato javobi `{"error":{"status":400,"message":"Invalid request.","details":{}}}` shaklida keladi. Status kodi HTTP statusiga mos. v1 javoblarida `Cache-Control: no-store` qo‘yiladi. Mashina o‘qiydigan tavsif `GET /api/v1/openapi.json` manzilida. [OpenAPI 3.0.3](https://spec.openapis.org/oas/v3.0.3.html)

- `GET /api/v1/findings/` da `assignee=me` yoki account ID, `remediation=overdue|scheduled|unscheduled`, `sort=due` mavjud. Sana UTC bo‘yicha hisoblanadi. Finding PATCH `remediation_due` uchun ISO `YYYY-MM-DD` yoki `null` oladi. `ACCEPTED_RISK` belgilashda `reviewer_note` talab qilinadi.
- `GET /api/v1/notifications/?unread=true` foydalanuvchining ko‘rishga ruxsati bor projectlardagi shaxsiy review xabarnomalarini beradi. `POST /api/v1/notifications/{id}/read/` birinchi o‘qish vaqtini saqlaydi. Assignment, deadline va holat o‘zgarishi mavjud owner yoki mas’ulga xabarnoma yaratishi mumkin. Amalni bajargan akkaunt o‘ziga xabarnoma olmaydi.
- `GET /api/v1/overview/`, `GET /api/v1/assets/{id}/` va `profile=risk-trend` portfolio hisobotida so‘nggi 30 kunning saqlangan assessmentlari bo‘yicha unique findinglar va severity kesimi beriladi. Sana ingress vaqti, UTC. Shu kuni bir finding bir nechta severity bilan kuzatilgan bo‘lsa kesimda har birida chiqishi mumkin. Baholash bo‘lmagan kunlar tashlab ketiladi.
- `PATCH /api/v1/projects/{id}/` owner yoki project ADMIN uchun `assessment_profiles` xaritasini saqlaydi. Ko‘pi bilan 20 ta ASCII nom va har biri 1–30 soniyali deadline. `POST /api/v1/jobs/` da ixtiyoriy `profile` yoki `timeout_seconds` dan birini tanlang. Profil faqat saqlangan targetning projectidan olinadi va yechilgan muddat jobga yoziladi.
- `GET /api/v1/compare/` ixtiyoriy `status` va `module` filtrlarini va umumiy `counts` maydonini beradi. Bir xil target va manba talabi saqlangan.

## 0.7.0 retention preview

`GET /api/v1/projects/{id}/retention-plan/?days=90` 1–3650 kunlik UTC cutoff’ni qabul qiladi. Faqat project owner ko‘ra oladi. Natijada eski `scans`, `reports`, finding occurrence, terminal job, audit va o‘qilgan notification candidate soni bor. Har bir target/manba uchun eng oxirgi scan, o‘qilmagan notificationlar, ular bilan bog‘langan audit va faol joblar himoyalangan. Endpoint ma’lumotni o‘zgartirmaydi. Mahalliy CLI qo‘shimcha ravishda aniq ko‘rsatilgan backup katalogi formatini, SQLite schema va hashini tekshirishi mumkin.

0.8.0 da retention API preview sifatida ishlaydi. Tasdiq tokeni va egasi paroli bilan bajariladigan o‘chirish mahalliy CLI orqali amalga oshiriladi. API’dagi nomzod sonlari saqlanadigan job’ga bog‘langan scan va retention auditini chiqarib tashlaydi.

## Mahalliy CLI import (0.9.0)

`webscan workspace import-report` API’dagi mavjud import xizmatidan foydalanadi.
U target ID, manba, akkaunt va yashirin parol talab qiladi. Yangi HTTP endpoint
qo‘shilmagan; project rollari, target scope va ma’lumot minimizatsiyasi saqlanadi.

## 0.10.0 CLI auto-import

`webscan scan --workspace-target ID --username USER` native skan
hisobotini mavjud import xizmatidan o‘tkazadi. Role, exact target va
scope shartlari mavjud API import sanitization’i kabi saqlanadi.
Yangi endpoint yoki schema migratsiyasi yo‘q. Projects scope tahriri va
Scan history yuklab olish eski endpointlardan foydalanadi.


## 1.0.0

1.0.0: authenticated GET /api/v1/lab-assessment/ capability va fixed lab ports. POST JSON `{"target":1,"confirm_local_lab":true}` (faqat shu ikki field) explicitly enabled local service, owner/admin/analyst, explicit scope, literal fixed 127.0.0.1 WEB root target talab qiladi. 201 yangi scan, 200 takroriy, 400 noto‘g‘ri target, 403 disabled, 404 ruxsat yo‘q, 503 busy/cooldown. Raw scan evidence emas, sanitized workspace record saqlanadi.

## 1.1.0

- POST `/api/v1/reports/import-batch/` (shuningdek /api/reports/import-batch/): authenticated multipart: target ID, source, files (repeated). 1–10 fayl, har biri 2 MiB, jami 8 MiB; returns results indeks, status va mavjud/yangi id, failed soni. Har element IMPORTED, EXISTING yoki FAILED.
- POST `/api/v1/lab-assessment/`: oldingi target va confirm_local_lab maydonlari, qo‘shimcha optional mode http (default) yoki browser. Server explicit local-lab opt-in, project role va exact scope talab qiladi. Browser package holati executable/sandbox readiness kafolati emas.

## Ko‘p sahifali CLI chegarasi

`scan --pages-file` lokal CLI orqali ishlaydi. Yig‘ma JSON alohida eksport formatidir. Workspace API orqali ishga tushirish yoki avtomatik import qo‘shilmagan. Sahifa URLlari va dalillari workspace bazasiga uzatilmaydi.

CLI ScanReport JSON sxemasida ixtiyoriy `module_seconds` maydoni modul nomini soniyalarda o‘lchangan davomiylikka bog‘laydi. Eski faylda bu maydon yo‘q bo‘lsa bo‘sh lug‘at olinadi. Workspace API uchun yangi endpoint yoki scanner ijrosi qo‘shilmagan.

## Ko‘p sahifali JSON importi

Mavjud `POST /api/reports/import/` uchun multipart maydonlari `source=webscan`, `target` (origin ildizining saqlangan ID si) va `file` (webscan-pages-v1 JSON). Session, CSRF, loyiha ruxsati, target identity, origin va 2 MiB / 2000 topilma chegaralari amal qiladi. Birinchi import 201, takroriy fayl 200, noto‘g‘ri origin yoki format 400, boshqa tenant targeti 404. So‘rov scanner yoki tashqi vosita ishga tushirmaydi.

Har bir target, final_url va topilma manzili tekshiriladi. Import guruh hisoblagichlariga tayanmaydi. Snapshotda origin va minimallashtirilgan natijalar qoladi. Sahifa yo‘li, query, asl dalil, cookie, erkin xatolar va noma’lum modul vaqt kalitlari chiqarib tashlanadi. To‘liq sahifa kesimi lokal JSONda qoladi. DB sxemasi o‘zgarmagan.

`http_seconds` GET umumiy vaqti yoki ulanishsiz modul uchun null. `finding_index` parallel JSON indeksi, `risk_by_page_group` origin natijalarini qo‘shmagan guruhlar statistikasi. CSV/PDF va qayta eksport kuzatuvlar sonini hisoblaydi.

## Takroriy import va kirish nazorati

Bir xil natijani qayta yuborish ham joriy faol hisob, loyiha bo‘yicha yozish ruxsati va mos targetni talab qiladi. Eski import identifikatori boshqa foydalanuvchiga kirish huquqi bermaydi. Import paytida xom HTTP xabarlar, maxfiy qiymatlar yoki erkin dalilni baza maydonlariga ko‘chirmang. Dashboard uchun lokal fixture sinovi [sinov qo‘llanmasida](TESTING.md) keltirilgan.
